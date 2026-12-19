// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/template"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// Domain states (U-14, U-16, customer decisions 28 and 29):
//
//	state/http.conf          http level, common: the request limit zones
//	domains/<d>/limit.conf   per request-limited domain; included in every
//	                         location that passes requests to Apache or
//	                         PHP-FPM (the "limit" helper), which
//	                         checkLimitIncluded enforces
//
// A blocked domain is rendered with the built-in template
// state/blocked.conf.tmpl instead of the template of its mode: 444, or 403
// with the admin's page (decision 94). docs/domain-state.md describes both
// states.

// Paths in the generated set.
const stateHTTPFile = "state/http.conf"

func limitDomainPath(d model.Domain) string { return domainDir(d) + "/limit.conf" }

// stateTemplates are the built-in request limit templates. The blocked
// template needs the helpers of common.tmpl and is parsed in New.
var stateTemplates = template.Must(template.New("state").Funcs(funcs()).Option("missingkey=error").
	ParseFS(builtinFS, builtinDir+"/state/http.conf.tmpl", builtinDir+"/state/limit.conf.tmpl"))

const blockedTemplate = "state/blocked.conf.tmpl"

// maxServiceNames bounds Domain.ServiceNames: the cPanel service name and
// the service subdomains of the domain and of every parked domain (eight
// labels each, M-2), so it follows the bound of the aliases.
const maxServiceNames = 8 * (maxAliases + 1)

// LimitNames are the zones of the request limit.
type LimitNames struct {
	IPZone, HostZone Arg
}

func limitNames() LimitNames {
	return LimitNames{
		IPZone:   mustArg("zone", fwPrefix+"_limit_ip"),
		HostZone: mustArg("zone", fwPrefix+"_limit_host"),
	}
}

// StateHTTPData is the root of state/http.conf.
type StateHTTPData struct {
	Product Arg
	LimitNames
	IPRate, HostRate Arg
	ZoneSize         Arg
}

// LimitDomainData is the root of domains/<d>/limit.conf.
type LimitDomainData struct {
	Product Arg
	Domain  Arg
	LimitNames
	IPBurst, HostBurst, Status int
	// Names are the firewall's zones; FwReqIP and FwReqHost are the bursts
	// of the firewall's request limits of the domain that are on.
	Names              FirewallNames
	FwReqIP, FwReqHost *int
}

func buildStateHTTP(s *Server) *StateHTTPData {
	v := s.DomainState.Values()
	return &StateHTTPData{
		Product:    mustArg("product", product.Name),
		LimitNames: limitNames(),
		IPRate:     mustArg("rate", string(v.LimitIPRate)),
		HostRate:   mustArg("rate", string(v.LimitHostRate)),
		ZoneSize:   mustArg("zone size", strconv.Itoa(v.LimitZoneSizeMB)+"m"),
	}
}

func execState(name string, data any) (string, error) {
	var b strings.Builder
	if err := stateTemplates.ExecuteTemplate(&b, name, data); err != nil {
		return "", fmt.Errorf("render: %s: %w", name, err)
	}
	return b.String(), nil
}

// buildLimitDomain returns the request limit file of a request-limited
// domain and its include path, or nothing.
func buildLimitDomain(s *Server, d *Domain) ([]includeFile, *Arg, error) {
	if !d.Settings.State.RequestLimited {
		return nil, nil, nil
	}
	v := s.DomainState.Values()
	fw := d.Settings.Firewall
	data := &LimitDomainData{
		Product: mustArg("product", product.Name), Domain: mustArg("server name", string(d.Name)),
		LimitNames: limitNames(), IPBurst: v.LimitIPBurst, HostBurst: v.LimitHostBurst, Status: v.LimitStatus,
		Names: fwNames(),
	}
	if fw.ReqIP.Value {
		data.FwReqIP = &fw.ReqIPBurst.Value
	}
	if fw.ReqHost.Value {
		data.FwReqHost = &fw.ReqHostBurst.Value
	}
	text, err := execState("limit.conf.tmpl", data)
	if err != nil {
		return nil, nil, err
	}
	p := limitDomainPath(d.Name)
	return []includeFile{{p, text}}, argPtr(mustArg("include", p)), nil
}

// passDirectives send a request to a backend.
var passDirectives = []string{"proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "memcached_pass"}

// checkLimitIncluded refuses the vhost of a request-limited domain in
// which a location passes requests to a backend without including the
// limit file directly (U-14): a custom template (T-3) written without the
// "limit" helper would otherwise leave the domain unlimited. Admin include
// files are trusted and not checked (T-6).
func checkLimitIncluded(out []byte, v *VhostData) error {
	if len(v.Servers) == 0 || v.Servers[0].Limit == nil {
		return nil
	}
	lim := v.Servers[0].Limit.String()
	stmts, _, err := scanConf(string(out))
	if err != nil {
		return fmt.Errorf("cannot check the request limit include: %w", err)
	}
	limited := map[int]bool{}
	for _, st := range stmts {
		if len(st.words) == 2 && st.words[0] == "include" && st.words[1] == lim {
			limited[st.owner] = true
		}
	}
	for _, st := range stmts {
		if len(st.words) > 0 && slices.Contains(passDirectives, st.words[0]) && !limited[st.owner] {
			return fmt.Errorf("a block with %s does not include the request limit file %s (use the \"limit\" helper, docs/templates.md)", st.words[0], lim)
		}
	}
	return nil
}

// checkBackendBind refuses the vhost of a domain passed to Apache on its
// dedicated address when a block passes requests there without
// "proxy_bind" to Apache's own address: Apache would take the connection
// as coming from the dedicated address, which it does not trust, and log
// that address for every visitor (ServerData.BackendBind). A custom
// template written before BackendBind existed is caught here.
func checkBackendBind(out []byte, v *VhostData) error {
	if v.Apache == nil {
		return nil
	}
	bind := map[string]string{} // backend URL -> address
	if v.Apache.HTTPBind != nil {
		bind[v.Apache.HTTP.String()] = v.Apache.HTTPBind.String()
	}
	if v.Apache.HTTPS != nil && v.Apache.HTTPSBind != nil {
		bind[v.Apache.HTTPS.String()] = v.Apache.HTTPSBind.String()
	}
	if len(bind) == 0 {
		return nil
	}
	var parents []int
	stmts, _, err := scanConfBlocks(string(out), nil, &parents)
	if err != nil {
		return fmt.Errorf("cannot check proxy_bind: %w", err)
	}
	bound := map[int]string{}
	for _, st := range stmts {
		if len(st.words) >= 2 && st.words[0] == "proxy_bind" {
			bound[st.owner] = st.words[1]
		}
	}
	// effective is the proxy_bind of owner o as nginx inherits it: its
	// own, or else that of the enclosing block (location, server).
	effective := func(o int) string {
		for ; o >= 0; o = parents[o] {
			if a, ok := bound[o]; ok {
				return a
			}
		}
		return ""
	}
	for _, st := range stmts {
		if len(st.words) != 2 || st.words[0] != "proxy_pass" {
			continue
		}
		for url, addr := range bind {
			if (st.words[1] == url || strings.HasPrefix(st.words[1], url+"/")) && effective(st.owner) != addr {
				return fmt.Errorf("a block passes requests to %s without \"proxy_bind %s\" (use the \"proxy\" helper, docs/templates.md)", url, addr)
			}
		}
	}
	return nil
}

// blockedNames returns every name of a blocked domain: the primary name,
// then the aliases and service names sorted, without duplicates.
func blockedNames(d *Domain) []Arg {
	rest := append(slices.Clone(d.Aliases), d.ServiceNames...)
	rest = append(rest, d.ServiceSubdomains...)
	slices.Sort(rest)
	rest = slices.Compact(rest)
	names := []Arg{mustArg("server name", string(d.Name))}
	for _, n := range rest {
		if n != d.Name {
			names = append(names, mustArg("server name", string(n)))
		}
	}
	return names
}

// BlockedData is the root of state/blocked.conf.tmpl.
type BlockedData struct {
	*VhostData
	// Page is set when blocked domains answer 403 with the admin's page
	// (decision 94); without it they answer 444.
	Page *BlockedPage
}

// BlockedPage is the admin's page of blocked domains.
type BlockedPage struct {
	File Arg // the HTML file, which nginx reads itself
	URI  Arg // the internal location that serves it
}

// blockedPageURI is the location of the page in a blocked server block.
// Every other URI answers 403 with the page, this one too.
const blockedPageURI = "/." + product.Name + "-blocked.html"

// buildBlocked turns a validated blocked domain into template data: its
// names, its listeners and the page of the server, nothing of its mode.
func buildBlocked(s *Server, d *Domain) *BlockedData {
	names := blockedNames(d)
	v := &VhostData{
		Product: mustArg("product", product.Name),
		Domain:  names[0],
		Names:   names,
		User:    mustArg("user", string(d.User)),
		Kind:    mustArg("kind", string(d.Kind)),
		Mode:    mustArg("mode", string(d.Settings.Mode.Value)),
		Root:    mustArg("document root", d.DocRoot),
	}
	// Every address nginx listens on, not only the domain's: on any other
	// address the name would reach a default server, which passes plain
	// HTTP to Apache.
	listen := func(port int) []Arg {
		return append(listenSet(s.Addresses, s.IPv6, port), dedicatedListen(s, port)...)
	}
	v.Servers = append(v.Servers, ServerData{Scheme: mustArg("scheme", "http"), Listen: listen(s.HTTPPort)})
	if d.TLS != nil {
		srv := ServerData{
			Scheme: mustArg("scheme", "https"), TLS: true, Listen: listen(s.HTTPSPort),
			HTTP2: s.HTTP2, Cert: argPtr(mustArg("certificate", d.TLS.Cert)), Key: argPtr(mustArg("certificate key", d.TLS.Key)),
		}
		if s.HTTP3 {
			srv.QUIC = srv.Listen
			srv.AltSvc = altSvc(s.HTTPSPort)
		}
		v.Servers = append(v.Servers, srv)
	}
	b := &BlockedData{VhostData: v}
	if p := s.DomainState.BlockedPage; p != "" {
		b.Page = &BlockedPage{File: mustArg("blocked page", p), URI: mustArg("location", blockedPageURI)}
	}
	return b
}

// blockedMarker is a comment line of every blocked vhost, by which
// LiveState recognises one.
const blockedMarker = "# Domain state: blocked (U-16)."

// LiveState reports which states the configuration of domain d in the set
// under dir (the live directory of the apply engine) has: blocked when its
// vhost is the blocked template, request-limited when its vhost includes
// the limit file. A blocked vhost never includes the limit file.
func LiveState(dir string, d model.Domain) (model.StateEffective, error) {
	if err := d.Validate(); err != nil {
		return model.StateEffective{}, err
	}
	data, err := os.ReadFile(filepath.Join(dir, vhostPath(d))) //nolint:gosec // validated name under the live directory
	if err != nil {
		return model.StateEffective{}, err
	}
	return model.StateEffective{
		Blocked:        bytes.Contains(data, []byte("\n"+blockedMarker+"\n")),
		RequestLimited: bytes.Contains(data, []byte("include "+limitDomainPath(d)+";")),
	}, nil
}

// checkAppNoPass refuses the application template of a request-limited
// domain when one of its blocks passes requests to a backend: the template
// is common to all domains and cannot include the domain's limit file, so
// those requests would not be limited (U-14).
func checkAppNoPass(s *Server, d *Domain) error {
	app := d.Settings.AppTemplate.Value
	if !d.Settings.State.RequestLimited || d.Settings.Mode.Value != model.ModeNginx || app == model.TemplateNone {
		return nil
	}
	stmts, _, err := scanConf(s.AppTemplates[app])
	if err != nil {
		return fmt.Errorf("application template %q: cannot check it for the request limit: %w", app, err)
	}
	for _, st := range stmts {
		if len(st.words) > 0 && slices.Contains(passDirectives, st.words[0]) {
			return fmt.Errorf("application template %q has %s, which the request limit cannot cover", app, st.words[0])
		}
	}
	return nil
}

// dedicatedListen returns the listen arguments of the dedicated addresses
// that are not also shared addresses.
func dedicatedListen(s *Server, port int) []Arg {
	var out []netip.Addr
	for _, a := range s.Dedicated {
		if !slices.Contains(s.Addresses, a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return listenSet(out, false, port)
}

// renderBlocked renders a validated blocked domain into buf.
func (r *Renderer) renderBlocked(s *Server, d *Domain, buf *bytes.Buffer) error {
	return r.blocked.Execute(buf, buildBlocked(s, d))
}

// checkServiceNames checks Domain.ServiceNames.
func checkServiceNames(names []model.Domain) error {
	if len(names) > maxServiceNames {
		return fmt.Errorf("more than %d service names", maxServiceNames)
	}
	for _, n := range names {
		if err := n.Validate(); err != nil {
			return fmt.Errorf("service name: %w", err)
		}
	}
	return nil
}
