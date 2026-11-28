// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bytes"
	"fmt"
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
//	domains/<d>/limit.conf   server level, per request-limited domain;
//	                         included with the firewall files, so the
//	                         checks of checkFirewallIncluded cover it
//
// A blocked domain is rendered with the built-in template
// state/blocked.conf.tmpl instead of the template of its mode.
// docs/domain-state.md describes both.

// Paths in the generated set.
const stateHTTPFile = "state/http.conf"

func limitDomainPath(d model.Domain) string { return domainDir(d) + "/limit.conf" }

// stateTemplates are the built-in request limit templates. The blocked
// template needs the helpers of common.tmpl and is parsed in New.
var stateTemplates = template.Must(template.New("state").Option("missingkey=error").
	ParseFS(builtinFS, builtinDir+"/state/http.conf.tmpl", builtinDir+"/state/limit.conf.tmpl"))

const blockedTemplate = "state/blocked.conf.tmpl"

// maxServiceNames bounds Domain.ServiceNames.
const maxServiceNames = 16

// LimitNames are the zones and key variables of the request limit.
type LimitNames struct {
	IPZone, HostZone Arg
	IPKey, HostKey   Arg // map variables, with the leading '$'
}

func limitNames() LimitNames {
	return LimitNames{
		IPZone:   mustArg("zone", fwPrefix+"_limit_ip"),
		HostZone: mustArg("zone", fwPrefix+"_limit_host"),
		IPKey:    rawArg("$" + fwPrefix + "_limit_ip_key"),
		HostKey:  rawArg("$" + fwPrefix + "_limit_host_key"),
	}
}

// StateHTTPData is the root of state/http.conf.
type StateHTTPData struct {
	Product Arg
	LimitNames
	IPRate, HostRate Arg
	ZoneSize         Arg
	// Static is the map key matching the static extensions (M-7), or nil
	// when there are none.
	Static *Arg
}

// LimitDomainData is the root of domains/<d>/limit.conf.
type LimitDomainData struct {
	Product Arg
	Domain  Arg
	LimitNames
	IPBurst, HostBurst, Status int
}

func buildStateHTTP(s *Server) *StateHTTPData {
	v := s.DomainState.Values()
	d := &StateHTTPData{
		Product:    mustArg("product", product.Name),
		LimitNames: limitNames(),
		IPRate:     mustArg("rate", string(v.LimitIPRate)),
		HostRate:   mustArg("rate", string(v.LimitHostRate)),
		ZoneSize:   mustArg("zone size", strconv.Itoa(v.LimitZoneSizeMB)+"m"),
	}
	if len(s.StaticExtensions) > 0 {
		// "\z" (end of subject, PCRE) instead of "$": whether '$' in a map
		// regex key starts a variable is not documented. Extensions are
		// validated: lower-case letters and digits only.
		d.Static = argPtr(rawArg(`"~*\.(?:` + strings.Join(normExtensions(s.StaticExtensions), "|") + `)\z"`))
	}
	return d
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
func buildLimitDomain(s *Server, d *Domain) ([]includeFile, []Arg, error) {
	if !d.Settings.State.RequestLimited {
		return nil, nil, nil
	}
	v := s.DomainState.Values()
	text, err := execState("limit.conf.tmpl", &LimitDomainData{
		Product: mustArg("product", product.Name), Domain: mustArg("server name", string(d.Name)),
		LimitNames: limitNames(), IPBurst: v.LimitIPBurst, HostBurst: v.LimitHostBurst, Status: v.LimitStatus,
	})
	if err != nil {
		return nil, nil, err
	}
	p := limitDomainPath(d.Name)
	return []includeFile{{p, text}}, []Arg{mustArg("include", p)}, nil
}

// blockedNames returns every name of a blocked domain: the primary name,
// then the aliases and service names sorted, without duplicates.
func blockedNames(d *Domain) []Arg {
	rest := append(slices.Clone(d.Aliases), d.ServiceNames...)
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

// buildBlocked turns a validated blocked domain into template data: its
// names and listeners, nothing of its mode.
func buildBlocked(s *Server, d *Domain) *VhostData {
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
	addrs, ipv6 := s.Addresses, s.IPv6
	if len(d.IPs) > 0 {
		addrs, ipv6 = d.IPs, false
	}
	v.Servers = append(v.Servers, ServerData{Scheme: mustArg("scheme", "http"), Listen: listenSet(addrs, ipv6, s.HTTPPort)})
	if d.TLS != nil {
		srv := ServerData{
			Scheme: mustArg("scheme", "https"), TLS: true, Listen: listenSet(addrs, ipv6, s.HTTPSPort),
			HTTP2: s.HTTP2, Cert: argPtr(mustArg("certificate", d.TLS.Cert)), Key: argPtr(mustArg("certificate key", d.TLS.Key)),
		}
		if s.HTTP3 {
			srv.QUIC = srv.Listen
			srv.AltSvc = altSvc(s.HTTPSPort)
		}
		v.Servers = append(v.Servers, srv)
	}
	return v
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
