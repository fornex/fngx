// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// The nginx firewall (S-5, S-6, U-3). Its configuration lives in files of
// its own, so that the vhost templates only include them:
//
//	firewall/http.conf             http level, common: zones, timeouts,
//	                               and the maps and geo of the server lists
//	firewall/server.conf           server level, common: the server-wide
//	                               address block; every server block and
//	                               the HTTP default server include it
//	domains/<d>/firewall.conf      server level, per domain, when the domain
//	                               turns on any firewall feature
//	domains/<d>/firewall-http.conf http level, per domain, when the domain
//	                               has its own address list (a geo block)
//
// docs/firewall.md describes the settings and the directives. The firewall
// templates are built-in only.

// Paths in the generated set.
const (
	fwHTTPFile   = "firewall/http.conf"
	fwServerFile = "firewall/server.conf"
)

func fwDomainPath(d model.Domain) string     { return domainDir(d) + "/firewall.conf" }
func fwDomainHTTPPath(d model.Domain) string { return domainDir(d) + "/firewall-http.conf" }

// fwPrefix starts every variable and zone name the firewall defines. nginx
// variable names are letters, digits and '_'; TestFirewallPrefix checks the
// product name fits.
var fwPrefix = product.Name

// FirewallNames are the variables and zones the firewall defines in
// firewall/http.conf. Variables include the leading '$'.
type FirewallNames struct {
	Deny            Arg // geo of the server-wide address list
	BadUA           Arg // map: User-Agent in the bad user agent list
	Scanner         Arg // map: User-Agent in the scanner list
	XSS             Arg // map: request line matches an XSS signature
	SQLi            Arg // map: request line matches an SQL injection signature
	FileInj         Arg // map: request line matches a file injection signature
	RefererSpam     Arg // map: Referer host in the referrer spam list
	FrameSameOrigin Arg // map: "SAMEORIGIN" unless the backend sent X-Frame-Options
	FrameDeny       Arg // map: "DENY" unless the backend sent X-Frame-Options
	XSSHeader       Arg // map: "1; mode=block" unless the backend sent X-XSS-Protection
	ReqIP           Arg // limit_req zone: per address and domain
	ReqHost         Arg // limit_req zone: per domain
	ConnIP          Arg // limit_conn zone: per address and domain
	ConnHost        Arg // limit_conn zone: per domain
}

func fwNames() FirewallNames {
	v := func(s string) Arg { return rawArg("$" + fwPrefix + "_" + s) }
	z := func(s string) Arg { return mustArg("zone", fwPrefix+"_"+s) }
	return FirewallNames{
		Deny: v("deny"), BadUA: v("bad_ua"), Scanner: v("scanner"), XSS: v("xss"),
		SQLi: v("sqli"), FileInj: v("file_inj"), RefererSpam: v("referer_spam"),
		FrameSameOrigin: v("frame_sameorigin"), FrameDeny: v("frame_deny"), XSSHeader: v("xss_header"),
		ReqIP: z("req_ip"), ReqHost: z("req_host"), ConnIP: z("conn_ip"), ConnHost: z("conn_host"),
	}
}

// fwDomainVar returns the variable of a domain's own address list. A hash
// keeps the name short and valid for any domain name; 64 bits make a
// collision among 10,000 domains improbable (about 3e-12). All refuses the
// second domain of a collision; Domain, which sees one domain, cannot.
func fwDomainVar(d model.Domain) Arg {
	sum := sha256.Sum256([]byte(d))
	return rawArg("$" + fwPrefix + "_deny_" + hex.EncodeToString(sum[:8]))
}

// FirewallHTTPData is the root of firewall/http.conf.
type FirewallHTTPData struct {
	Product Arg
	Names   FirewallNames
	// Rates and zone size of the limits.
	ReqIPRate, ReqHostRate Arg
	ZoneSize               Arg
	// Timeouts and keep-alive; nil keeps the nginx default.
	ClientHeaderTimeout, ClientBodyTimeout, SendTimeout, KeepaliveTimeout *Arg
	KeepaliveRequests                                                     *Arg
	// Deny lists the server-wide blocked addresses and networks.
	Deny []Arg
	// Map keys: case-insensitive regular expressions, "~*" included.
	BadUA, GoodUA, Scanners, XSS, SQLi, FileInj, RefererSpam []Arg
}

// FirewallDomainData is the root of domains/<d>/firewall.conf.
type FirewallDomainData struct {
	Product Arg
	Domain  Arg
	Mode    Arg
	Names   FirewallNames
	// Deny is the variable of the domain's own address list, or nil.
	Deny *Arg
	// Methods is a regular expression of the allowed methods, or nil.
	Methods *Arg
	// Signature filters that are on.
	BadUA, Scanners, XSS, SQLi, FileInj, RefererSpam bool
	// Ranges is a regular expression that matches a Range header with more
	// ranges than allowed, or nil.
	Ranges *Arg
	// ReqIP and ReqHost are the bursts of the request limits that are on.
	ReqIP, ReqHost *int
	// ConnIP, ConnHost and Rate are 0 when off. Rate is in kilobytes per
	// second.
	ConnIP, ConnHost, Rate int
	// Frame is the variable holding the X-Frame-Options value, or nil.
	Frame *Arg
	// XSSHeader is the variable holding the X-XSS-Protection value, or nil
	// (row 22).
	XSSHeader *Arg
}

// FirewallDomainHTTPData is the root of domains/<d>/firewall-http.conf.
type FirewallDomainHTTPData struct {
	Product Arg
	Domain  Arg
	Var     Arg
	Deny    []Arg
}

func secArg(n int) *Arg { return argPtr(mustArg("timeout", strconv.Itoa(n)+"s")) }

func buildFirewallHTTP(s *Server) *FirewallHTTPData {
	v := s.Firewall.Values()
	d := &FirewallHTTPData{
		Product:     mustArg("product", product.Name),
		Names:       fwNames(),
		ReqIPRate:   mustArg("rate", string(v.ReqIPRate)),
		ReqHostRate: mustArg("rate", string(v.ReqHostRate)),
		ZoneSize:    mustArg("zone size", strconv.Itoa(v.ZoneSizeMB)+"m"),
	}
	if v.ClientHeaderTimeout > 0 {
		d.ClientHeaderTimeout = secArg(v.ClientHeaderTimeout)
	}
	if v.ClientBodyTimeout > 0 {
		d.ClientBodyTimeout = secArg(v.ClientBodyTimeout)
	}
	if v.SendTimeout > 0 {
		d.SendTimeout = secArg(v.SendTimeout)
	}
	if v.KeepaliveTimeout != nil {
		d.KeepaliveTimeout = secArg(*v.KeepaliveTimeout)
	}
	if v.KeepaliveRequests > 0 {
		d.KeepaliveRequests = argPtr(mustArg("keepalive requests", strconv.Itoa(v.KeepaliveRequests)))
	}
	d.Deny = blockArgs(v.Deny)
	pat := func(list []model.Pattern) []Arg {
		out := make([]Arg, len(list))
		for i, p := range list {
			out[i] = mustArg("pattern", "~*"+string(p))
		}
		return out
	}
	d.BadUA, d.GoodUA, d.Scanners = pat(v.BadUA), pat(v.GoodUA), pat(v.Scanners)
	d.XSS, d.SQLi, d.FileInj = pat(v.XSS), pat(v.SQLi), pat(v.FileInj)
	for _, dom := range v.RefererSpam {
		d.RefererSpam = append(d.RefererSpam, refererRegex(dom))
	}
	return d
}

func blockArgs(list []model.IPBlock) []Arg {
	out := make([]Arg, len(list))
	for i, b := range list {
		out[i] = mustArg("address", string(b))
	}
	return out
}

// refererRegex matches a Referer whose host is dom or a subdomain of it,
// with or without user information and port. The negative lookahead (PCRE)
// keeps "spam.example" from matching "spam.example.org". dom is a validated
// domain name: only a-z, 0-9, '.' and '-'.
func refererRegex(dom model.Domain) Arg {
	return rawArg(`"~*^[a-z][a-z0-9+.-]*://(?:[^/?#]*[.@])?` + strings.ReplaceAll(string(dom), ".", `\.`) + `(?![a-z0-9.-])"`)
}

// methodsRegex builds "^(?:GET|HEAD)$" from validated method names.
func methodsRegex(ms []model.Method) Arg {
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = string(m)
	}
	return rawArg(`"^(?:` + strings.Join(parts, "|") + `)$"`)
}

// rangesRegex matches a byte-range request with more than n ranges, that
// is with n or more commas (RFC 9110 section 14.1.2).
func rangesRegex(n int) Arg {
	return rawArg(`"^bytes=(?:[^,]*,){` + strconv.Itoa(n) + `}"`)
}

// buildFirewallDomain returns the per-domain files of d's firewall and the
// include paths for the vhost: http level (or nil) and server level (the
// common file first).
func buildFirewallDomain(d *Domain) (files []includeFile, httpInc *Arg, serverInc []Arg, err error) {
	f := d.Settings.Firewall
	data := &FirewallDomainData{
		Product: mustArg("product", product.Name),
		Domain:  mustArg("server name", string(d.Name)),
		Mode:    mustArg("mode", string(d.Settings.Mode.Value)),
		Names:   fwNames(),
		BadUA:   f.BadUA.Value, Scanners: f.Scanners.Value, XSS: f.XSS.Value,
		SQLi: f.SQLi.Value, FileInj: f.FileInj.Value, RefererSpam: f.RefererSpam.Value,
		ConnIP: f.ConnIP.Value, ConnHost: f.ConnHost.Value, Rate: f.Rate.Value,
	}
	serverInc = []Arg{mustArg("include", fwServerFile)}
	if len(f.Deny.Value) > 0 {
		v := fwDomainVar(d.Name)
		data.Deny = &v
		text, err := execFirewall("domain-http.conf.tmpl", &FirewallDomainHTTPData{
			Product: data.Product, Domain: data.Domain, Var: v, Deny: blockArgs(f.Deny.Value),
		})
		if err != nil {
			return nil, nil, nil, err
		}
		p := fwDomainHTTPPath(d.Name)
		files = append(files, includeFile{p, text})
		httpInc = argPtr(mustArg("include", p))
	}
	if len(f.Methods.Value) > 0 {
		data.Methods = argPtr(methodsRegex(f.Methods.Value))
	}
	if f.MaxRanges.Value > 0 {
		data.Ranges = argPtr(rangesRegex(f.MaxRanges.Value))
	}
	// A request-limited domain has its request limits in the locations
	// that pass requests to a backend (domains/<d>/limit.conf, U-14),
	// which repeat these: nginx applies limit_req only in the first
	// location of a request that has any, so a server-level limit_req
	// inherited by "location /" would switch off the limit of the PHP
	// location after try_files.
	if f.ReqIP.Value && !d.Settings.State.RequestLimited {
		data.ReqIP = &f.ReqIPBurst.Value
	}
	if f.ReqHost.Value && !d.Settings.State.RequestLimited {
		data.ReqHost = &f.ReqHostBurst.Value
	}
	switch f.FrameOptions.Value {
	case model.FrameSameOrigin:
		data.Frame = &data.Names.FrameSameOrigin
	case model.FrameDeny:
		data.Frame = &data.Names.FrameDeny
	}
	if f.XSSHeader.Value {
		data.XSSHeader = &data.Names.XSSHeader
	}
	if !data.any() {
		return files, httpInc, serverInc, nil
	}
	text, err := execFirewall("domain.conf.tmpl", data)
	if err != nil {
		return nil, nil, nil, err
	}
	p := fwDomainPath(d.Name)
	files = append(files, includeFile{p, text})
	serverInc = append(serverInc, mustArg("include", p))
	return files, httpInc, serverInc, nil
}

func (d *FirewallDomainData) any() bool {
	return d.Deny != nil || d.Methods != nil || d.BadUA || d.Scanners || d.XSS || d.SQLi ||
		d.FileInj || d.RefererSpam || d.Ranges != nil || d.ReqIP != nil || d.ReqHost != nil ||
		d.ConnIP > 0 || d.ConnHost > 0 || d.Rate > 0 || d.Frame != nil || d.XSSHeader != nil
}

func execFirewall(name string, data any) (string, error) {
	var b strings.Builder
	if err := firewallTemplates.ExecuteTemplate(&b, name, data); err != nil {
		return "", fmt.Errorf("render: firewall %s: %w", name, err)
	}
	return b.String(), nil
}

// checkFirewall checks a domain's resolved firewall (N-6): the values
// normally come from model.Resolve, which only sees validated layers, but
// the generator does not rely on that.
//
// The zero FirewallEffective is accepted and means "everything off", like
// the built-in values, so that a caller that sets no firewall gets none.
func checkFirewall(e model.FirewallEffective) error {
	if e.FrameOptions.Value == "" {
		e.FrameOptions.Value = model.FrameOff
	}
	if err := e.Validate(); err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	return nil
}

// confStmt is a simple directive found by scanConf: its words, the index
// of the top-level block it is in (-1 at top level), its depth, and owner:
// an ID of the innermost enclosing block that is not an "if" block (-1 at
// top level), so that directives of one location share an owner.
type confStmt struct {
	words []string
	block int
	depth int
	owner int
}

// scanConf splits generated configuration into simple directives and
// counts the top-level server blocks. It follows the nginx syntax closely
// enough for checkFirewallIncluded: words, quoted strings with backslash
// escapes, '#' comments, ';' and braces. Unbalanced text is an error.
func scanConf(text string) (stmts []confStmt, servers int, err error) {
	return scanConfBlocks(text, nil, nil)
}

// scanConfBlocks is scanConf that also appends the words before each
// top-level "{" (the block headers, such as "location", "=", "/x") to
// heads when heads is not nil, and when parents is not nil sets
// (*parents)[o] to the owner of the block that encloses owner o (-1 at
// top level), so that a directive can be looked up the way nginx
// inherits it.
func scanConfBlocks(text string, heads *[][]string, parents *[]int) (stmts []confStmt, servers int, err error) {
	var words []string
	var word strings.Builder
	inWord := false
	depth, block := 0, -1
	owners := []int{-1}
	nextOwner := 0
	flush := func() {
		if inWord {
			words = append(words, word.String())
			word.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '#' && !inWord:
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c == '"' || c == '\'':
			inWord = true
			for i++; i < len(text) && text[i] != c; i++ {
				if text[i] == '\\' {
					i++
				}
				if i < len(text) {
					word.WriteByte(text[i])
				}
			}
			if i >= len(text) {
				return nil, 0, errors.New("unterminated quoted string")
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			flush()
		case c == ';':
			flush()
			stmts = append(stmts, confStmt{words, block, depth, owners[len(owners)-1]})
			words = nil
		case c == '{':
			flush()
			if depth == 0 {
				if heads != nil {
					*heads = append(*heads, slices.Clone(words))
				}
				block = -1
				if len(words) == 1 && words[0] == "server" {
					block = servers
					servers++
				}
			}
			depth++
			if len(words) > 0 && words[0] == "if" {
				owners = append(owners, owners[len(owners)-1])
			} else {
				if parents != nil {
					*parents = append(*parents, owners[len(owners)-1])
				}
				owners = append(owners, nextOwner)
				nextOwner++
			}
			words = nil
		case c == '}':
			flush()
			if depth == 0 || len(words) > 0 {
				return nil, 0, errors.New("unbalanced '}'")
			}
			depth--
			owners = owners[:len(owners)-1]
			if depth == 0 {
				block = -1
			}
		default:
			inWord = true
			word.WriteByte(c)
		}
	}
	flush()
	if depth != 0 || len(words) > 0 {
		return nil, 0, errors.New("unterminated block or directive")
	}
	return stmts, servers, nil
}

// checkFirewallIncluded refuses a vhost whose template left out a firewall
// include or put it in the wrong place (S-5): a custom template (T-3)
// written before the firewall, or one that drops it, would otherwise turn
// the firewall off silently. Every top-level server block must include the
// firewall files directly (not inside a location) and before any admin or
// client include, whose server-level return or rewrite would otherwise run
// before the firewall's checks; the http-level file must be included at top
// level before the first server block. Comments do not count.
func checkFirewallIncluded(out []byte, v *VhostData) error {
	stmts, servers, err := scanConf(string(out))
	if err != nil {
		return fmt.Errorf("cannot check the firewall includes: %w", err)
	}
	if servers == 0 {
		return errors.New("no server block found")
	}
	isInclude := func(st confStmt, path Arg) bool {
		return len(st.words) == 2 && st.words[0] == "include" && st.words[1] == path.String()
	}
	if v.FirewallHTTP != nil {
		ok := false
		for _, st := range stmts {
			if st.block >= 0 {
				break
			}
			if st.depth == 0 && isInclude(st, *v.FirewallHTTP) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("the firewall file %s must be included before the first server block (use the \"firewall_http\" helper, docs/templates.md)", v.FirewallHTTP)
		}
	}
	// Every server block has the same firewall files.
	var fw, rules []Arg
	if len(v.Servers) > 0 {
		fw = v.Servers[0].Firewall
	}
	for _, srv := range v.Servers {
		for _, a := range []*Arg{srv.AdminRewrite, srv.AdminInclude, srv.ClientRules} {
			if a != nil {
				rules = append(rules, *a)
			}
		}
	}
	for b := range servers {
		seen := map[string]bool{}
		for _, st := range stmts {
			if st.block != b || st.depth != 1 {
				continue
			}
			for _, a := range fw {
				if isInclude(st, a) {
					seen[a.String()] = true
				}
			}
			for _, r := range rules {
				if isInclude(st, r) && len(seen) < len(fw) {
					return fmt.Errorf("server block %d includes admin or client rules before the firewall, which would run first", b+1)
				}
			}
		}
		for _, a := range fw {
			if !seen[a.String()] {
				return fmt.Errorf("server block %d does not include the firewall file %s at server level (use the \"firewall\" helper, docs/templates.md)", b+1, a)
			}
		}
	}
	return nil
}
