// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/template"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// Site features of a domain (U-5, U-8): directory listing, hotlink
// protection, the HTTP to HTTPS and www redirects, MP4 and FLV
// pseudo-streaming. The server-level parts live in files of their own:
//
//	domains/<d>/redirect-http.conf   redirects of the HTTP server
//	domains/<d>/redirect-https.conf  redirects of the HTTPS server
//	domains/<d>/site.conf            hotlink protection and listing
//
// each written only when the domain needs it and included in the server
// block by the "site" helper. The streaming locations come from the
// "media" helper. docs/templates.md describes them; the site templates are
// built-in only.

// siteTemplates are the built-in site templates.
var siteTemplates = template.Must(template.New("site").Funcs(funcs()).Option("missingkey=error").
	ParseFS(builtinFS, builtinDir+"/site/*.tmpl"))

func siteDomainPath(d model.Domain) string { return domainDir(d) + "/site.conf" }

func redirectPath(d model.Domain, scheme string) string {
	return domainDir(d) + "/redirect-" + scheme + ".conf"
}

// Variables the site files set; nginx variable names are letters, digits
// and '_' (TestFirewallPrefix checks the product name fits).
func siteVar(name string) Arg { return rawArg("$" + fwPrefix + "_" + name) }

// SiteDomainData is the root of domains/<d>/site.conf.
type SiteDomainData struct {
	Product Arg
	Domain  Arg
	Mode    Arg
	// Hotlink is a case-insensitive regex of the guarded extensions, or
	// nil when hotlink protection is off; HotlinkVar is the variable the
	// check uses.
	Hotlink    *Arg
	HotlinkVar Arg
	// Autoindex lists directories without an index file (nginx mode).
	Autoindex bool
}

// RedirectData is the root of domains/<d>/redirect-<scheme>.conf.
type RedirectData struct {
	Product Arg
	Domain  Arg
	Scheme  Arg
	// Var is the variable holding the redirect target without the URI.
	Var Arg
	// Default is the target of every name that has no entry in Names
	// ("https://$host" when HTTP redirects to HTTPS), or nil.
	Default *Arg
	// Names lists the names that redirect to another name.
	Names []RedirectName
}

// RedirectName is one name and the target it redirects to.
type RedirectName struct {
	From Arg // server name, compared with $host
	To   Arg // scheme://name[:port]
}

// MediaData describes the pseudo-streaming locations (U-5, row 8).
type MediaData struct {
	Locations []MediaLocation
	// Fallback is the last try_files parameter: "@backend" in hybrid mode
	// (a file that does not exist goes to Apache), "=404" in nginx mode.
	Fallback Arg
}

// MediaLocation is one streaming location.
type MediaLocation struct {
	Regex     Arg // location regex, for "location ~* {{.Regex}}"
	Directive Arg // mp4 or flv
}

// extRegex builds "\.(?:ext1|ext2)$" from validated extensions.
func extRegex(exts []model.Extension) Arg {
	parts := make([]string, len(exts))
	for i, e := range exts {
		parts[i] = string(e)
	}
	slices.Sort(parts)
	return rawArg(`"\.(?:` + strings.Join(slices.Compact(parts), "|") + `)$"`)
}

// portSuffix returns ":port" unless port is the default of the scheme.
func portSuffix(scheme string, port int) string {
	if scheme == "http" && port == 80 || scheme == "https" && port == 443 {
		return ""
	}
	return ":" + strconv.Itoa(port)
}

// wwwTargets maps each name that redirects to the name it redirects to:
// www.<n> to <n> (to_bare) or <n> to www.<n> (to_www), but only when both
// names belong to the domain, so a redirect never leaves the domain's own
// names (the parked domains included).
func wwwTargets(names []model.Domain, w model.WWWRedirect) map[model.Domain]model.Domain {
	have := map[model.Domain]bool{}
	for _, n := range names {
		have[n] = true
	}
	out := map[model.Domain]model.Domain{}
	for _, n := range names {
		bare, isWWW := strings.CutPrefix(string(n), "www.")
		switch {
		case w == model.WWWToBare && isWWW && have[model.Domain(bare)]:
			out[n] = model.Domain(bare)
		case w == model.WWWToWWW && !isWWW && have["www."+n]:
			out[n] = "www." + n
		}
	}
	return out
}

// buildRedirect returns the redirect data of one server block, or nil when
// no request of it redirects. toHTTPS is set for the HTTP server of a
// domain with a certificate and the HTTPS redirect on.
func buildRedirect(s *Server, d *Domain, scheme string, toHTTPS bool) *RedirectData {
	names := append([]model.Domain{d.Name}, d.Aliases...)
	slices.Sort(names)
	names = slices.Compact(names)
	targets := wwwTargets(names, d.Settings.Site.WWWRedirect.Value)
	if !toHTTPS && len(targets) == 0 {
		return nil
	}
	to, port := scheme, s.HTTPPort
	if scheme == "https" || toHTTPS {
		to, port = "https", s.HTTPSPort
	}
	suffix := portSuffix(to, port)
	rd := &RedirectData{
		Product: mustArg("product", product.Name),
		Domain:  mustArg("server name", string(d.Name)),
		Scheme:  mustArg("scheme", scheme),
		Var:     siteVar("redirect"),
	}
	if toHTTPS {
		rd.Default = argPtr(rawArg("https://$host" + suffix))
	}
	for _, n := range names {
		if t, ok := targets[n]; ok {
			rd.Names = append(rd.Names, RedirectName{
				From: mustArg("server name", string(n)),
				To:   mustArg("redirect target", to+"://"+string(t)+suffix),
			})
		}
	}
	return rd
}

// buildSiteDomain returns the per-domain site files of d, the include path
// of the shared server-level file (or nil), the include paths of the
// redirect files of the HTTP and HTTPS server (or nil), and the streaming
// locations (or nil).
func buildSiteDomain(s *Server, d *Domain) (files []includeFile, site, httpRedirect, httpsRedirect *Arg, media *MediaData, err error) {
	e := d.Settings.Site
	mode := d.Settings.Mode.Value
	data := &SiteDomainData{
		Product:    mustArg("product", product.Name),
		Domain:     mustArg("server name", string(d.Name)),
		Mode:       mustArg("mode", string(mode)),
		HotlinkVar: siteVar("hotlink"),
		Autoindex:  e.Autoindex.Value && mode == model.ModeNginx,
	}
	if exts := s.Site.Values().HotlinkExtensions; e.Hotlink.Value && len(exts) > 0 {
		data.Hotlink = argPtr(extRegex(exts))
	}
	if data.Hotlink != nil || data.Autoindex {
		text, err := execSite("site.conf.tmpl", data)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		p := siteDomainPath(d.Name)
		files = append(files, includeFile{p, text})
		site = argPtr(mustArg("include", p))
	}
	redirect := func(scheme string, toHTTPS bool) (*Arg, error) {
		rd := buildRedirect(s, d, scheme, toHTTPS)
		if rd == nil {
			return nil, nil
		}
		text, err := execSite("redirect.conf.tmpl", rd)
		if err != nil {
			return nil, err
		}
		p := redirectPath(d.Name, scheme)
		files = append(files, includeFile{p, text})
		return argPtr(mustArg("include", p)), nil
	}
	if httpRedirect, err = redirect("http", e.HTTPSRedirect.Value && d.TLS != nil); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if d.TLS != nil {
		if httpsRedirect, err = redirect("https", false); err != nil {
			return nil, nil, nil, nil, nil, err
		}
	}
	if mode == model.ModeHybrid || mode == model.ModeNginx {
		m := &MediaData{Fallback: mustArg("fallback", "=404")}
		if mode == model.ModeHybrid {
			m.Fallback = mustArg("fallback", "@backend")
		}
		if e.MP4.Value {
			m.Locations = append(m.Locations, MediaLocation{Regex: rawArg(`\.mp4$`), Directive: mustArg("directive", "mp4")})
		}
		if e.FLV.Value {
			m.Locations = append(m.Locations, MediaLocation{Regex: rawArg(`\.flv$`), Directive: mustArg("directive", "flv")})
		}
		if len(m.Locations) > 0 {
			media = m
		}
	}
	return files, site, httpRedirect, httpsRedirect, media, nil
}

func execSite(name string, data any) (string, error) {
	var b strings.Builder
	if err := siteTemplates.ExecuteTemplate(&b, name, data); err != nil {
		return "", fmt.Errorf("render: site %s: %w", name, err)
	}
	return b.String(), nil
}

// checkSite checks a domain's resolved site features (N-6).
func checkSite(e model.SiteEffective) error {
	if err := e.Validate(); err != nil {
		return fmt.Errorf("site: %w", err)
	}
	return nil
}

// checkSiteIncluded refuses a vhost whose template left out a site
// include or put it below server level: a custom template (T-3) written
// before these features would otherwise drop a redirect or the hotlink
// protection silently. The streaming locations are not checked: without
// them files are still served, only without seeking.
func checkSiteIncluded(out []byte, v *VhostData) error {
	need := false
	for _, srv := range v.Servers {
		need = need || srv.Site != nil || srv.Redirect != nil
	}
	if !need {
		return nil
	}
	stmts, servers, err := scanConf(string(out))
	if err != nil {
		return fmt.Errorf("cannot check the site includes: %w", err)
	}
	if servers != len(v.Servers) {
		return fmt.Errorf("%d server blocks, want %d (one per scheme)", servers, len(v.Servers))
	}
	for b, srv := range v.Servers {
		for _, inc := range []*Arg{srv.Redirect, srv.Site} {
			if inc == nil {
				continue
			}
			found := false
			for _, st := range stmts {
				if st.block == b && st.depth == 1 && len(st.words) == 2 && st.words[0] == "include" && st.words[1] == inc.String() {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("server block %d does not include the site file %s at server level (use the \"site\" helper, docs/templates.md)", b+1, inc)
			}
		}
	}
	return nil
}
