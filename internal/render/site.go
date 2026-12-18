// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"fmt"
	"regexp"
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
//	domains/<d>/tuning-http.conf     body limit and proxy values that
//	domains/<d>/tuning-https.conf    differ from the server's (U-2)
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
	// NameHash sizes referer_hash_* for the names of the server block.
	NameHash NameHash
	// Autoindex lists directories without an index file (nginx mode).
	Autoindex bool
	// Userdir is the owner's /~<user>/ location (nginx mode), or nil.
	Userdir *UserdirData
}

// UserdirData describes the userdir location of a domain in nginx mode
// (U-5): /~<owner>/ served from the owner's public_html, PHP through the
// domain's pool. Other accounts' directories are not served (customer,
// 29.11.2026): their PHP would run in this owner's pool.
type UserdirData struct {
	Exact   Arg // /~<owner>, redirected to Prefix
	Prefix  Arg // /~<owner>/, for "location ^~"
	Alias   Arg // <public_html>/
	PHPPass Arg // fastcgi_pass target
	// ReadTimeout is the domain's fastcgi_read_timeout (PHP-5), or nil.
	ReadTimeout *Arg
	Snippet     Arg  // FastCGI parameters for alias locations
	Limit       *Arg // request limit include of a request-limited domain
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
	covered := func(model.Domain) bool { return true }
	if toHTTPS && d.TLS.Names != nil {
		covered = func(n model.Domain) bool { return certCovers(d.TLS.Names, n) }
	}
	allCovered := true
	for _, n := range names {
		allCovered = allCovered && covered(n)
	}
	if toHTTPS && allCovered {
		rd.Default = argPtr(rawArg("https://$host" + suffix))
	}
	for _, n := range names {
		t, www := targets[n]
		if !www {
			t = n
		}
		switch {
		case scheme == "http" && toHTTPS && !allCovered:
			// Only names the certificate covers are reached over HTTPS:
			// a name goes to its www target over HTTPS when the target is
			// covered, to itself over HTTPS when only it is covered, and
			// otherwise stays on HTTP (with the www redirect, if any).
			switch {
			case covered(t):
				rd.Names = append(rd.Names, redirectName(n, "https", t, suffix))
			case covered(n):
				rd.Names = append(rd.Names, redirectName(n, "https", n, suffix))
			case www:
				rd.Names = append(rd.Names, redirectName(n, "http", t, portSuffix("http", s.HTTPPort)))
			}
		case www && (scheme == "http" || certOK(d, t)):
			rd.Names = append(rd.Names, redirectName(n, to, t, suffix))
		}
	}
	if rd.Default == nil && len(rd.Names) == 0 {
		return nil
	}
	return rd
}

// adminLocation finds a location block in admin text, conservatively: a
// "location" or "include" word (an included file may hold locations) at
// the start of a statement. A false match only leaves the streaming
// locations out.
var adminLocation = regexp.MustCompile(`(?m)(^|[;{}])\s*(location|include)\b`)

func adminHasLocation(a AdminRules) bool {
	for _, t := range []string{a.HTTPRewrite, a.HTTPInclude, a.HTTPSRewrite, a.HTTPSInclude} {
		if adminLocation.MatchString(t) {
			return true
		}
	}
	return false
}

func redirectName(from model.Domain, scheme string, to model.Domain, suffix string) RedirectName {
	return RedirectName{
		From: mustArg("server name", string(from)),
		To:   mustArg("redirect target", scheme+"://"+string(to)+suffix),
	}
}

// userdirFastCGI derives the FastCGI parameters of userdir locations from
// the built-in ones: the script is $request_filename, the file the alias
// maps the URI to; $document_root$fastcgi_script_name would put the
// /~<user> prefix into the path.
func userdirFastCGI(fcgi []byte) ([]byte, error) {
	const from = "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;"
	const to = "fastcgi_param SCRIPT_FILENAME $request_filename;"
	if strings.Count(string(fcgi), from) != 1 {
		return nil, fmt.Errorf("render: %s: no single SCRIPT_FILENAME line to adapt for userdir", fcgiSnippet)
	}
	out := strings.Replace(string(fcgi), from, to, 1)
	out = strings.Replace(out, "# Generated. FastCGI parameters for PHP-FPM in nginx mode (M-9).",
		"# Generated. FastCGI parameters for userdir locations (U-5), which map the\n# URI with alias; otherwise as snippets/fastcgi.conf (M-9).", 1)
	return []byte(out), nil
}

// certOK reports whether the domain's certificate is valid for n, or its
// names are not known.
func certOK(d *Domain, n model.Domain) bool {
	return d.TLS == nil || d.TLS.Names == nil || certCovers(d.TLS.Names, n)
}

// certCovers reports whether a certificate for names is valid for n: an
// exact name, or a wildcard "*.<parent>" for one label below the parent
// (RFC 6125 section 6.4.3, the form certificate authorities issue).
func certCovers(names []model.Domain, n model.Domain) bool {
	for _, c := range names {
		if c == n {
			return true
		}
		if parent, ok := strings.CutPrefix(string(c), "*."); ok {
			if label, rest, ok := strings.Cut(string(n), "."); ok && label != "" && rest == parent {
				return true
			}
		}
	}
	return false
}

// buildSiteDomain returns the per-domain site files of d, the include path
// of the shared server-level file (or nil), the include paths of the
// redirect files of the HTTP and HTTPS server (or nil), and the streaming
// locations (or nil).
func buildSiteDomain(s *Server, d *Domain, limit *Arg) (files []includeFile, site, httpRedirect, httpsRedirect *Arg, media *MediaData, err error) {
	e := d.Settings.Site
	mode := d.Settings.Mode.Value
	data := &SiteDomainData{
		Product:    mustArg("product", product.Name),
		Domain:     mustArg("server name", string(d.Name)),
		Mode:       mustArg("mode", string(mode)),
		HotlinkVar: siteVar("hotlink"),
		NameHash:   nameHash,
		Autoindex:  e.Autoindex.Value && mode == model.ModeNginx,
	}
	if userdirOn(d) {
		data.Userdir = &UserdirData{
			Exact:   mustArg("userdir", "/~"+string(d.User)),
			Prefix:  mustArg("userdir", "/~"+string(d.User)+"/"),
			Alias:   mustArg("userdir", d.UserDir+"/"),
			PHPPass: mustArg("php socket", "unix:"+d.PHPSocket),
			Snippet: mustArg("include", fcgiUserdirSnippet),
			Limit:   limit,
		}
		if t := d.Settings.PHP.FCGIReadTimeout.Value; t > 0 {
			data.Userdir.ReadTimeout = argPtr(mustArg("fastcgi read timeout", strconv.Itoa(t)+"s"))
		}
	}
	if exts := s.Site.Values().HotlinkExtensions; e.Hotlink.Value && len(exts) > 0 {
		data.Hotlink = argPtr(extRegex(exts))
	}
	if data.Hotlink != nil || data.Autoindex || data.Userdir != nil {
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
	// Streaming applies to files nginx serves: in hybrid mode only to the
	// extensions of the static list, so an admin who leaves "mp4" out to
	// have Apache (and its .htaccess) serve such files is not overruled.
	// In nginx mode the locations are nested in the default "location /",
	// where nginx checks them before the server's regex locations; so they
	// are left out whenever another location could be meant to control
	// such files: an application template (it replaces "location /"), or
	// client or admin rules with a location block.
	serves := func(ext string) bool {
		switch mode {
		case model.ModeHybrid:
			return slices.Contains(s.StaticExtensions, ext)
		case model.ModeNginx:
			app := d.Settings.AppTemplate.Value
			return (app == model.TemplateNone || app == "") && d.Client.CheckNoLocation() == nil && !adminHasLocation(d.Admin)
		}
		return false
	}
	m := &MediaData{Fallback: mustArg("fallback", "=404")}
	if mode == model.ModeHybrid {
		m.Fallback = mustArg("fallback", "@backend")
	}
	if e.MP4.Value && serves("mp4") {
		m.Locations = append(m.Locations, MediaLocation{Regex: rawArg(`\.mp4$`), Directive: mustArg("directive", "mp4")})
	}
	if e.FLV.Value && serves("flv") {
		m.Locations = append(m.Locations, MediaLocation{Regex: rawArg(`\.flv$`), Directive: mustArg("directive", "flv")})
	}
	if len(m.Locations) > 0 {
		media = m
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
		need = need || srv.Site != nil || srv.Redirect != nil || srv.Tuning != nil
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
		for _, inc := range []*Arg{srv.Redirect, srv.Site, srv.Tuning} {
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
