// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strings"
	"text/template"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
)

//go:embed templates/builtin
var builtinFS embed.FS

const builtinDir = "templates/builtin"

// firewallTemplates are the built-in firewall templates (S-5, S-6).
var firewallTemplates = template.Must(template.New("firewall").Funcs(funcs()).Option("missingkey=error").
	ParseFS(builtinFS, builtinDir+"/firewall/*.tmpl"))

// cacheTemplates are the built-in cache templates (C-1 to C-9).
var cacheTemplates = template.Must(template.New("cache").Funcs(funcs()).Option("missingkey=error").
	ParseFS(builtinFS, builtinDir+"/cache/*.tmpl"))

// TemplateExt is the file extension of vhost templates.
const TemplateExt = ".conf.tmpl"

// commonTemplate holds the helper templates every vhost template can call.
const commonTemplate = "common.tmpl"

// Config configures a Renderer.
type Config struct {
	// Custom holds the admin's own vhost templates (T-3), stored apart from
	// the built-in ones, for example os.DirFS("/etc/<product>/templates").
	// A file named <mode>.conf.tmpl replaces the built-in template of that
	// mode; a file apps/<name>.conf is an application template (T-2, T-3)
	// that replaces the built-in one of that name or adds a new one.
	// default.conf.tmpl and hostname.conf.tmpl replace the default servers
	// and the server's own name, and http/<name>.conf is an http-level file
	// (decision 95). nil means built-in templates only.
	Custom fs.FS
}

// AppExt is the file extension of application templates.
const AppExt = ".conf"

// appsDir is the directory of application templates, among the built-in
// templates and in Config.Custom.
const appsDir = "apps"

// Renderer turns server and domain input into nginx configuration files
// for internal/apply (A-4). It is safe for concurrent use.
type Renderer struct {
	main     *template.Template
	vhost    map[model.Mode]*template.Template
	custom   map[model.Mode]bool
	blocked  *template.Template // U-16
	services *template.Template // M-2
	hostname *template.Template // M-2
	defaults *template.Template
	// own holds the admin's default.conf.tmpl and hostname.conf.tmpl,
	// inserts the admin's http-level files, by name (decision 95).
	own     map[string]ownTemplate
	inserts map[string]insert
	// apps holds the application templates (T-2): the built-in ones,
	// replaced or added to by the admin's (T-3).
	apps      map[model.TemplateName]string
	customApp map[model.TemplateName]bool
}

func funcs() template.FuncMap {
	return template.FuncMap{"q": quoteFunc, "join": joinFunc, "burst": burstFunc}
}

func modes() []model.Mode { return []model.Mode{model.ModeProxy, model.ModeHybrid, model.ModeNginx} }

// New parses the built-in templates and the custom ones in cfg.Custom.
func New(cfg Config) (*Renderer, error) {
	common, err := builtinFS.ReadFile(builtinDir + "/" + commonTemplate)
	if err != nil {
		return nil, err
	}
	base, err := template.New(commonTemplate).Funcs(funcs()).Option("missingkey=error").Parse(string(common))
	if err != nil {
		return nil, fmt.Errorf("render: built-in %s: %w", commonTemplate, err)
	}
	mainText, err := builtinFS.ReadFile(builtinDir + "/main.conf.tmpl")
	if err != nil {
		return nil, err
	}
	mainTpl, err := template.Must(base.Clone()).New("main.conf.tmpl").Parse(string(mainText))
	if err != nil {
		return nil, fmt.Errorf("render: built-in main.conf.tmpl: %w", err)
	}
	blockedText, err := builtinFS.ReadFile(builtinDir + "/" + blockedTemplate)
	if err != nil {
		return nil, err
	}
	blockedTpl, err := template.Must(base.Clone()).New(blockedTemplate).
		Funcs(template.FuncMap{"blockedMarker": func() string { return blockedMarker }}).Parse(string(blockedText))
	if err != nil {
		return nil, fmt.Errorf("render: built-in %s: %w", blockedTemplate, err)
	}
	servicesText, err := builtinFS.ReadFile(builtinDir + "/" + servicesTemplate)
	if err != nil {
		return nil, err
	}
	servicesTpl, err := template.Must(base.Clone()).New(servicesTemplate).Parse(string(servicesText))
	if err != nil {
		return nil, fmt.Errorf("render: built-in %s: %w", servicesTemplate, err)
	}
	hostnameText, err := builtinFS.ReadFile(builtinDir + "/" + hostnameTemplate)
	if err != nil {
		return nil, err
	}
	hostnameTpl, err := template.Must(base.Clone()).New(hostnameTemplate).Parse(string(hostnameText))
	if err != nil {
		return nil, fmt.Errorf("render: built-in %s: %w", hostnameTemplate, err)
	}
	defaultText, err := builtinFS.ReadFile(builtinDir + "/" + DefaultTemplate)
	if err != nil {
		return nil, err
	}
	defaultTpl, err := template.Must(base.Clone()).New(DefaultTemplate).Parse(string(defaultText))
	if err != nil {
		return nil, fmt.Errorf("render: built-in %s: %w", DefaultTemplate, err)
	}
	r := &Renderer{main: mainTpl, vhost: map[model.Mode]*template.Template{}, custom: map[model.Mode]bool{}, blocked: blockedTpl,
		services: servicesTpl, hostname: hostnameTpl, defaults: defaultTpl, own: map[string]ownTemplate{}}

	customText := map[model.Mode]string{}
	if cfg.Custom != nil {
		entries, err := fs.ReadDir(cfg.Custom, ".")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("render: custom templates: %w", err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, TemplateExt) {
				continue
			}
			if name == DefaultTemplate || name == HostnameTemplate {
				var o ownTemplate
				data, err := fs.ReadFile(cfg.Custom, name)
				if err == nil {
					o.tpl, err = template.Must(base.Clone()).New(name).Parse(string(data))
				}
				o.err = err
				r.own[name] = o
				continue
			}
			m, err := model.ParseMode(strings.TrimSuffix(name, TemplateExt))
			if err != nil {
				return nil, fmt.Errorf("render: custom template %q: name must be <mode>%s, %s or %s: %w", name, TemplateExt, DefaultTemplate, HostnameTemplate, err)
			}
			data, err := fs.ReadFile(cfg.Custom, name)
			if err != nil {
				return nil, fmt.Errorf("render: custom template %q: %w", name, err)
			}
			customText[m] = string(data)
		}
	}
	for _, m := range modes() {
		name := string(m) + TemplateExt
		text, ok := customText[m]
		if !ok {
			b, err := builtinFS.ReadFile(builtinDir + "/" + name)
			if err != nil {
				return nil, err
			}
			text = string(b)
		}
		t, err := template.Must(base.Clone()).New(name).Parse(text)
		if err != nil {
			src := "built-in"
			if ok {
				src = "custom"
			}
			return nil, fmt.Errorf("render: %s template %s: %w", src, name, err)
		}
		r.vhost[m] = t
		r.custom[m] = ok
	}
	if r.apps, err = readApps(builtinFS, builtinDir+"/"+appsDir); err != nil {
		return nil, fmt.Errorf("render: built-in application templates: %w", err)
	}
	r.customApp = map[model.TemplateName]bool{}
	if cfg.Custom != nil {
		own, err := readApps(cfg.Custom, appsDir)
		if err != nil {
			return nil, fmt.Errorf("render: custom application templates: %w", err)
		}
		for n, text := range own {
			r.apps[n] = text
			r.customApp[n] = true
		}
		if r.inserts, err = readInserts(cfg.Custom); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// readApps reads the application templates <name>.conf in dir of fsys. A
// missing directory holds none; files with other suffixes are ignored.
// The texts are checked like admin texts (N-6) when a server is
// validated.
func readApps(fsys fs.FS, dir string) (map[model.TemplateName]string, error) {
	out := map[model.TemplateName]string{}
	entries, err := fs.ReadDir(fsys, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, AppExt) {
			continue
		}
		n, err := model.ParseTemplateName(strings.TrimSuffix(name, AppExt))
		if err != nil || n == model.TemplateNone {
			return nil, fmt.Errorf("%q: name must be <template>%s with a valid template name other than %q", name, AppExt, model.TemplateNone)
		}
		data, err := fs.ReadFile(fsys, dir+"/"+name)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		out[n] = string(data)
	}
	return out, nil
}

// AppTemplates lists the application templates a domain can select
// (T-4): the built-in ones and the admin's, sorted.
func (r *Renderer) AppTemplates() []model.TemplateName {
	out := make([]model.TemplateName, 0, len(r.apps))
	for n := range r.apps {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// IsCustomApp reports whether application template n is the admin's own
// in the custom directory (T-3), either new or replacing the built-in one
// of that name. Templates passed in Server.AppTemplates are not known
// here.
func (r *Renderer) IsCustomApp(n model.TemplateName) bool { return r.customApp[n] }

// withApps returns s with the renderer's application templates; those in
// s.AppTemplates take precedence. s itself is not changed.
func (r *Renderer) withApps(s *Server) *Server {
	c := *s
	c.AppTemplates = make(map[model.TemplateName]string, len(r.apps)+len(s.AppTemplates))
	for n, text := range r.apps {
		c.AppTemplates[n] = text
	}
	for n, text := range s.AppTemplates {
		c.AppTemplates[n] = text
	}
	return &c
}

// IsCustom reports whether mode m uses the admin's own template (T-3).
func (r *Renderer) IsCustom(m model.Mode) bool { return r.custom[m] }

// Builtin returns the text of a built-in template, so that the admin can
// copy it as a starting point (T-3). name is "<mode>.conf.tmpl",
// "common.tmpl" or "main.conf.tmpl".
//
// An application template is named "apps/<template>.conf".
func Builtin(name string) ([]byte, error) {
	if dir, file := path.Split(name); dir == appsDir+"/" && strings.HasSuffix(file, AppExt) {
		return builtinFS.ReadFile(builtinDir + "/" + name)
	}
	if path.Base(name) != name || !strings.HasSuffix(name, ".tmpl") {
		return nil, fmt.Errorf("render: no built-in template %q", name)
	}
	return builtinFS.ReadFile(builtinDir + "/" + name)
}

// Common returns the files shared by all domains: the main file, the
// snippets and the application templates. They depend only on s, so a
// change of one domain never needs them regenerated. A broken shared
// template of the admin's is replaced as All does, without a report.
func (r *Renderer) Common(s *Server) ([]apply.File, error) {
	s = r.withApps(s)
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("render: server: %w", err)
	}
	files, _, err := r.common(s)
	return files, err
}

func (r *Renderer) common(s *Server) ([]apply.File, []TemplateError, error) {
	files, broken, err := r.sharedFiles(s)
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	if err := r.main.Execute(&buf, buildMain(s, files)); err != nil {
		return nil, nil, fmt.Errorf("render: main file: %w", err)
	}
	files = append(files, apply.File{Path: mainFile, Data: buf.Bytes()})
	fw := buildFirewallHTTP(s)
	for _, f := range []struct{ path, tmpl string }{{fwHTTPFile, "http.conf.tmpl"}, {fwServerFile, "server.conf.tmpl"}} {
		text, err := execFirewall(f.tmpl, fw)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, apply.File{Path: f.path, Data: []byte(text)})
	}
	text, err := execCache("http.conf.tmpl", buildCacheHTTP(s))
	if err != nil {
		return nil, nil, err
	}
	files = append(files, apply.File{Path: cacheHTTPFile, Data: []byte(text)})
	stateText, err := execState("http.conf.tmpl", buildStateHTTP(s))
	if err != nil {
		return nil, nil, err
	}
	files = append(files, apply.File{Path: stateHTTPFile, Data: []byte(stateText)})
	ms, err := buildModSecHTTP(s)
	if err != nil {
		return nil, nil, err
	}
	if ms != nil {
		files = append(files, apply.File{Path: modsecHTTPFile, Data: ms})
	}
	for _, p := range []string{proxySnippet, fcgiSnippet} {
		data, err := builtinFS.ReadFile(builtinDir + "/" + p)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, apply.File{Path: p, Data: data})
		if p == fcgiSnippet {
			u, err := userdirFastCGI(data)
			if err != nil {
				return nil, nil, err
			}
			files = append(files, apply.File{Path: fcgiUserdirSnippet, Data: u})
		}
	}
	names := make([]model.TemplateName, 0, len(s.AppTemplates))
	for n := range s.AppTemplates {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		text := s.AppTemplates[n]
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		files = append(files, apply.File{Path: appPath(n), Data: []byte(text)})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, broken, nil
}

// Domain renders one domain into an apply unit whose ID is the domain name
// (N-4). The server input is validated as well; to render many domains use
// All, which validates it once.
func (r *Renderer) Domain(s *Server, d *Domain) (apply.Unit, error) {
	s = r.withApps(s)
	if err := s.Validate(); err != nil {
		return apply.Unit{}, fmt.Errorf("render: server: %w", err)
	}
	return r.domain(s, d, nil)
}

func (r *Renderer) domain(s *Server, d *Domain, buf *bytes.Buffer) (apply.Unit, error) {
	if err := d.Validate(s); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %w", d.Name, err)
	}
	if buf == nil {
		buf = new(bytes.Buffer)
	}
	buf.Reset()
	if d.Settings.State.Blocked {
		// U-16: nothing of the mode, the firewall or the rules is rendered.
		if err := r.renderBlocked(s, d, buf); err != nil {
			return apply.Unit{}, fmt.Errorf("render: domain %q: %w", d.Name, err)
		}
		return apply.Unit{ID: string(d.Name), Files: []apply.File{{Path: vhostPath(d.Name), Data: bytes.Clone(buf.Bytes())}}}, nil
	}
	v, extra, err := buildVhost(s, d)
	if err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %w", d.Name, err)
	}
	buf.Reset()
	if err := r.vhost[d.Settings.Mode.Value].Execute(buf, v); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %w", d.Name, err)
	}
	if err := checkFirewallIncluded(buf.Bytes(), v); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %s template: %w", d.Name, d.Settings.Mode.Value, err)
	}
	if err := checkAppNoPass(s, d); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %w", d.Name, err)
	}
	if err := checkCacheIncluded(buf.Bytes(), v); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %s template: %w", d.Name, d.Settings.Mode.Value, err)
	}
	if err := checkLimitIncluded(buf.Bytes(), v); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %s template: %w", d.Name, d.Settings.Mode.Value, err)
	}
	if err := checkBackendBind(buf.Bytes(), v); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %s template: %w", d.Name, d.Settings.Mode.Value, err)
	}
	if err := checkSiteIncluded(buf.Bytes(), v); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %s template: %w", d.Name, d.Settings.Mode.Value, err)
	}
	if err := checkModSecIncluded(buf.Bytes(), v); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %s template: %w", d.Name, d.Settings.Mode.Value, err)
	}
	// After the checks of the mode template, which look at its text only.
	if err := r.renderServices(s, d, v, buf); err != nil {
		return apply.Unit{}, fmt.Errorf("render: domain %q: %w", d.Name, err)
	}
	u := apply.Unit{ID: string(d.Name), Files: make([]apply.File, 0, 1+len(extra))}
	u.Files = append(u.Files, apply.File{Path: vhostPath(d.Name), Data: bytes.Clone(buf.Bytes())})
	for _, f := range extra {
		u.Files = append(u.Files, apply.File{Path: f.path, Data: []byte(f.data)})
	}
	sort.Slice(u.Files, func(i, j int) bool { return u.Files[i].Path < u.Files[j].Path })
	return u, nil
}

// DomainError is a domain that could not be rendered.
type DomainError struct {
	Domain model.Domain
	Err    error
}

func (e DomainError) Error() string { return e.Err.Error() }

// Result is the output of All.
type Result struct {
	// Change holds the common files and one unit per rendered domain, in
	// a deterministic order (units sorted by vhost file name). It is a full change (apply.Change.Full) only
	// if every domain rendered; otherwise it is incremental, so that the
	// live configuration of a failed domain is kept instead of removed
	// (N-4), and the caller must remove deleted domains itself.
	Change apply.Change
	// Failed lists the domains that were not rendered, sorted by name.
	Failed []DomainError
	// Broken lists the admin's shared templates that cannot be used
	// (decision 95). Change has the built-in text instead, or nothing for
	// an http-level file; Server.KeepShared puts another text there.
	Broken []TemplateError
	// Warnings lists server names used by more than one domain. For
	// domains on the same address nginx accepts that with a "conflicting
	// server name" warning and only one of the server blocks gets the name
	// (assumption: the first in file order; the warning names that domain
	// first). It also lists the domains and dedicated addresses whose
	// Apache virtual host is on an address Apache does not listen on
	// (backendAddr): they are passed to Apache's own address.
	Warnings []string
}

// backendWarning returns a warning when d is passed to Apache, in proxy
// or hybrid mode or for its service subdomains, and its Apache virtual
// host is on an address Apache does not listen on, or "". A blocked
// domain is never passed to Apache, and the HTTPS address only matters
// with a certificate.
func backendWarning(s *Server, d *Domain) string {
	mode := d.Settings.Mode.Value
	if s.Apache == nil || d.Settings.State.Blocked ||
		mode != model.ModeProxy && mode != model.ModeHybrid && len(d.ServiceSubdomains) == 0 {
		return ""
	}
	var parts []string
	for _, ap := range []netip.AddrPort{s.Apache.HTTP, s.Apache.HTTPS} {
		if !ap.IsValid() || ap == s.Apache.HTTPS && d.TLS == nil {
			continue
		}
		if to, _, miss := backendAddr(s, ap, vhostAddrs(d)); miss.IsValid() {
			parts = append(parts, fmt.Sprintf("%s (passed to %s instead)", miss, to))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("domain %q: Apache does not listen on the address of its virtual host, so Apache cannot serve it: %s",
		d.Name, strings.Join(parts, ", "))
}

// defaultWarnings returns a warning for every dedicated address Apache
// does not listen on: requests with an unknown name there go to Apache's
// own address.
func defaultWarnings(s *Server) []string {
	if s.Apache == nil {
		return nil
	}
	var out []string
	for _, ip := range sortedAddrs(s.Dedicated) {
		if to, _, miss := backendAddr(s, s.Apache.HTTP, []netip.Addr{ip}); miss.IsValid() {
			out = append(out, fmt.Sprintf("dedicated address %s: Apache does not listen on %s; requests for unknown names there are passed to %s instead",
				ip, miss, to))
		}
	}
	return out
}

// All renders the complete configuration: common files and every domain.
// An invalid server input fails the whole call; an invalid domain only
// fails that domain.
func (r *Renderer) All(s *Server, domains []Domain) (*Result, error) {
	s = r.withApps(s)
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("render: server: %w", err)
	}
	common, broken, err := r.common(s)
	if err != nil {
		return nil, err
	}
	order := make([]int, len(domains))
	for i := range order {
		order[i] = i
	}
	// Sort by vhost file name: nginx reads "vhosts/*.conf" in that order
	// (glob(3) sorts), which decides which block keeps a duplicate name.
	// It differs from sorting by name: "a.com-x.net.conf" < "a.com.conf".
	sort.SliceStable(order, func(a, b int) bool {
		return vhostPath(domains[order[a]].Name) < vhostPath(domains[order[b]].Name)
	})

	res := &Result{Change: apply.Change{Common: common, Units: make([]apply.Unit, 0, len(domains))}, Broken: broken}
	res.Warnings = defaultWarnings(s)
	owner := make(map[model.Domain]model.Domain, len(domains)*2)
	// hostname.conf comes before vhosts/*.conf, so nginx gives it a name
	// both have (M-2).
	const hostnameOwner = "the server's hostname"
	if buildHostname(s) != nil {
		owner[s.Hostname.Name] = hostnameOwner
	}
	fwVars := map[string]model.Domain{}
	hashes := map[string]model.Domain{}
	var buf bytes.Buffer
	for i, idx := range order {
		d := &domains[idx]
		if i > 0 && d.Name == domains[order[i-1]].Name {
			res.Failed = append(res.Failed, DomainError{d.Name, fmt.Errorf("render: domain %q listed more than once", d.Name)})
			continue
		}
		if len(d.Settings.Firewall.Deny.Value) > 0 {
			// The address list variable is global in nginx (S-6 row 26).
			v := fwDomainVar(d.Name).String()
			if prev, ok := fwVars[v]; ok {
				res.Failed = append(res.Failed, DomainError{d.Name, fmt.Errorf("render: domain %q: firewall variable %s already used by %q", d.Name, v, prev)})
				continue
			}
			fwVars[v] = d.Name
		}
		// Cache zones and expiry variables are global in nginx (C-1, C-6).
		h := ""
		if usesDomainHash(s, d) {
			h = domainHash(d.Name)
			if prev, ok := hashes[h]; ok {
				res.Failed = append(res.Failed, DomainError{d.Name, fmt.Errorf("render: domain %q: cache names %s already used by %q", d.Name, h, prev)})
				continue
			}
		}
		u, err := r.domain(s, d, &buf)
		if err != nil {
			res.Failed = append(res.Failed, DomainError{d.Name, err})
			continue
		}
		res.Change.Units = append(res.Change.Units, u)
		if w := backendWarning(s, d); w != "" {
			res.Warnings = append(res.Warnings, w)
		}
		if w := domLogWarning(s, d, vhostData(u, d.Name)); w != "" {
			res.Warnings = append(res.Warnings, w)
		}
		if h != "" {
			hashes[h] = d.Name
		}
		names := append([]model.Domain{d.Name}, d.Aliases...)
		names = append(names, d.ServiceSubdomains...)
		if d.Settings.State.Blocked {
			names = append(names, d.ServiceNames...)
		}
		for _, n := range names {
			if prev, ok := owner[n]; ok && prev != d.Name {
				res.Warnings = append(res.Warnings, fmt.Sprintf("server name %q is used by both %q and %q", n, prev, d.Name))
				continue
			}
			owner[n] = d.Name
		}
	}
	res.Change.Full = len(res.Failed) == 0
	return res, nil
}
