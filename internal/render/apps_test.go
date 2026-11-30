// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fornex/fngx/internal/cms"
	"github.com/fornex/fngx/internal/model"
)

// builtinApps are the built-in application templates (T-2; customer
// decision of 30.11.2026 for wordpress-multisite).
var builtinApps = []model.TemplateName{
	"drupal", "drupal7", "joomla", "laravel", "opencart", "react", "wordpress", "wordpress-multisite",
}

// appCases render an nginx-mode domain with each built-in application
// template, and one domain per template family with the features that
// interact with it: TLS and HTTP/3, the FastCGI cache with browser
// expiry, the request limit, redirects and hotlink protection, the
// firewall, admin rules and client locations (Q-1). TestGoldenVhosts
// compares them with golden files and TestIntegrationGoldenCases runs
// nginx -t on each with the template's text in apps/.
var appCases = func() []renderCase {
	var out []renderCase
	for _, app := range builtinApps {
		out = append(out, renderCase{"nginx-app-" + string(app), func(_ testing.TB, e *env) (Server, Domain) {
			d := e.domain("example.com", model.ModeNginx)
			d.Settings.AppTemplate.Value = app
			return e.baseServer(), d
		}})
	}
	full := func(app model.TemplateName) func(t testing.TB, e *env) (Server, Domain) {
		return func(t testing.TB, e *env) (Server, Domain) {
			s := e.baseServer()
			s.Cache = model.ServerCache{FastCGI: ptr(true)}
			s.Site = model.ServerSite{HotlinkExtensions: &[]model.Extension{"png", "jpg"}}
			d := e.domain("example.org", model.ModeNginx)
			d.Aliases = []model.Domain{"www.example.org"}
			d.TLS = e.tls("example.org")
			d.Settings.AppTemplate.Value = app
			d.Admin = adminRules
			d.Client = clientRules(t)
			d.Settings.Site = siteEffective(model.SiteSettings{
				HTTPSRedirect: ptr(true), WWWRedirect: ptr(model.WWWToBare), Hotlink: ptr(true), MP4: ptr(true),
			})
			d.Settings.State.RequestLimited = true
			withCache(&d, s.Cache, model.Settings{Cache: ptr(true), CacheSettings: model.CacheSettings{
				StaticExpires: ptr(model.Expiry("7d")),
			}})
			return s, d
		}
	}
	for _, app := range []model.TemplateName{"wordpress", "joomla", "drupal", "laravel", "opencart", "react"} {
		out = append(out, renderCase{"nginx-app-" + string(app) + "-full", full(app)})
	}
	return out
}()

func init() { cases = append(cases, appCases...) }

// TestBuiltinApps checks the set of built-in application templates: every
// template CMS detection suggests exists (T-10), each can be read as a
// starting point (T-3), and none passes requests to a backend, which the
// request limit of a domain could not cover (U-14).
func TestBuiltinApps(t *testing.T) { // T-2, T-3, T-10, U-14
	r := newRenderer(t)
	if got := r.AppTemplates(); !slices.Equal(got, builtinApps) {
		t.Fatalf("built-in application templates %v, want %v", got, builtinApps)
	}
	for _, n := range []model.TemplateName{cms.TemplateWordPress, cms.TemplateJoomla, cms.TemplateDrupal, cms.TemplateDrupal7, cms.TemplateLaravel, cms.TemplateOpenCart, cms.TemplateReact} {
		if !slices.Contains(builtinApps, n) {
			t.Errorf("CMS detection suggests %q, which is not a built-in template", n)
		}
	}
	for _, n := range builtinApps {
		text, err := Builtin("apps/" + string(n) + ".conf")
		if err != nil {
			t.Fatal(err)
		}
		if r.IsCustomApp(n) {
			t.Errorf("%s: reported as custom", n)
		}
		stmts, _, err := scanConf(string(text))
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		for _, st := range stmts {
			if len(st.words) > 0 && (slices.Contains(passDirectives, st.words[0]) || st.words[0] == "include" || st.words[0] == "root" || st.words[0] == "alias") {
				t.Errorf("%s: has %s", n, st.words[0])
			}
		}
		if !strings.Contains(string(text), "https://") {
			t.Errorf("%s: links no source", n)
		}
	}
	for _, bad := range []string{"apps/../nginx.conf.tmpl", "apps/x/y.conf", "apps/missing.conf"} {
		if _, err := Builtin(bad); err == nil {
			t.Errorf("Builtin(%q): no error", bad)
		}
	}
}

// TestCustomApps: the admin's templates in apps/ of the custom directory
// replace a built-in one or add a new one (T-3); the server's own map
// takes precedence over both.
func TestCustomApps(t *testing.T) { // T-3, T-4
	custom := fstest.MapFS{
		"apps/wordpress.conf": {Data: []byte("location / { try_files $uri /index.php?$args; }\n")},
		"apps/shop.conf":      {Data: []byte("location / { try_files $uri /shop.php; }\n")},
		"apps/notes.txt":      {Data: []byte("ignored")},
	}
	r, err := New(Config{Custom: custom})
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsCustomApp("wordpress") || !r.IsCustomApp("shop") || r.IsCustomApp("joomla") {
		t.Error("IsCustomApp")
	}
	if !slices.Contains(r.AppTemplates(), "shop") {
		t.Error("custom template not listed")
	}
	e := goldenEnv()
	s := e.baseServer()
	s.AppTemplates = map[model.TemplateName]string{"joomla": "location / { try_files $uri /j.php; }\n"}
	files, err := r.Common(&s)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"apps/wordpress.conf": "/index.php?$args; }",
		"apps/shop.conf":      "/shop.php;",
		"apps/joomla.conf":    "/j.php;",
		"apps/drupal.conf":    "@drupal",
	}
	for _, f := range files {
		if w, ok := want[f.Path]; ok {
			if !strings.Contains(string(f.Data), w) {
				t.Errorf("%s: %q lacks %q", f.Path, f.Data, w)
			}
			delete(want, f.Path)
		}
	}
	if len(want) > 0 {
		t.Errorf("missing files: %v", want)
	}
	d := e.domain("example.com", model.ModeNginx)
	d.Settings.AppTemplate.Value = "shop"
	u, err := r.Domain(&s, &d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(u.Files[0].Data), "include apps/shop.conf;") {
		t.Errorf("custom template not included:\n%s", u.Files[0].Data)
	}

	for name, fsys := range map[string]fstest.MapFS{
		"reserved name": {"apps/none.conf": {Data: []byte("")}},
		"invalid name":  {"apps/Shop.conf": {Data: []byte("")}},
	} {
		if _, err := New(Config{Custom: fsys}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	bad := fstest.MapFS{"apps/bad.conf": {Data: []byte("location / {\x00}")}}
	rb, err := New(Config{Custom: bad})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rb.Common(&s); err == nil {
		t.Error("template with a NUL byte accepted")
	}
}

// TestAppLocationsReserved: a client location with the path or name of a
// location of the selected application template is refused with a clear
// error instead of failing nginx -t for the domain (T-7, T-9).
func TestAppLocationsReserved(t *testing.T) { // T-2, T-7, T-9
	r := newRenderer(t)
	e := goldenEnv()
	s := e.baseServer()
	for _, c := range []struct {
		app   model.TemplateName
		rules string
		ok    bool
	}{
		{"joomla", "location /api/ { return 404; }", false},
		{"joomla", "location ^~ /api/ { return 404; }", false},
		{"joomla", "location = /configuration.php { return 404; }", false},
		{"joomla", "location /api/v2/ { return 404; }", true},
		{"wordpress", "location = /wp-config.php { return 404; }", false},
		{"opencart", "location /system/ { return 404; }", false},
		{"opencart", "location ~ \\.php$ { return 404; }", true},
		{"wordpress", "location /api/ { return 404; }", true},
	} {
		d := e.domain("example.com", model.ModeNginx)
		d.Settings.AppTemplate.Value = c.app
		d.Client = parseClientRules(t, c.rules)
		_, err := r.Domain(&s, &d)
		if c.ok && err != nil || !c.ok && (err == nil || !strings.Contains(err.Error(), "defined by the template")) {
			t.Errorf("%s with %q: %v", c.app, c.rules, err)
		}
	}
}
