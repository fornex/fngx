// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fornex/fngx/internal/model"
)

func unitFiles(t *testing.T, r *Renderer, s *Server, d *Domain) map[string]string {
	t.Helper()
	u, err := r.Domain(s, d)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range u.Files {
		out[f.Path] = string(f.Data)
	}
	return out
}

// TestCacheFilesOnlyWhenNeeded_C2: no cache files while the cache and the
// expiry are off, and none while the server does not allow the kind, even
// when the resolved setting says on (C-2, C-3).
func TestCacheFilesOnlyWhenNeeded_C2(t *testing.T) {
	e := goldenEnv()
	r := newRenderer(t)
	s := e.baseServer()
	d := e.domain("example.com", model.ModeProxy)
	if f := unitFiles(t, r, &s, &d); len(f) != 1 {
		t.Fatalf("plain domain: %d files", len(f))
	}
	d.Settings.Cache = model.Resolved[bool]{Value: true, From: model.LayerDomain}
	if f := unitFiles(t, r, &s, &d); len(f) != 1 {
		t.Fatalf("cache on without the server switch: %v", f)
	}
	s.Cache.FastCGI = ptr(true)
	if f := unitFiles(t, r, &s, &d); len(f) != 1 {
		t.Fatalf("proxy domain with only the FastCGI cache allowed: %v", f)
	}
	s.Cache.Proxy = ptr(true)
	f := unitFiles(t, r, &s, &d)
	if len(f) != 3 || !strings.Contains(f[cacheDomainPath(d.Name)], "proxy_cache ") ||
		!strings.Contains(f[cacheDomainHTTPPath(d.Name)], "proxy_cache_path /var/cache/fngx/example.com ") {
		t.Fatalf("cache on: %v", f)
	}
	if strings.Contains(f[cacheDomainPath(d.Name)], "expires") {
		t.Error("expiry without the setting")
	}

	// Expiry alone: no cache directives, no cache path.
	d.Settings.Cache.Value = false
	d.Settings.CacheTuning = model.Resolve(model.Server{}, model.Settings{}, model.Settings{
		CacheSettings: model.CacheSettings{StaticExpires: ptr(model.Expiry("1h"))},
	}).CacheTuning
	f = unitFiles(t, r, &s, &d)
	if len(f) != 3 || strings.Contains(f[cacheDomainPath(d.Name)], "proxy_cache") ||
		strings.Contains(f[cacheDomainHTTPPath(d.Name)], "cache_path") || !strings.Contains(f[cacheDomainPath(d.Name)], "expires $fngx_expires_") {
		t.Fatalf("expiry only: %v", f)
	}
	// Without static extensions there is nothing to expire.
	s.StaticExtensions = nil
	if f := unitFiles(t, r, &s, &d); len(f) != 1 {
		t.Fatalf("expiry without extensions: %v", f)
	}
}

func TestCacheRefused_N6(t *testing.T) {
	e := goldenEnv()
	r := newRenderer(t)
	s := e.baseServer()
	s.Cache = model.ServerCache{Proxy: ptr(true)}

	d := e.domain("example.com", model.ModeProxy)
	withCache(&d, s.Cache, model.Settings{Cache: ptr(true)})
	noDir := s
	noDir.CacheDir = ""
	if _, err := r.Domain(&noDir, &d); err == nil || !strings.Contains(err.Error(), "cache directory") {
		t.Errorf("no cache directory: %v", err)
	}
	badDir := s
	badDir.CacheDir = "/var/cache/a b"
	if _, err := r.Domain(&badDir, &d); err == nil {
		t.Error("cache directory with a space accepted")
	}
	badSrv := s
	badSrv.Cache.SessionCookies = ptr([]model.CookieName{`a"; } server {`})
	if _, err := r.Common(&badSrv); err == nil {
		t.Error("hostile cookie name accepted")
	}

	// Resolved values that skipped validation.
	bad := d
	bad.Settings.CacheTuning.Valid.Value = "1h; include /etc/passwd"
	if _, err := r.Domain(&s, &bad); err == nil {
		t.Error("hostile cache_valid accepted")
	}
	bad = d
	bad.Settings.CacheTuning.StaticExpires.Value = "1y"
	if _, err := r.Domain(&s, &bad); err == nil {
		t.Error("invalid expiry accepted")
	}

	// A client "expires" at server level would make nginx refuse the
	// second one.
	exp := e.domain("example.net", model.ModeProxy)
	withCache(&exp, s.Cache, model.Settings{CacheSettings: model.CacheSettings{StaticExpires: ptr(model.Expiry("7d"))}})
	exp.Client = clientSimpleRules(t) // has "expires 1h;"
	if _, err := r.Domain(&s, &exp); err == nil || !strings.Contains(err.Error(), "static_expires") {
		t.Errorf("client expires conflict: %v", err)
	}
	// In a location it is the client's override, which nginx accepts.
	loc := e.domain("example.org", model.ModeNginx)
	withCache(&loc, s.Cache, model.Settings{CacheSettings: model.CacheSettings{StaticExpires: ptr(model.Expiry("7d"))}})
	loc.Client = clientRules(t)
	if _, err := r.Domain(&s, &loc); err != nil {
		t.Errorf("client expires in a location: %v", err)
	}
}

func TestSessionCookieRegex_C7(t *testing.T) {
	for c, want := range map[model.CookieName]string{
		"PHPSESSID":             `"~(?:^|;\\s*)PHPSESSID="`,
		"wordpress_logged_in_*": `"~(?:^|;\\s*)wordpress_logged_in_[^=;\\s]*="`,
		"my.app-x":              `"~(?:^|;\\s*)my\\.app-x="`,
	} {
		if got := sessionCookieRegex(c).String(); got != want {
			t.Errorf("%s: %s, want %s", c, got, want)
		}
	}
}

// TestCustomTemplateWithoutCache_C1: a custom template that leaves out a
// cache helper is refused while the domain uses the cache, and accepted
// while it does not.
func TestCustomTemplateWithoutCache_C1(t *testing.T) {
	server := `{{template "firewall_http" .}}{{template "cache_http" .}}
{{- range .Servers}}
server {
{{- template "listen" .}}
    root {{$.Root}};
{{- template "firewall" .}}
{{- template "cache" .}}
    location / {
{{- template "proxy" .}}
    }
}
{{- end}}
`
	e := goldenEnv()
	s := e.baseServer()
	s.Cache = model.ServerCache{Proxy: ptr(true)}
	on := e.domain("example.com", model.ModeProxy)
	on.TLS = e.tls("example.com")
	withCache(&on, s.Cache, model.Settings{Cache: ptr(true)})
	off := e.domain("example.net", model.ModeProxy)
	for name, tc := range map[string]struct {
		text string
		ok   bool
	}{
		"complete":       {server, true},
		"no cache_http":  {strings.Replace(server, `{{template "cache_http" .}}`, "", 1), false},
		"no cache":       {strings.Replace(server, `{{- template "cache" .}}`, "", 1), false},
		"only in HTTP":   {strings.Replace(server, `{{- template "cache" .}}`, `{{- if not .TLS}}{{template "cache" .}}{{end}}`, 1), false},
		"http part late": {strings.Replace(server, `{{template "cache_http" .}}`, "", 1) + `{{template "cache_http" .}}`, false},
		"in a location":  {strings.Replace(strings.Replace(server, `{{- template "cache" .}}`, "", 1), `    location / {`, `    location / {{"{"}}{{template "cache" .}}`, 1), false},
	} {
		r, err := New(Config{Custom: fstest.MapFS{"proxy.conf.tmpl": {Data: []byte(tc.text)}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Domain(&s, &on); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
		// Without the cache the helpers print nothing, so their absence
		// is not an error.
		if _, err := r.Domain(&s, &off); err != nil {
			t.Errorf("%s, cache off: %v", name, err)
		}
	}
}
