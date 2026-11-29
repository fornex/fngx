// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"maps"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fornex/fngx/internal/model"
)

// U-8: a www redirect only pairs names the domain has, in both directions,
// the parked domains included.
func TestWWWTargets(t *testing.T) {
	names := []model.Domain{"a.example", "www.a.example", "b.example", "www.c.example", "mail.a.example", "www.www.d.example", "www.d.example"}
	cases := map[model.WWWRedirect]map[model.Domain]model.Domain{
		model.WWWNone:   {},
		model.WWWToBare: {"www.a.example": "a.example", "www.www.d.example": "www.d.example"},
		// A name that starts with www. never gets a second one.
		model.WWWToWWW: {"a.example": "www.a.example"},
	}
	for w, want := range cases {
		if got := wwwTargets(names, w); !maps.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", w, got, want)
		}
	}
}

func TestSiteRender(t *testing.T) { // U-5, U-8
	r := newRenderer(t)
	e := goldenEnv()
	render := func(s Server, d Domain) map[string]string {
		t.Helper()
		return unitFiles(t, r, &s, &d)
	}
	vhost := func(files map[string]string, d model.Domain) string { return files[vhostPath(d)] }

	// HTTPS redirect without a certificate: nothing to redirect to.
	d := e.domain("example.com", model.ModeProxy)
	d.Settings.Site = siteEffective(model.SiteSettings{HTTPSRedirect: ptr(true)})
	files := render(e.baseServer(), d)
	if _, ok := files[redirectPath(d.Name, "http")]; ok || strings.Contains(vhost(files, d.Name), "redirect") {
		t.Errorf("redirect without a certificate:\n%v", files)
	}

	// Non-default ports are kept in the target (tests run on such ports).
	s := e.baseServer()
	s.HTTPPort, s.HTTPSPort = 8081, 8443
	s.Apache = &Apache{HTTP: e.apache}
	d.TLS = e.tls("example.com")
	d.Aliases = []model.Domain{"www.example.com"}
	d.Settings.Site = siteEffective(model.SiteSettings{HTTPSRedirect: ptr(true), WWWRedirect: ptr(model.WWWToBare)})
	files = render(s, d)
	if http := files[redirectPath(d.Name, "http")]; !strings.Contains(http, "set $fngx_redirect https://$host:8443;") ||
		!strings.Contains(http, "set $fngx_redirect https://example.com:8443;") {
		t.Errorf("http redirect:\n%s", http)
	}
	if https := files[redirectPath(d.Name, "https")]; !strings.Contains(https, "set $fngx_redirect https://example.com:8443;") ||
		strings.Contains(https, "$host:") {
		t.Errorf("https redirect:\n%s", https)
	}

	// www redirect without the other name: no file.
	d = e.domain("example.com", model.ModeNginx)
	d.Settings.Site = siteEffective(model.SiteSettings{WWWRedirect: ptr(model.WWWToWWW)})
	if files = render(e.baseServer(), d); files[redirectPath(d.Name, "http")] != "" {
		t.Errorf("www redirect without www name:\n%s", files[redirectPath(d.Name, "http")])
	}

	// Hotlink protection with an empty server list guards nothing.
	s = e.baseServer()
	s.Site = model.ServerSite{HotlinkExtensions: &[]model.Extension{}}
	d.Settings.Site = siteEffective(model.SiteSettings{Hotlink: ptr(true)})
	if files = render(s, d); files[siteDomainPath(d.Name)] != "" {
		t.Errorf("hotlink with no extensions:\n%s", files[siteDomainPath(d.Name)])
	}

	// Listing and streaming only where nginx serves files.
	for _, m := range []model.Mode{model.ModeProxy, model.ModeHybrid, model.ModeNginx} {
		d := e.domain("example.com", m)
		d.Settings.Site = siteEffective(model.SiteSettings{Autoindex: ptr(true), FLV: ptr(true)})
		files := render(e.baseServer(), d)
		v := vhost(files, d.Name)
		wantMedia := m != model.ModeProxy
		if got := strings.Contains(v, "        mp4;") && strings.Contains(v, "        flv;"); got != wantMedia {
			t.Errorf("%s: streaming locations %v, want %v:\n%s", m, got, wantMedia, v)
		}
		wantIndex := m == model.ModeNginx
		if got := strings.Contains(files[siteDomainPath(d.Name)], "autoindex on;"); got != wantIndex {
			t.Errorf("%s: autoindex %v, want %v", m, got, wantIndex)
		}
	}

	// The zero settings render no site file and no streaming.
	d = e.domain("example.com", model.ModeHybrid)
	files = render(e.baseServer(), d)
	for p := range files {
		if strings.Contains(p, "site") || strings.Contains(p, "redirect") {
			t.Errorf("unexpected file %s", p)
		}
	}
	if strings.Contains(vhost(files, d.Name), "mp4;") {
		t.Error("streaming with zero settings")
	}

	// N-6: a bad resolved value is refused.
	d.Settings.Site.WWWRedirect.Value = "sideways"
	if _, err := r.Domain(ptr(e.baseServer()), &d); err == nil {
		t.Error("bad www redirect accepted")
	}
	s = e.baseServer()
	s.Site = model.ServerSite{HotlinkExtensions: &[]model.Extension{"p g"}}
	if err := s.Validate(); err == nil {
		t.Error("bad hotlink extension accepted")
	}
}

// T-3: a custom template that leaves out the site helper is refused while
// the domain needs it, so a redirect or hotlink protection is never
// dropped silently.
func TestSiteIncludedCustom(t *testing.T) {
	text, err := Builtin("proxy.conf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(text), "{{- template \"site\" .}}\n", "", 1)
	if old == string(text) {
		t.Fatal("site helper not found in the built-in proxy template")
	}
	r, err := New(Config{Custom: fstest.MapFS{"proxy.conf.tmpl": {Data: []byte(old)}}})
	if err != nil {
		t.Fatal(err)
	}
	e := goldenEnv()
	s := e.baseServer()
	d := e.domain("example.com", model.ModeProxy)
	if _, err := r.Domain(&s, &d); err != nil {
		t.Errorf("domain without site features refused: %v", err)
	}
	d.Settings.Site = siteEffective(model.SiteSettings{Hotlink: ptr(true)})
	if _, err := r.Domain(&s, &d); err == nil || !strings.Contains(err.Error(), "site file") {
		t.Errorf("missing site include not refused: %v", err)
	}
}
