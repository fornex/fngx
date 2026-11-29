// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// U-5: userdir only in nginx mode, only with the owner's directory known,
// and only for the owner.
func TestUserdirRender(t *testing.T) {
	r := newRenderer(t)
	e := goldenEnv()
	s := e.baseServer()
	for _, c := range []struct {
		mode    model.Mode
		userDir string
		on      bool
		want    bool
	}{
		{model.ModeNginx, "/home/alice/public_html", true, true},
		{model.ModeNginx, "/home/alice/public_html", false, false},
		{model.ModeNginx, "", true, false},
		{model.ModeHybrid, "/home/alice/public_html", true, false},
		{model.ModeProxy, "/home/alice/public_html", true, false},
	} {
		d := e.domain("example.com", c.mode)
		d.UserDir = c.userDir
		d.Settings.Site = siteEffective(model.SiteSettings{Userdir: ptr(c.on)})
		site := unitFiles(t, r, &s, &d)[siteDomainPath(d.Name)]
		if got := strings.Contains(site, "location ^~ /~alice/ {"); got != c.want {
			t.Errorf("%+v: userdir %v, want %v:\n%s", c, got, c.want, site)
		}
	}
	d := e.domain("example.com", model.ModeNginx)
	d.UserDir = "/home/alice/public html"
	d.Settings.Site = siteEffective(model.SiteSettings{Userdir: ptr(true)})
	if _, err := r.Domain(&s, &d); err == nil {
		t.Error("unsafe userdir path accepted") // N-6
	}
}

func TestUserdirFastCGI(t *testing.T) {
	fcgi, err := builtinFS.ReadFile(builtinDir + "/" + fcgiSnippet)
	if err != nil {
		t.Fatal(err)
	}
	u, err := userdirFastCGI(fcgi)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(u), "fastcgi_param SCRIPT_FILENAME $request_filename;") || strings.Contains(string(u), "$document_root$fastcgi_script_name") {
		t.Errorf("snippet:\n%s", u)
	}
	if _, err := userdirFastCGI([]byte("fastcgi_param X y;\n")); err == nil {
		t.Error("snippet without SCRIPT_FILENAME accepted")
	}
}

// A client location with the userdir's path would fail nginx -t for the
// domain: refused with a clear message while userdir is rendered (U-5, T-7).
func TestUserdirClientConflict(t *testing.T) {
	r := newRenderer(t)
	e := goldenEnv()
	s := e.baseServer()
	for _, rule := range []string{"location /~alice/ { return 204; }", "location ^~ /~alice/ { return 204; }", "location = /~alice { return 204; }"} {
		d := e.domain("example.com", model.ModeNginx)
		d.UserDir = "/home/alice/public_html"
		d.Client = parseClientRules(t, rule+"\n")
		d.Settings.Site = siteEffective(model.SiteSettings{Userdir: ptr(true)})
		if _, err := r.Domain(&s, &d); err == nil || !strings.Contains(err.Error(), "defined by the template") {
			t.Errorf("%s: %v", rule, err)
		}
		d.Settings.Site = siteEffective(model.SiteSettings{})
		if _, err := r.Domain(&s, &d); err != nil {
			t.Errorf("%s without userdir: %v", rule, err)
		}
	}
	// A home directory the generator cannot print fails only when used.
	d := e.domain("example.com", model.ModeProxy)
	d.UserDir = "/home/alice/public html"
	d.Settings.Site = siteEffective(model.SiteSettings{Userdir: ptr(true)})
	if _, err := r.Domain(&s, &d); err != nil {
		t.Errorf("unused userdir path checked: %v", err)
	}
}
