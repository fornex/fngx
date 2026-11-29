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
