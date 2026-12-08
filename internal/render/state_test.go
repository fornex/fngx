// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fornex/fngx/internal/model"
)

// TestBlockedIgnoresModeInput: a blocked domain renders only its names and
// listeners (U-16), so input that would fail its mode does not keep it
// from being blocked, and a custom template of its mode is not used.
func TestBlockedIgnoresModeInput(t *testing.T) {
	e := goldenEnv()
	custom := fstest.MapFS{"proxy.conf.tmpl": {Data: []byte("server { listen 80; server_name {{.Domain}}; location / { proxy_pass http://127.0.0.1:1; } }\n")}}
	r, err := New(Config{Custom: custom})
	if err != nil {
		t.Fatal(err)
	}
	s := e.baseServer()
	nginx := e.domain("php.example", model.ModeNginx)
	nginx.PHPSocket = ""
	nginx.Settings.AppTemplate.Value = "missing"
	proxy := e.domain("proxy.example", model.ModeProxy)
	proxy.Client = clientRules(t) // location blocks: refused outside nginx mode (T-8)
	noApache := e.domain("hybrid.example", model.ModeHybrid)
	for _, d := range []Domain{nginx, proxy, noApache} {
		srv := s
		if d.Name == "hybrid.example" {
			srv.Apache = nil
		}
		if _, err := r.Domain(&srv, &d); err == nil {
			t.Fatalf("%s: rendered although its input is invalid for its mode", d.Name)
		}
		d.Settings.State.Blocked = true
		u, err := r.Domain(&srv, &d)
		if err != nil {
			t.Fatalf("%s blocked: %v", d.Name, err)
		}
		if len(u.Files) != 1 {
			t.Errorf("%s blocked: files %v, want only the vhost", d.Name, u.Files)
		}
		text := string(u.Files[0].Data)
		for _, bad := range []string{"proxy_pass", "fastcgi_pass", "location", "include"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s blocked: %q in\n%s", d.Name, bad, text)
			}
		}
		if strings.Count(text, "return 444;") != 1 {
			t.Errorf("%s blocked:\n%s", d.Name, text)
		}
	}
}

// TestLimitNeedsLimitHelper: a custom template whose location passes
// requests to a backend without the "limit" helper is refused for a
// limited domain (U-14, T-3); a pass directive inside an "if" is covered
// by the include of its location.
func TestLimitNeedsLimitHelper(t *testing.T) {
	e := goldenEnv()
	custom := fstest.MapFS{"proxy.conf.tmpl": {Data: []byte(`server {
    listen 80;
    server_name {{.Domain}};
{{- template "firewall" (index .Servers 0)}}
    location / {
        if ($arg_x) { proxy_pass http://127.0.0.1:2; }
{{- template "limit" (index .Servers 0)}}
    }
    location /api/ { proxy_pass http://127.0.0.1:1; }
}
`)}}
	r, err := New(Config{Custom: custom})
	if err != nil {
		t.Fatal(err)
	}
	s := e.baseServer()
	d := e.domain("example.com", model.ModeProxy)
	if _, err := r.Domain(&s, &d); err != nil {
		t.Fatalf("not limited: %v", err)
	}
	d.Settings.State.RequestLimited = true
	_, err = r.Domain(&s, &d)
	if err == nil || !strings.Contains(err.Error(), "domains/example.com/limit.conf") {
		t.Fatalf("limited domain with a location without the limit helper: %v", err)
	}
	custom["proxy.conf.tmpl"].Data = []byte(strings.Replace(string(custom["proxy.conf.tmpl"].Data),
		"location /api/ { proxy_pass http://127.0.0.1:1; }", "", 1))
	if r, err = New(Config{Custom: custom}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Domain(&s, &d); err != nil {
		t.Fatalf("every backend location limited: %v", err)
	}
}

// TestServiceNames: service names are checked, served only while the
// domain is blocked, and counted in the duplicate name warnings.
func TestServiceNames(t *testing.T) {
	e := goldenEnv()
	r := newRenderer(t)
	s := e.baseServer()
	d := e.domain("example.com", model.ModeProxy)
	d.ServiceNames = []model.Domain{"Bad_Name.example"}
	d.Settings.State.Blocked = true
	if _, err := r.Domain(&s, &d); err == nil || !strings.Contains(err.Error(), "service name") {
		t.Errorf("invalid service name: %v", err)
	}
	d.ServiceNames = make([]model.Domain, maxServiceNames+1)
	for i := range d.ServiceNames {
		d.ServiceNames[i] = model.Domain("s" + strings.Repeat("x", i+1) + ".example")
	}
	if _, err := r.Domain(&s, &d); err == nil {
		t.Error("too many service names accepted")
	}

	d.ServiceNames = []model.Domain{"other.example"}
	other := e.domain("other.example", model.ModeProxy)
	res, err := r.All(&s, []Domain{d, other})
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], `"other.example"`) {
		t.Errorf("warnings %q", res.Warnings)
	}
	d.Settings.State.Blocked = false
	res, err = r.All(&s, []Domain{d, other})
	if err != nil || len(res.Failed) > 0 || len(res.Warnings) > 0 {
		t.Fatal(err, res.Failed, res.Warnings)
	}
	for _, u := range res.Change.Units {
		if u.ID == "example.com" && strings.Contains(string(u.Files[0].Data), "other.example") {
			t.Error("service name served although the domain is not blocked")
		}
	}
}

// TestLimitRefusesAppTemplateWithPass: an application template is common to
// all domains and cannot include a domain's limit file, so one that passes
// requests itself is refused for a limited domain (U-14, T-2).
func TestLimitRefusesAppTemplateWithPass(t *testing.T) {
	e := goldenEnv()
	r := newRenderer(t)
	s := e.baseServer()
	s.AppTemplates["own-php"] = "location @php {\n    fastcgi_pass unix:/run/other.sock;\n}\n"
	d := e.domain("example.org", model.ModeNginx)
	d.Settings.AppTemplate.Value = "own-php"
	if _, err := r.Domain(&s, &d); err != nil {
		t.Fatalf("not limited: %v", err)
	}
	d.Settings.State.RequestLimited = true
	if _, err := r.Domain(&s, &d); err == nil || !strings.Contains(err.Error(), "fastcgi_pass") {
		t.Errorf("limited: %v", err)
	}
	d.Settings.AppTemplate.Value = "generic-php" // try_files only
	if _, err := r.Domain(&s, &d); err != nil {
		t.Errorf("limited with generic-php: %v", err)
	}
}

// A custom template that passes a dedicated-address domain to Apache with
// its own proxy_pass and no proxy_bind is refused: Apache would not trust
// the connection and would log the dedicated address for every visitor.
func TestBackendBindNeeded(t *testing.T) {
	e := goldenEnv()
	// server is inserted at server level, loc in the location, nested in
	// a location inside it that passes requests too.
	tmpl := func(server, loc, nested string) fstest.MapFS {
		return fstest.MapFS{"proxy.conf.tmpl": {Data: []byte(`server {
    listen 80;
    server_name {{.Domain}};
{{- template "firewall" (index .Servers 0)}}` + server + `
    location / {
        proxy_pass {{(index .Servers 0).Backend}};` + loc + `
        location /in/ {
            proxy_pass {{(index .Servers 0).Backend}};` + nested + `
        }
    }
}
`)}}
	}
	const bind = "\n        proxy_bind {{(index .Servers 0).BackendBind}};"
	s := e.baseServer()
	main := netip.MustParseAddr("203.0.113.5")
	s.Apache = &Apache{HTTP: netip.AddrPortFrom(main, e.apache.Port())}
	shared := e.domain("example.com", model.ModeProxy)
	ded := shared
	ded.IPs = []netip.Addr{e.dedicated4}
	other := shared
	other.ApacheIP = netip.MustParseAddr("198.51.100.7")
	for _, c := range []struct {
		name                string
		server, loc, nested string
		d                   *Domain
		ok                  bool
	}{
		{"shared domain", "", "", "", &shared, true},
		{"dedicated without proxy_bind", "", "", "", &ded, false},
		{"other shared address without proxy_bind", "", "", "", &other, false},
		{"in the location, not the nested one", "", bind, "", &ded, true},
		{"server level", bind, "", "", &ded, true},
		{"server level, other shared address", bind, "", "", &other, true},
		{"nested only", "", "", bind, &ded, false},
		{"turned off in the location", bind, "\n        proxy_bind off;", "", &ded, false},
		{"wrong address", "\n    proxy_bind 192.0.2.99;", "", "", &ded, false},
	} {
		r, err := New(Config{Custom: tmpl(c.server, c.loc, c.nested)})
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Domain(&s, c.d)
		if c.ok && err != nil || !c.ok && (err == nil || !strings.Contains(err.Error(), "proxy_bind 203.0.113.5")) {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	// The proxy_bind of one server block does not reach the next one.
	two := fstest.MapFS{"proxy.conf.tmpl": {Data: []byte(`server {
    listen 80;
    server_name {{.Domain}};
{{- template "firewall" (index .Servers 0)}}
    proxy_bind {{(index .Servers 0).BackendBind}};
    location / {
        proxy_pass {{(index .Servers 0).Backend}};
    }
}
server {
    listen 81;
    server_name {{.Domain}};
{{- template "firewall" (index .Servers 0)}}
    location / {
        proxy_pass {{(index .Servers 0).Backend}};
    }
}
`)}}
	r, err := New(Config{Custom: two})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Domain(&s, &ded); err == nil || !strings.Contains(err.Error(), "proxy_bind 203.0.113.5") {
		t.Errorf("second server block without proxy_bind: %v", err)
	}
}
