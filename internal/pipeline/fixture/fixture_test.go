// SPDX-License-Identifier: GPL-3.0-or-later

package fixture

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

const sample = `{
  "server": {
    "addresses": ["192.0.2.1"],
    "dedicated": ["192.0.2.10"],
    "apache": {"http": "127.0.0.1:8080", "https": "127.0.0.1:8443"},
    "app_templates": {"wordpress": "location = /xmlrpc.php { deny all; }"}
  },
  "accounts": [{
    "user": "alice",
    "domains": [{
      "name": "example.com",
      "aliases": ["www.example.com"],
      "kind": "addon",
      "docroot": "/home/alice/public_html",
      "ips": ["192.0.2.10"],
      "tls": {"cert": "/c.pem", "key": "/k.pem"},
      "php_socket": "/run/php.sock",
      "admin": {"http_include": "add_header X-A 1;"},
      "client_rules": "expires 1h;"
    }, {"name": "sub.example.com"}]
  }, {"user": "bob"}]
}`

func TestParse(t *testing.T) {
	s, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sd, _ := s.Server(ctx)
	if sd.Apache == nil || sd.Apache.HTTPS != netip.MustParseAddrPort("127.0.0.1:8443") || len(sd.Dedicated) != 1 {
		t.Errorf("server = %+v", sd)
	}
	users, _ := s.Users(ctx)
	if len(users) != 2 || users[0] != "alice" || users[1] != "bob" {
		t.Errorf("users = %v", users)
	}
	a, err := s.Account(ctx, "alice")
	if err != nil || len(a.Domains) != 2 {
		t.Fatalf("account = %+v, %v", a, err)
	}
	d := a.Domains[0]
	if d.Kind != render.KindAddon || d.TLS == nil || len(d.IPs) != 1 || len(d.Aliases) != 1 {
		t.Errorf("domain = %+v", d)
	}
	if a.Domains[1].Kind != render.KindMain {
		t.Errorf("default kind = %q", a.Domains[1].Kind)
	}
	if u, err := s.Owner(ctx, "sub.example.com"); err != nil || u != "alice" {
		t.Errorf("owner = %q, %v", u, err)
	}
	ex, _ := s.Domain(ctx, "alice", pipeline.Domain{Name: "example.com"}, model.Effective{})
	if ex.PHPSocket != "/run/php.sock" || ex.Admin.HTTPInclude == "" || ex.Client == nil || ex.Client.Format() != "expires 1h;\n" {
		t.Errorf("extras = %+v", ex)
	}
	apps, _ := s.AppTemplates(ctx)
	if len(apps) != 1 {
		t.Errorf("apps = %v", apps)
	}
	if _, err := s.Account(ctx, "carol"); !errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("missing account: %v", err)
	}
	if _, err := s.Owner(ctx, "nope.example"); !errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("missing domain: %v", err)
	}
}

func TestParseErrors(t *testing.T) {
	for name, in := range map[string]string{
		"unknown field":   `{"acounts": []}`,
		"bad user":        `{"accounts": [{"user": "Bad User"}]}`,
		"duplicate user":  `{"accounts": [{"user": "a"}, {"user": "a"}]}`,
		"bad client rule": `{"accounts": [{"user": "a", "domains": [{"name": "a.test", "client_rules": "proxy_pass http://x;"}]}]}`,
		"bad apache":      `{"server": {"apache": {"http": "nope"}}}`,
		"bad template":    `{"server": {"app_templates": {"Bad Name": ""}}}`,
		"trailing data":   `{} {}`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.json")
	if err := os.WriteFile(p, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(`{"x":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), p) {
		t.Errorf("error does not name the file: %v", err)
	}
}
