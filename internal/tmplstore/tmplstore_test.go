// SPDX-License-Identifier: GPL-3.0-or-later

package tmplstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// N-6: only template names are accepted.
func TestParseName_U4(t *testing.T) {
	for name, want := range map[string]string{"proxy.conf.tmpl": KindMode, "nginx.conf.tmpl": KindMode, "apps/wordpress.conf": KindApp, "apps/my-shop.conf": KindApp,
		"default.conf.tmpl": KindServer, "hostname.conf.tmpl": KindServer, "http/limits.conf": KindHTTP} {
		if k, err := ParseName(name); err != nil || k != want {
			t.Errorf("%s: %q %v", name, k, err)
		}
	}
	for _, name := range []string{"", "main.conf.tmpl", "common.tmpl", "../proxy.conf.tmpl", "apps/../x.conf", "apps/none.conf", "apps/a/b.conf", "apps/UP.conf", "x/proxy.conf.tmpl", "state/blocked.conf.tmpl", "http/UP.conf", "http/a/b.conf", "http/none.conf"} {
		if _, err := ParseName(name); !errors.Is(err, ErrName) {
			t.Errorf("%q accepted", name)
		}
	}
}

// U-4, decision 60: the list has the modes and the application templates;
// a template is saved, listed as the admin's, checked and removed.
func TestStore_U4(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	list, err := s.List()
	if err != nil || len(list) < 4 || list[0].Name != "proxy.conf.tmpl" || list[0].Custom {
		t.Fatalf("list %+v %v", list, err)
	}
	wp, ok := Builtin("apps/wordpress.conf")
	if !ok || wp == "" {
		t.Fatal("no built-in wordpress template")
	}
	if err := s.Check("apps/shop.conf", "location / { try_files $uri /index.php; }\n"); err != nil {
		t.Fatal(err)
	}
	if err := s.Save("apps/shop.conf", "location / { try_files $uri /index.php; }\n"); err != nil {
		t.Fatal(err)
	}
	builtin, _ := Builtin("proxy.conf.tmpl")
	if err := s.Save("proxy.conf.tmpl", "# mine\n"+builtin); err != nil {
		t.Fatal(err)
	}
	list, _ = s.List()
	found := map[string]Template{}
	for _, tpl := range list {
		found[tpl.Name] = tpl
	}
	if tpl := found["apps/shop.conf"]; !tpl.Custom || tpl.Builtin || tpl.Kind != KindApp {
		t.Errorf("shop %+v", tpl)
	}
	if tpl := found["proxy.conf.tmpl"]; !tpl.Custom || !tpl.Builtin {
		t.Errorf("proxy %+v", tpl)
	}
	if text, ok, err := s.Custom("proxy.conf.tmpl"); err != nil || !ok || !strings.HasPrefix(text, "# mine\n") {
		t.Errorf("custom %v %v", ok, err)
	}
	if err := s.Check("proxy.conf.tmpl", "{{ broken"); err == nil {
		t.Error("syntax error accepted")
	}
	if err := s.Check("apps/x.conf", "a\x00b"); err == nil {
		t.Error("NUL accepted")
	}
	if err := s.Check("apps/x.conf", strings.Repeat("a", MaxSize+1)); err == nil {
		t.Error("too large accepted")
	}
	// Decision 95: the shared templates.
	if err := s.Save("http/limits.conf", "# mine\n"); err != nil {
		t.Fatal(err)
	}
	list, _ = s.List()
	if tpl := list[len(list)-1]; tpl != (Template{Name: "http/limits.conf", Kind: KindHTTP, Custom: true}) {
		t.Errorf("insert %+v", tpl)
	}
	if tpl := list[3]; tpl != (Template{Name: "default.conf.tmpl", Kind: KindServer, Builtin: true}) {
		t.Errorf("default %+v", tpl)
	}
	if err := s.Check("default.conf.tmpl", "{{ broken"); err == nil {
		t.Error("syntax error in the default servers accepted")
	}
	if err := s.Remove("proxy.conf.tmpl"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Custom("proxy.conf.tmpl"); ok {
		t.Error("not removed")
	}
	if err := s.Remove("proxy.conf.tmpl"); err != nil {
		t.Errorf("remove again: %v", err)
	}
	// A link in place of a template is not read.
	if err := os.Symlink("/etc/passwd", filepath.Join(s.Dir, "nginx.conf.tmpl")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Custom("nginx.conf.tmpl"); err == nil {
		t.Error("link read")
	}
	// A file the generator refuses, put there by hand, fails the check
	// as it would fail the rebuild.
	if err := os.Remove(filepath.Join(s.Dir, "nginx.conf.tmpl")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, "other.conf.tmpl"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Check("apps/shop.conf", "x"); err == nil || !strings.Contains(err.Error(), "other.conf.tmpl") {
		t.Errorf("file the generator refuses: %v", err)
	}
	if err := (Store{}).Save("apps/x.conf", "x"); !errors.Is(err, ErrNoDir) {
		t.Errorf("no dir: %v", err)
	}
}
