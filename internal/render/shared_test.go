// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fornex/fngx/internal/apply"
)

func fileText(files []apply.File, p string) string {
	for _, f := range files {
		if f.Path == p {
			return string(f.Data)
		}
	}
	return ""
}

func builtinText(t testing.TB, name string) string {
	t.Helper()
	b, err := Builtin(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Decision 95: the admin's default servers, hostname and http-level files
// are used; the main file includes them.
func TestSharedTemplates(t *testing.T) {
	s := goldenEnv().baseServer()
	s.Hostname = &Hostname{Name: "host.example.com"}
	r, err := New(Config{Custom: fstest.MapFS{
		DefaultTemplate:     {Data: []byte("# landing\n" + builtinText(t, DefaultTemplate))},
		HostnameTemplate:    {Data: []byte("# pages\n" + builtinText(t, HostnameTemplate))},
		"http/maps.conf":    {Data: []byte("map $uri $x { default 0; }")},
		"http/README.txt":   {Data: []byte("ignored")},
		"http/a-first.conf": {Data: []byte("# a\n")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.All(&s, nil)
	if err != nil || len(res.Broken) > 0 {
		t.Fatal(err, res.Broken)
	}
	files := res.Change.Common
	if got := fileText(files, "default.conf"); !strings.HasPrefix(got, "# landing") {
		t.Errorf("default.conf:\n%s", got)
	}
	if got := fileText(files, "hostname.conf"); !strings.HasPrefix(got, "# pages") {
		t.Errorf("hostname.conf:\n%s", got)
	}
	if got := fileText(files, "http/maps.conf"); got != "map $uri $x { default 0; }\n" {
		t.Errorf("http/maps.conf: %q", got)
	}
	main := fileText(files, "nginx.conf")
	a, m, v := strings.Index(main, "include http/a-first.conf;"), strings.Index(main, "include http/maps.conf;"), strings.Index(main, "include vhosts/*.conf;")
	if a < 0 || m < a || v < m || !strings.Contains(main, "include default.conf;") {
		t.Errorf("includes of the main file:\n%s", main)
	}
}

// Decision 95: a broken shared template is reported and replaced, and
// KeepShared chooses the replacement.
func TestSharedTemplateBroken(t *testing.T) {
	s := goldenEnv().baseServer()
	s.Hostname = &Hostname{Name: "host.example.com"}
	builtin := builtinText(t, DefaultTemplate)
	want, err := newRenderer(t).Common(&s)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ file, text, msg string }{
		"syntax":               {DefaultTemplate, "{{ broken", "function"},
		"unknown field":        {DefaultTemplate, "{{.Nope}}", "Nope"},
		"unbalanced":           {DefaultTemplate, "server {", ""},
		"no server":            {DefaultTemplate, "# nothing\n", "default_server"},
		"not default":          {DefaultTemplate, strings.ReplaceAll(builtin, "ssl default_server", "ssl"), "listen 443"},
		"quic not default":     {DefaultTemplate, strings.ReplaceAll(builtin, "quic reuseport default_server", "quic reuseport"), "quic"},
		"no firewall":          {DefaultTemplate, strings.ReplaceAll(builtin, "include firewall/server.conf;", ""), "firewall"},
		"reject on plain":      {DefaultTemplate, strings.ReplaceAll(builtin, "include firewall/server.conf;", "ssl_reject_handshake on;"), "firewall"},
		"hostname no firewall": {HostnameTemplate, strings.ReplaceAll(builtinText(t, HostnameTemplate), `{{- template "firewall" .}}`, ""), "firewall"},
		"insert name":          {"http/BAD.conf", "", "name"},
		"insert NUL":           {"http/x.conf", "a\x00", "UTF-8"},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := New(Config{Custom: fstest.MapFS{c.file: {Data: []byte(c.text)}}})
			if err != nil {
				t.Fatal(err)
			}
			res, err := r.All(&s, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Broken) != 1 || res.Broken[0].Name != c.file || !strings.Contains(res.Broken[0].Err.Error(), c.msg) {
				t.Fatalf("broken: %+v", res.Broken)
			}
			if string(goldenText(res.Change.Common)) != string(goldenText(want)) {
				t.Error("a broken template changed the common files")
			}
		})
	}

	r, err := New(Config{Custom: fstest.MapFS{
		DefaultTemplate: {Data: []byte("{{ broken")},
		"http/x.conf":   {Data: []byte("new;\n")},
		"http/y.conf":   {Data: []byte("new;\n")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	live := "# live\n" + fileText(want, "default.conf")
	s.KeepShared = map[string][]byte{DefaultTemplate: []byte(live), "http/x.conf": []byte("old;\n"), "http/y.conf": nil}
	res, err := r.All(&s, nil)
	if err != nil || len(res.Broken) > 0 {
		t.Fatal(err, res.Broken)
	}
	files := res.Change.Common
	if fileText(files, "default.conf") != live || fileText(files, "http/x.conf") != "old;\n" {
		t.Error("live texts not kept")
	}
	if strings.Contains(fileText(files, "nginx.conf"), "http/y.conf") {
		t.Error("an insert without a live text is included")
	}
	// A live text that no longer covers the addresses is not kept.
	s.KeepShared[DefaultTemplate] = []byte("server { listen 192.0.2.99:80 default_server; include firewall/server.conf; }\n")
	files, err = r.Common(&s)
	if err != nil || fileText(files, "default.conf") != fileText(want, "default.conf") {
		t.Errorf("stale live text kept: %v", err)
	}
}
