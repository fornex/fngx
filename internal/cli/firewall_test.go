// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
)

// U-3, row 26: the server's and a domain's blocked addresses are listed,
// added and removed from the command line, and reach the configuration.
func TestFirewallDenyCommand_U3(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	src := filepath.Join(e.dir, "source.json")
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild: %d %s%s", code, out, errOut)
	}
	code, out, errOut := e.run("firewall", "-source", src, "deny", "add", "192.0.2.7/24", "198.51.100.1")
	if code != ExitOK || out != "applied\n" {
		t.Fatalf("add: %d %q %s", code, out, errOut)
	}
	if code, out, _ := e.run("firewall", "deny", "list"); code != ExitOK || out != "192.0.2.0/24\n198.51.100.1\n" {
		t.Errorf("list: %d %q", code, out)
	}
	if code, out, _ := e.run("firewall", "deny", "list", "-search", "192.0.2.200"); code != ExitOK || out != "192.0.2.0/24\n" {
		t.Errorf("search: %d %q", code, out)
	}
	if data, err := os.ReadFile(filepath.Join(e.dir, "root", "live", "firewall", "http.conf")); err != nil || !strings.Contains(string(data), "192.0.2.0/24") {
		t.Errorf("server list not generated: %v\n%s", err, data)
	}
	if code, out, _ := e.run("firewall", "-source", src, "deny", "add", "192.0.2.0/24"); code != ExitOK || out != "nothing to change\n" {
		t.Errorf("again: %d %q", code, out)
	}

	code, out, errOut = e.run("firewall", "-source", src, "-domain", "b.test", "deny", "add", "203.0.113.9")
	if code != ExitOK || out != "applied\n" {
		t.Fatalf("domain add: %d %q %s", code, out, errOut)
	}
	if code, out, _ := e.run("firewall", "-source", src, "-domain", "b.test", "deny", "list"); code != ExitOK || out != "203.0.113.9\n" {
		t.Errorf("domain list: %d %q", code, out)
	}
	if data, err := os.ReadFile(filepath.Join(e.dir, "root", "live", "domains", "b.test", "firewall-http.conf")); err != nil || !strings.Contains(string(data), "203.0.113.9") {
		t.Errorf("domain list not generated: %v\n%s", err, data)
	}
	if code, _, _ := e.run("firewall", "-source", src, "-domain", "b.test", "deny", "remove", "203.0.113.9"); code != ExitOK {
		t.Errorf("domain remove: %d", code)
	}
	if code, _, _ := e.run("firewall", "-source", src, "deny", "remove", "192.0.2.0/24", "198.51.100.1"); code != ExitOK {
		t.Errorf("remove: %d", code)
	}
	if code, out, _ := e.run("firewall", "deny", "list"); code != ExitOK || out != "" {
		t.Errorf("list after remove: %d %q", code, out)
	}

	for _, args := range [][]string{
		{"deny", "add"}, {"deny", "add", "nonsense"}, {"deny", "drop", "192.0.2.1"}, {"allow", "list"}, {"-domain", "../x", "deny", "list"},
	} {
		if code, _, _ := e.run("firewall", args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
	if code, _, _ := e.run("firewall", "-source", src, "-domain", "c.test", "deny", "add", "192.0.2.1"); code != ExitUnknownDomain {
		t.Errorf("unknown domain: %d", code)
	}
}

// T-6, U-5: the admin's rules are shown and replaced; rules nginx refuses
// are put back.
func TestRulesCommand_U5(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	src := filepath.Join(e.dir, "source.json")
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild: %d %s%s", code, out, errOut)
	}
	file := filepath.Join(e.dir, "rules.conf")
	if err := os.WriteFile(file, []byte("add_header X-Admin 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := e.run("rules", "-source", src, "set", "a.test", "http-include", file)
	if code != ExitOK || out != "applied\n" {
		t.Fatalf("set: %d %q %s", code, out, errOut)
	}
	if code, out, _ := e.run("rules", "show", "a.test", "http-include"); code != ExitOK || out != "add_header X-Admin 1;\n" {
		t.Errorf("show part: %d %q", code, out)
	}
	if code, out, _ := e.run("rules", "show", "a.test"); code != ExitOK || !strings.Contains(out, "# http-include\nadd_header X-Admin 1;\n") || !strings.Contains(out, "# https-rewrite\n") {
		t.Errorf("show: %d %q", code, out)
	}
	if err := os.WriteFile(file, []byte("BROKEN;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := e.run("rules", "-source", src, "set", "a.test", "http-include", file); code != ExitError || !strings.Contains(errOut, "unknown directive") {
		t.Errorf("broken: %d %s", code, errOut)
	}
	if _, out, _ := e.run("rules", "show", "a.test", "http-include"); out != "add_header X-Admin 1;\n" {
		t.Errorf("not restored: %q", out)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := e.run("rules", "-source", src, "set", "a.test", "http-include", file); code != ExitOK {
		t.Errorf("remove: %d", code)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "settings", "admin-rules", "a.test")); !os.IsNotExist(err) {
		t.Errorf("rules directory left: %v", err)
	}
	for _, args := range [][]string{{"show"}, {"show", "a.test", "other"}, {"set", "a.test", "http-include"}, {"edit", "a.test"}, {"show", "../x"}} {
		if code, _, _ := e.run("rules", args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
}

// U-4, decision 60: a template is replaced and goes live in the same
// rebuild; one nginx refuses is put back; remove returns to the built-in
// template.
func TestTemplatesCommand_U4(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	src := filepath.Join(e.dir, "source.json")
	dir := filepath.Join(e.dir, "templates")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := e.run("rebuild", "-templates", dir, "all"); code != ExitOK {
		t.Fatalf("rebuild: %d %s%s", code, out, errOut)
	}
	code, builtin, _ := e.run("templates", "-templates", dir, "show", "proxy.conf.tmpl")
	if code != ExitOK || !strings.Contains(builtin, "server") {
		t.Fatalf("show: %d %q", code, builtin)
	}
	file := filepath.Join(e.dir, "proxy.conf.tmpl")
	if err := os.WriteFile(file, []byte("# admin template\n"+builtin), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := e.run("templates", "-source", src, "-templates", dir, "set", "proxy.conf.tmpl", file)
	if code != ExitOK || out != "applied\n" {
		t.Fatalf("set: %d %q %s", code, out, errOut)
	}
	live := filepath.Join(e.dir, "root", "live", "vhosts", "a.test.conf")
	if data, _ := os.ReadFile(live); !strings.Contains(string(data), "# admin template") { //nolint:gosec // test file
		t.Errorf("template not live:\n%s", data)
	}
	if _, out, _ := e.run("templates", "-templates", dir, "list"); !strings.Contains(out, "proxy.conf.tmpl              admin's, replaces the built-in one") || !strings.Contains(out, "apps/wordpress.conf") {
		t.Errorf("list:\n%s", out)
	}
	if err := os.WriteFile(file, []byte("# BROKEN\n"+builtin), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := e.run("templates", "-source", src, "-templates", dir, "set", "proxy.conf.tmpl", file); code != ExitError || !strings.Contains(errOut, "unknown directive") || !strings.Contains(errOut, "a.test, b.test") {
		t.Errorf("refused by nginx: %d %s", code, errOut)
	}
	if _, out, _ := e.run("templates", "-templates", dir, "show", "proxy.conf.tmpl"); !strings.HasPrefix(out, "# admin template\n") {
		t.Errorf("not put back: %.40q", out)
	}
	if err := os.WriteFile(file, []byte("{{ broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := e.run("templates", "-source", src, "-templates", dir, "set", "proxy.conf.tmpl", file); code != ExitError {
		t.Errorf("syntax error: %d", code)
	}
	if code, _, _ := e.run("templates", "-source", src, "-templates", dir, "remove", "proxy.conf.tmpl"); code != ExitOK {
		t.Errorf("remove: %d", code)
	}
	if data, _ := os.ReadFile(live); strings.Contains(string(data), "# admin template") { //nolint:gosec // test file
		t.Error("built-in template not back")
	}
	// Decision 95: the shared templates.
	for name, text := range map[string]string{"default.conf.tmpl": "", "hostname.conf.tmpl": "", "http/own.conf": "# own\n"} {
		if text == "" {
			_, text, _ = e.run("templates", "-templates", dir, "show", "-builtin", name)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, errOut := e.run("templates", "-source", src, "-templates", dir, "set", name, file); code != ExitOK || out != "applied\n" {
			t.Errorf("set %s: %d %q %s", name, code, out, errOut)
		}
		if err := os.WriteFile(file, []byte(text+"BROKEN;\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Without a hostname in the fixture its template is not used.
		if code, _, errOut := e.run("templates", "-source", src, "-templates", dir, "set", name, file); name != "hostname.conf.tmpl" && (code != ExitError || !strings.Contains(errOut, "unknown directive")) {
			t.Errorf("set broken %s: %d %s", name, code, errOut)
		}
		if code, _, errOut := e.run("templates", "-source", src, "-templates", dir, "remove", name); code != ExitOK {
			t.Errorf("remove %s: %d %s", name, code, errOut)
		}
	}
	for _, args := range [][]string{{"show"}, {"show", "main.conf.tmpl"}, {"show", "http/BAD.conf"}, {"set", "proxy.conf.tmpl"}, {"edit", "proxy.conf.tmpl"}} {
		if code, _, _ := e.run("templates", args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
}

// T-7: rules a client saved in cPanel go into the domain's configuration
// on a rebuild; the server's switch leaves them out.
func TestClientRulesRebuild(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	dir := filepath.Join(e.dir, "settings", "client-rules", "alice")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.test.conf"), []byte("# mine\nadd_header X-Client 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild: %d %s%s", code, out, errOut)
	}
	// found reports whether the newest generation has the client rules.
	found := func() bool {
		gens, _ := filepath.Glob(filepath.Join(e.dir, "root", "generations", "gen-*"))
		if len(gens) == 0 {
			return false
		}
		data, err := os.ReadFile(filepath.Join(gens[len(gens)-1], "domains", "a.test", "client.conf"))
		return err == nil && strings.Contains(string(data), "add_header X-Client 1;")
	}
	if !found() {
		t.Fatal("client rules not in the configuration")
	}
	st, err := store.Open(filepath.Join(e.dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	off := false
	srv := model.Server{}
	srv.ClientRules.Enabled = &off
	if err := st.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild off: %d %s%s", code, out, errOut)
	}
	if found() {
		t.Error("client rules applied while switched off")
	}
	// The admin sees and removes them.
	src := filepath.Join(e.dir, "source.json")
	if code, out, _ := e.run("client-rules", "-source", src, "show", "a.test"); code != ExitOK || out != "# mine\nadd_header X-Client 1;\n" {
		t.Errorf("show: %d %q", code, out)
	}
	if code, out, errOut := e.run("client-rules", "-source", src, "clear", "a.test"); code != ExitOK || out != "applied\n" {
		t.Errorf("clear: %d %q %s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.test.conf")); !os.IsNotExist(err) {
		t.Errorf("not removed: %v", err)
	}
	if code, out, _ := e.run("client-rules", "-source", src, "clear", "a.test"); code != ExitOK || out != "nothing to change\n" {
		t.Errorf("clear again: %d %q", code, out)
	}
	for _, args := range [][]string{{"show"}, {"show", "../x"}, {"edit", "a.test"}, {"clear", "a.test", "b.test"}} {
		if code, _, _ := e.run("client-rules", args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
	if code, _, _ := e.run("client-rules", "-source", src, "show", "missing.test"); code != ExitUnknownDomain {
		t.Errorf("missing: %d", code)
	}
}

// Decision 26: rules with a location of a domain that is not in nginx
// mode (the admin changed the mode) are left out with a warning; the
// domain is still built.
func TestClientRulesLocationProxy(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	dir := filepath.Join(e.dir, "settings", "client-rules", "alice")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.test.conf"), []byte("location /x { return 404; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := e.run("rebuild", "all")
	if code != ExitOK || !strings.Contains(out+errOut, "client's rules are left out in proxy mode") {
		t.Fatalf("rebuild: %d %s%s", code, out, errOut)
	}
	gens, _ := filepath.Glob(filepath.Join(e.dir, "root", "generations", "gen-*"))
	if len(gens) == 0 {
		t.Fatal("nothing built")
	}
	if _, err := os.Stat(filepath.Join(gens[len(gens)-1], "domains", "a.test", "client.conf")); !os.IsNotExist(err) {
		t.Errorf("client rules rendered: %v", err)
	}
}
