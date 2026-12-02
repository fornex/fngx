// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	for _, args := range [][]string{{"show"}, {"show", "main.conf.tmpl"}, {"set", "proxy.conf.tmpl"}, {"edit", "proxy.conf.tmpl"}} {
		if code, _, _ := e.run("templates", args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
}
