// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/modsec"
	"github.com/fornex/fngx/internal/ops"
)

// modsecEnv is a cliEnv with a fake ModSecurity module, audit log and
// logrotate file in its directory.
func modsecEnv(t *testing.T) *cliEnv {
	t.Helper()
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	mod := filepath.Join(e.dir, "modules", "ngx_http_modsecurity_module.so")
	writeTestFile(t, mod, "module")
	e.args = append(e.args,
		"-crs-dir", filepath.Join(e.dir, "crs"),
		"-modsec-module", mod,
		"-modsec-log", filepath.Join(e.dir, "log", "modsecurity", "audit.log"),
	)
	return e
}

func writeTestFile(t *testing.T, p, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fakeRelease puts a release into the CRS directory without downloading.
func fakeRelease(t *testing.T, e *cliEnv, v string) {
	t.Helper()
	dir := filepath.Join(e.dir, "crs", v)
	for _, f := range []string{"rules/REQUEST-901-INITIALIZATION.conf", "rules/REQUEST-949-BLOCKING-EVALUATION.conf"} {
		writeTestFile(t, filepath.Join(dir, f), "# "+f)
	}
}

type modsecJSON struct {
	OK       bool     `json:"ok"`
	Error    string   `json:"error"`
	Warnings []string `json:"warnings"`
	Change   *struct {
		Changed  bool `json:"changed"`
		Reverted bool `json:"reverted"`
	} `json:"change"`
	Status *struct {
		Allowed   bool   `json:"allowed"`
		Available bool   `json:"available"`
		Problem   string `json:"problem"`
		CRS       string `json:"crs_version"`
		Domain    *struct {
			On           bool     `json:"modsecurity"`
			Generated    bool     `json:"generated"`
			Engine       string   `json:"modsecurity_engine"`
			RemovedRules []string `json:"disabled_rules"`
		} `json:"domain"`
	} `json:"status"`
	Releases []struct {
		Version string `json:"version"`
		Active  bool   `json:"active"`
	} `json:"releases"`
}

func (e *cliEnv) modsec(t *testing.T, want int, args ...string) modsecJSON {
	t.Helper()
	args = append(args, "-json", "-source", filepath.Join(e.dir, "source.json"), "-logrotate", filepath.Join(e.dir, "logrotate"))
	code, out, errOut := e.run("modsecurity", args...)
	var res modsecJSON
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("modsecurity %v: exit %d, output is not JSON: %v\n%s%s", args, code, err, out, errOut)
	}
	if code != want {
		t.Fatalf("modsecurity %v: exit %d, want %d: %+v\n%s", args, code, want, res, errOut)
	}
	return res
}

func (e *cliEnv) live(t *testing.T, p string) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(e.dir, "root", "live", p)) //nolint:gosec // test file
	return string(b)
}

// TestModSecurityCommand runs the ModSecurity commands end to end (S-1 to
// S-4, decisions 41 to 44) with a release put in place by hand.
func TestModSecurityCommand(t *testing.T) {
	e := modsecEnv(t)
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild all: %d\n%s%s", code, out, errOut)
	}

	// After installation: off, no rule set (S-3).
	res := e.modsec(t, ExitOK, "status", "b.test")
	if res.Status.Allowed || res.Status.Available || res.Status.Domain.On || !strings.Contains(res.Status.Problem, "crs install") {
		t.Fatalf("status after installation: %+v", res.Status)
	}

	// Allowed without a rule set: applies, warns, generates nothing.
	res = e.modsec(t, ExitOK, "allow", "on")
	if !res.Change.Changed || !strings.Contains(strings.Join(res.Warnings, "\n"), "no OWASP CRS is installed") {
		t.Fatalf("allow on without CRS: %+v", res)
	}
	if strings.Contains(e.live(t, "nginx.conf"), "load_module") {
		t.Fatal("module loaded without a rule set")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "log", "modsecurity")); err != nil {
		t.Fatalf("audit log directory: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(e.dir, "logrotate")); err != nil || !strings.Contains(string(b), "rotate 14") {
		t.Fatalf("logrotate file: %q %v", b, err)
	}

	// A rule set, activated by hand; then the domain switch.
	fakeRelease(t, e, "4.25.2")
	if err := (modsec.Store{Root: filepath.Join(e.dir, "crs")}).Activate("4.25.2"); err != nil {
		t.Fatal(err)
	}
	res = e.modsec(t, ExitOK, "set", "on", "b.test")
	if !res.Change.Changed {
		t.Fatalf("set on: %+v", res)
	}
	if !strings.Contains(e.live(t, "nginx.conf"), "load_module "+filepath.Join(e.dir, "modules")) ||
		!strings.Contains(e.live(t, "modsecurity/http.conf"), "Include "+filepath.Join(e.dir, "crs", "4.25.2", "rules", "*.conf")) {
		t.Fatalf("ModSecurity not generated:\n%s", e.live(t, "nginx.conf"))
	}
	if !strings.Contains(e.live(t, "domains/b.test/modsecurity.conf"), "SecRuleEngine On") {
		t.Fatal("domain file missing")
	}
	if strings.Contains(e.live(t, "vhosts/a.test.conf"), "modsecurity") {
		t.Fatal("a.test got ModSecurity")
	}

	// Engine, rules of the domain and of the server (S-4, decision 43).
	e.modsec(t, ExitOK, "engine", "detection_only", "b.test")
	e.modsec(t, ExitOK, "rules", "remove", "b.test", "942100", "920100-920199")
	e.modsec(t, ExitOK, "rules", "remove", "server", "920350")
	if got := e.live(t, "domains/b.test/modsecurity.conf"); !strings.Contains(got, "SecRuleEngine DetectionOnly") ||
		!strings.Contains(got, "SecRuleRemoveById 920100-920199 942100") {
		t.Fatalf("domain file:\n%s", got)
	}
	if !strings.Contains(e.live(t, "modsecurity/http.conf"), "SecRuleRemoveById 920350") {
		t.Fatal("server rules missing")
	}
	res = e.modsec(t, ExitOK, "status", "b.test")
	if d := res.Status.Domain; !res.Status.Available || res.Status.CRS != "4.25.2" || !d.On || !d.Generated || d.Engine != "detection_only" ||
		strings.Join(d.RemovedRules, " ") != "920100-920199 920350 942100" {
		t.Fatalf("status: %+v %+v", res.Status, res.Status.Domain)
	}
	e.modsec(t, ExitOK, "rules", "restore", "b.test", "942100", "920100-920199")
	st, err := store.Open(filepath.Join(e.dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.LoadDomain("b.test"); ds.ModSecRemovedRules != nil {
		t.Fatalf("restored rules still stored: %v", *ds.ModSecRemovedRules)
	}
	// Server default for domains without a choice (decision 42).
	e.modsec(t, ExitOK, "set", "on", "server")
	if !strings.Contains(e.live(t, "vhosts/a.test.conf"), "modsecurity.conf") {
		t.Fatal("server default did not reach a.test")
	}
	e.modsec(t, ExitOK, "set", "off", "a.test")
	if strings.Contains(e.live(t, "vhosts/a.test.conf"), "modsecurity.conf") {
		t.Fatal("a.test switched off still has ModSecurity")
	}

	// A change nginx refuses is undone; a broken admin include makes
	// nginx -t fail for the domain.
	src := filepath.Join(e.dir, "source.json")
	good, err := os.ReadFile(src) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, src, strings.Replace(cliFixture, "%s", `, "admin": {"http_include": "BROKEN;"}`, 1))
	res = e.modsec(t, ExitError, "set", "inherit", "b.test")
	if !res.Change.Reverted {
		t.Fatalf("refused change: %+v", res)
	}
	if ds, _ := st.LoadDomain("b.test"); ds.ModSec == nil || !*ds.ModSec {
		t.Fatal("refused change was not undone")
	}
	writeTestFile(t, src, string(good))

	// Usage errors and unknown domains.
	for _, args := range [][]string{
		{"set", "maybe", "b.test"}, {"engine", "off", "b.test"}, {"rules", "remove", "b.test", "x"},
		{"rules", "remove", "b.test"}, {"allow"}, {"crs"}, {"crs", "install", "extra"}, {"bogus"},
		{"set", "on", "not a domain"}, {"crs", "update", "-version", "4.31.0"},
	} {
		if code, _, _ := e.run("modsecurity", args...); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
	}
	if res := e.modsec(t, ExitUnknownDomain, "set", "on", "nope.test"); res.OK {
		t.Error("unknown domain accepted")
	}

	// Rollback and removal of the rule set.
	fakeRelease(t, e, "4.31.0")
	if err := (modsec.Store{Root: filepath.Join(e.dir, "crs")}).Activate("4.31.0"); err != nil {
		t.Fatal(err)
	}
	e.modsec(t, ExitOK, "allow", "on") // rebuild with the new release
	res = e.modsec(t, ExitOK, "crs", "rollback")
	if !res.Change.Changed || !strings.Contains(e.live(t, "modsecurity/http.conf"), filepath.Join("crs", "4.25.2")) {
		t.Fatalf("rollback: %+v", res)
	}
	res = e.modsec(t, ExitOK, "crs", "list")
	if len(res.Releases) != 2 || !res.Releases[0].Active {
		t.Fatalf("list: %+v", res.Releases)
	}
	e.modsec(t, ExitError, "crs", "remove", "4.25.2") // active
	e.modsec(t, ExitOK, "crs", "remove", "4.31.0")
	e.modsec(t, ExitOK, "crs", "remove", "all")
	if strings.Contains(e.live(t, "nginx.conf"), "load_module") {
		t.Fatal("module still loaded after removing the rule set")
	}
	if entries, _ := os.ReadDir(filepath.Join(e.dir, "crs")); len(entries) != 0 {
		t.Fatalf("releases or links left: %v", entries)
	}
	if res := e.modsec(t, ExitError, "crs", "rollback"); !strings.Contains(res.Error, "no previous rule set") {
		t.Fatalf("rollback with nothing installed: %+v", res)
	}
	e.modsec(t, ExitOK, "allow", "off")
	if s, _ := st.LoadServer(); s.ModSecurity.Allowed() {
		t.Fatal("allow off not stored")
	}
}

// TestModSecurityInstallLive downloads the default release with "crs
// install" (S-1). It needs the network and runs only with FNGX_CRS_LIVE.
func TestModSecurityInstallLive(t *testing.T) {
	if os.Getenv("FNGX_CRS_LIVE") == "" {
		t.Skip("FNGX_CRS_LIVE not set")
	}
	e := modsecEnv(t)
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild all: %d\n%s%s", code, out, errOut)
	}
	e.modsec(t, ExitOK, "allow", "on")
	e.modsec(t, ExitOK, "set", "on", "b.test")
	res := e.modsec(t, ExitOK, "crs", "install")
	if !res.Change.Changed {
		t.Fatalf("install: %+v", res)
	}
	if !strings.Contains(e.live(t, "modsecurity/http.conf"), filepath.Join("crs", modsec.DefaultVersion, "rules")) {
		t.Fatal("rule set not generated")
	}
	res = e.modsec(t, ExitOK, "crs", "update")
	if !strings.Contains(strings.Join(res.Warnings, " "), "already the active") {
		t.Fatalf("update of the active release: %+v", res)
	}
	// A broken nginx makes the check fail; the new release is not
	// activated and is removed again.
	writeTestFile(t, filepath.Join(e.dir, "nginx"), "#!/bin/sh\necho broken >&2\nexit 1\n")
	if err := os.Chmod(filepath.Join(e.dir, "nginx"), 0o700); err != nil { //nolint:gosec // test script must be executable
		t.Fatal(err)
	}
	res = e.modsec(t, ExitError, "crs", "install", "-version", modsec.LatestPinned())
	if !strings.Contains(res.Error, "does not load") {
		t.Fatalf("broken check: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "crs", modsec.LatestPinned())); !os.IsNotExist(err) {
		t.Fatal("refused release left installed")
	}
}

// TestActivateUndo: the undo of an activation puts both links back
// exactly, so a failed install does not lose the previous release.
func TestActivateUndo(t *testing.T) {
	e := modsecEnv(t)
	for _, v := range []string{"4.25.2", "4.31.0", "4.32.0"} {
		fakeRelease(t, e, v)
	}
	st := modsec.Store{Root: filepath.Join(e.dir, "crs")}
	for _, v := range []string{"4.25.2", "4.31.0"} {
		if err := st.Activate(v); err != nil {
			t.Fatal(err)
		}
	}
	before, err := st.Links()
	if err != nil || before != (modsec.Links{Current: "4.31.0", Previous: "4.25.2"}) {
		t.Fatalf("links: %+v %v", before, err)
	}
	undo, err := activate(st, "4.32.0")(nil)
	if err != nil || undo == nil {
		t.Fatalf("activate: %v", err)
	}
	if l, _ := st.Links(); l != (modsec.Links{Current: "4.32.0", Previous: "4.31.0"}) {
		t.Fatalf("after activate: %+v", l)
	}
	if err := undo(nil); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.Links(); l != before {
		t.Fatalf("after undo: %+v, want %+v", l, before)
	}
	if undo, err := activate(st, "4.31.0")(nil); err != nil || undo != nil {
		t.Fatalf("activating the active release: %v", err)
	}
	// "update" does not go back from a newer release to the default.
	if res := e.modsec(t, ExitError, "crs", "update"); !strings.Contains(res.Error, "newer") {
		t.Fatalf("update over a newer release: %+v", res)
	}
}

// Decision 66: the WHM page's status and its rule set job run the same
// steps as the command.
func TestWHMModSec_S1(t *testing.T) {
	e := modsecEnv(t)
	var p paths
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	p.register(fs)
	if err := fs.Parse(e.args); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(e.dir, "source.json")
	if st := (whmModSec{p: &p}).Status(context.Background()); st.Available || st.Active != "" || st.Problem == "" || st.Default != modsec.DefaultVersion {
		t.Errorf("before: %+v", st)
	}
	fakeRelease(t, e, "4.0.0")
	fakeRelease(t, e, "4.1.0")
	cs := modsec.Store{Root: p.crs}
	for _, v := range []string{"4.0.0", "4.1.0"} {
		if err := cs.Activate(v); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(p.modsecLog), 0o750); err != nil {
		t.Fatal(err)
	}
	st := (whmModSec{p: &p}).Status(context.Background())
	if !st.Available || st.Active != "4.1.0" || st.Previous != "4.0.0" || st.AuditLog != p.modsecLog {
		t.Errorf("status %+v", st)
	}
	f := newModSecFlags(&p, src)
	f.logrotate = filepath.Join(e.dir, "logrotate")
	ch, _, err := f.crs(context.Background(), ops.CRSRollback)
	if err != nil || ch == nil || !ch.Changed {
		t.Fatalf("rollback: %+v %v", ch, err)
	}
	if in, err := cs.Active(); err != nil || in.Version != "4.0.0" {
		t.Errorf("active %+v %v", in, err)
	}
	if _, _, err := f.crs(context.Background(), "remove"); err == nil {
		t.Error("unknown action ran")
	}
}
