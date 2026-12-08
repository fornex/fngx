// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/cpanel"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

type cliEnv struct {
	dir  string
	args []string // path flags
}

// newCLIEnv prepares settings, a fixture source and a stand-in nginx
// binary: a shell script whose "-t" fails when the configuration contains
// "BROKEN" and which is never running, so reload reports "not running".
func newCLIEnv(t *testing.T, fixture string) *cliEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := model.ModeProxy
	for _, d := range []model.Domain{"a.test", "b.test"} {
		if err := st.SaveDomain(d, model.Settings{Mode: &proxy}); err != nil {
			t.Fatal(err)
		}
	}
	script := `#!/bin/sh
# Find the -c argument and fail the test when the set contains BROKEN.
while [ $# -gt 0 ]; do
  if [ "$1" = "-c" ]; then conf="$2"; fi
  shift
done
if grep -rq BROKEN "$(dirname "$conf")"; then
  echo "nginx: [emerg] unknown directive in $(grep -rl BROKEN "$(dirname "$conf")" | head -n 1):1" >&2
  exit 1
fi
echo "nginx: configuration file $conf test is successful"
`
	ng := filepath.Join(dir, "nginx")
	if err := os.WriteFile(ng, []byte(script), 0o700); err != nil { //nolint:gosec // test script must be executable
		t.Fatal(err)
	}
	src := filepath.Join(dir, "source.json")
	if err := os.WriteFile(src, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	return &cliEnv{dir: dir, args: []string{
		"-settings", filepath.Join(dir, "settings"),
		"-root", filepath.Join(dir, "root"),
		"-nginx", ng,
		"-pid", filepath.Join(dir, "nginx.pid"),
		"-log", filepath.Join(dir, "log", "journal.log"),
	}}
}

const cliFixture = `{
  "server": {"apache": {"http": "127.0.0.1:8080"}},
  "accounts": [{"user": "alice", "domains": [
    {"name": "a.test", "docroot": "/home/alice/public_html"},
    {"name": "b.test", "docroot": "/home/alice/b"%s}
  ]}]
}`

func (e *cliEnv) run(cmd string, extra ...string) (int, string, string) {
	args := append([]string{cmd}, e.args...)
	if cmd == "rebuild" {
		args = append(args, "-source", filepath.Join(e.dir, "source.json"))
	}
	args = append(args, extra...)
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRebuildCommand(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))

	code, out, errOut := e.run("status")
	if code != ExitOK || !strings.Contains(out, "nothing applied yet") {
		t.Fatalf("status before: %d\n%s%s", code, out, errOut)
	}

	code, out, errOut = e.run("rebuild", "all")
	if code != ExitOK {
		t.Fatalf("rebuild all: %d\n%s%s", code, out, errOut)
	}
	for _, want := range []string{"applied gen-", "not running", "applied     a.test (alice, proxy)", "2 applied, 0 failed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	code, out, _ = e.run("status")
	if code != ExitOK || !strings.Contains(out, "gen-000000001, 2 domains") || !strings.Contains(out, "2 domains with settings") {
		t.Errorf("status after: %d\n%s", code, out)
	}
	code, out, _ = e.run("status", "-json")
	var st statusReport
	if code != ExitOK || json.Unmarshal([]byte(out), &st) != nil || st.Units != 2 || st.Nginx != "not running" {
		t.Errorf("status -json: %d %+v\n%s", code, st, out)
	}

	journal, err := os.ReadFile(filepath.Join(e.dir, "log", "journal.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"component":"pipeline"`, `"msg":"rebuild done"`, `"component":"apply"`} {
		if !strings.Contains(string(journal), want) {
			t.Errorf("journal lacks %s", want)
		}
	}
}

// M-6: nginx's workers run as their own account once enable has created
// it, as "nobody" before.
func TestRebuildWorkerUser(t *testing.T) {
	for _, exists := range []bool{false, true} {
		e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
		old := userExists
		userExists = func(name string) bool { return exists && name == render.NginxUser }
		code, out, errOut := e.run("rebuild", "all")
		userExists = old
		if code != ExitOK {
			t.Fatalf("rebuild: %d\n%s%s", code, out, errOut)
		}
		conf, err := os.ReadFile(filepath.Join(e.dir, "root", "live", "nginx.conf"))
		if err != nil {
			t.Fatal(err)
		}
		want := "\nuser nobody;\n"
		if exists {
			want = "\nuser " + render.NginxUser + " " + render.NginxGroup + ";\n"
		}
		if !strings.Contains(string(conf), want) {
			t.Errorf("account exists %t: nginx.conf lacks %q", exists, want)
		}
	}
}

func TestRebuildCommandPartialFailure(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild all: %d\n%s%s", code, out, errOut)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "source.json"),
		[]byte(strings.Replace(cliFixture, "%s", `, "admin": {"http_include": "BROKEN;"}`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := e.run("rebuild", "-json", "domain", "a.test", "b.test")
	if code != ExitError {
		t.Errorf("exit code = %d, want %d", code, ExitError)
	}
	var rep pipeline.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(rep.Domains) != 2 || rep.Domains[1].Outcome != pipeline.OutcomeFailed || rep.Domains[1].Stage != pipeline.StageNginx {
		t.Errorf("report: %+v", rep)
	}
}

func TestRebuildUsage(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no target":      {nil, "missing target"},
		"bad target":     {[]string{"everything"}, "unknown target"},
		"all with args":  {[]string{"all", "x"}, "takes no arguments"},
		"user no names":  {[]string{"user"}, "at least one account"},
		"bad user":       {[]string{"user", "Bad"}, "user"},
		"bad domain":     {[]string{"domain", "-x.test"}, "domain"},
		"domain no name": {[]string{"domain"}, "at least one domain"},
	} {
		code, _, errOut := e.run("rebuild", tc.args...)
		if code != ExitUsage || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: code %d, stderr:\n%s", name, code, errOut)
		}
	}
	var out, errOut bytes.Buffer
	if code := Run([]string{"rebuild", "-settings", "relative", "all"}, &out, &errOut); code != ExitUsage {
		t.Errorf("relative path: code %d", code)
	}
	errOut.Reset()
	same := filepath.Join(e.dir, "same")
	if code := Run([]string{"rebuild", "-settings", same, "-root", same, "-source", "x", "all"}, &out, &errOut); code != ExitUsage ||
		!strings.Contains(errOut.String(), "must be different") {
		t.Errorf("same settings and root: code %d, %s", code, errOut.String())
	}
	errOut.Reset()
	if code, _, stderr := e.run("rebuild", "-force", "user", "alice"); code != ExitUsage || !strings.Contains(stderr, "-force") {
		t.Errorf("-force with user: code %d, %s", code, stderr)
	}
	if code := Run([]string{"status", "x"}, &out, &errOut); code != ExitUsage {
		t.Errorf("status with argument: code %d", code)
	}
}

// status reports a broken live state instead of "nothing applied", and
// does not create anything in the settings directory.
func TestStatusBrokenLive(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild: %d\n%s%s", code, out, errOut)
	}
	if err := os.RemoveAll(filepath.Join(e.dir, "root", "generations", "gen-000000001")); err != nil {
		t.Fatal(err)
	}
	code, out, _ := e.run("status")
	if code != ExitError || !strings.Contains(out, "live:      error:") {
		t.Errorf("status: %d\n%s", code, out)
	}

	empty := t.TempDir()
	var buf bytes.Buffer
	code = Run([]string{"status", "-settings", empty, "-root", filepath.Join(empty, "root")}, &buf, &buf)
	if code != ExitOK {
		t.Errorf("status on empty settings: %d\n%s", code, buf.String())
	}
	if entries, _ := os.ReadDir(empty); len(entries) != 0 {
		t.Errorf("status created %v", entries)
	}
}

// A file in the users or domains directory whose name is no account or
// domain name (a copy with a suffix) holds no settings: status lists it
// and still succeeds. An unreadable directory stays an error.
func TestStatusStraySettingsFile(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild: %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := e.run("status", "-json"); code != ExitOK || strings.Contains(out, "settings_stray") {
		t.Errorf("status -json without stray files: %d\n%s", code, out)
	}
	settings := filepath.Join(e.dir, "settings")
	for _, f := range []string{"users/alice.json", "domains/a.test.conf~bak", "domains/Not Valid"} {
		if err := os.WriteFile(filepath.Join(settings, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, _ := e.run("status")
	if code != ExitOK || !strings.Contains(out, "(0 users, 2 domains with settings)") ||
		strings.Count(out, "ignored: ") != 3 || !strings.Contains(out, "alice.json") || strings.Contains(out, "error") {
		t.Errorf("status: %d\n%s", code, out)
	}
	code, out, _ = e.run("status", "-json")
	var st statusReport
	if code != ExitOK || json.Unmarshal([]byte(out), &st) != nil || len(st.SettingsStray) != 3 || st.SettingsError != "" || st.Domains != 2 {
		t.Errorf("status -json: %d %+v\n%s", code, st, out)
	}

	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	users := filepath.Join(settings, "users")
	if err := os.Chmod(users, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(users, 0o700) }) //nolint:gosec // a directory needs the x bit; restores what store.Open made
	if code, out, _ = e.run("status"); code != ExitError || !strings.Contains(out, "error:") {
		t.Errorf("unreadable users directory: %d\n%s", code, out)
	}
}

// Without -source, rebuild reads the cPanel data (A-1).
func TestRebuildReadsCPanelA1(t *testing.T) {
	e := newCLIEnv(t, "{}")
	st, err := store.Open(filepath.Join(e.dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := model.ModeProxy
	if err := st.SaveDomain("example.com", model.Settings{Mode: &proxy}); err != nil {
		t.Fatal(err)
	}
	old := openCPanel
	t.Cleanup(func() { openCPanel = old })
	openCPanel = func() (*cpanel.Source, error) {
		return cpanel.New(cpanel.Config{Root: "../cpanel/testdata/server", Run: func(context.Context, string, ...string) ([]byte, error) {
			return os.ReadFile("../cpanel/testdata/listips.json")
		}})
	}
	var out, errOut bytes.Buffer
	code := Run(append(append([]string{"rebuild"}, e.args...), "all"), &out, &errOut)
	// The other domains of the tree have no settings file, so the
	// operation reports failures.
	if code != ExitError {
		t.Fatalf("code %d\n%s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{
		"applied     example.com (user1, proxy)",
		"FAILED      shop.example.com (user1): settings: domain has no settings file",
		"FAILED      example.info (user2): settings",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}
