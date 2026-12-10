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
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/render"
)

const hookFixture = `{
  "server": {"apache": {"http": "127.0.0.1:8080"}},
  "accounts": [
    {"user": "alice", "domains": [
      {"name": "a.test", "docroot": "/home/alice/public_html"},
      {"name": "b.test", "docroot": "/home/alice/b"}%s
    ]},
    {"user": "bob", "suspended": %s, "domains": []}
  ]
}`

func hookEnv(t *testing.T, newDomain, bobSuspended string) *cliEnv {
	t.Helper()
	e := newCLIEnv(t, strings.Replace(strings.Replace(hookFixture, "%s", newDomain, 1), "%s", bobSuspended, 1))
	e.args = append(e.args, "-queue", filepath.Join(e.dir, "queue"), "-queue-tmp", filepath.Join(e.dir, "queue.tmp"))
	// The server default for new domains is proxy, as on the test server
	// while PHP-FPM is missing (customer decision on new domains, docs/hooks.md).
	st, err := store.Open(filepath.Join(e.dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := model.ModeProxy
	if err := st.SaveServer(model.Server{Defaults: model.Settings{Mode: &proxy}}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *cliEnv) writeState(t *testing.T, installed bool) {
	t.Helper()
	dir := filepath.Join(e.dir, "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := `{"installed": true, "enabled": true, "sites_registered": true}`
	if !installed {
		data = `{"installed": true, "sites_registered": false}`
	}
	if err := os.WriteFile(filepath.Join(dir, "install.json"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// hook runs "hook SUB" with the queue and path options; drain and
// reconcile also get the fixture and the state directory.
func (e *cliEnv) hook(t *testing.T, stdin, sub string) (int, string, string) {
	t.Helper()
	var args []string
	switch sub {
	case "event":
		args = []string{"hook", "event", "-queue", filepath.Join(e.dir, "queue"), "-queue-tmp", filepath.Join(e.dir, "queue.tmp"),
			"-log", filepath.Join(e.dir, "log", "journal.log"), "-state", filepath.Join(e.dir, "state")}
	default:
		args = append([]string{"hook", sub}, e.args...)
		if sub == "reconcile" {
			args = dropFlags(args, "-queue", "-queue-tmp")
		}
		args = append(args, "-source", filepath.Join(e.dir, "source.json"), "-state", filepath.Join(e.dir, "state"))
		if sub == "drain" {
			args = append(args, "-settle", "0s")
		}
	}
	var out, errOut bytes.Buffer
	old := hookStdin
	hookStdin = strings.NewReader(stdin)
	defer func() { hookStdin = old }()
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// dropFlags drops flags and their values from args.
func dropFlags(args []string, drop ...string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		skip := false
		for _, d := range drop {
			if args[i] == d {
				skip = true
			}
		}
		if skip {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}

func asRoot(t *testing.T) {
	t.Helper()
	old := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = old })
}

const parkEvent = `{"context":{"category":"Whostmgr","event":"Domain::park","stage":"post"},"data":{"user":"alice","new_domain":"c.test","target_domain":"a.test"}}`

// A-2: the hook answers cPanel on one line, queues the event and keeps
// nothing of the data but the account.
func TestHookEvent(t *testing.T) {
	asRoot(t)
	e := hookEnv(t, "", "false")
	// Not installed (no state file): the event is ignored and nothing is
	// created.
	if code, out, _ := e.hook(t, parkEvent, "event"); code != ExitOK || !strings.Contains(out, "not installed") {
		t.Fatalf("without state: %d %q", code, out)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "queue")); err == nil {
		t.Fatal("queue created although not installed")
	}
	e.writeState(t, true)
	code, out, errOut := e.hook(t, parkEvent, "event")
	if code != ExitOK || out != "1 queued for fngx\n" || errOut != "" {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}
	ents, err := os.ReadDir(filepath.Join(e.dir, "queue"))
	if err != nil || len(ents) != 1 {
		t.Fatalf("queue: %v, %v", ents, err)
	}
	data, _ := os.ReadFile(filepath.Join(e.dir, "queue", ents[0].Name()))
	var entry map[string]any
	if err := json.Unmarshal(data, &entry); err != nil || entry["event"] != "Whostmgr::Domain::park" || strings.Contains(string(data), "c.test") {
		t.Errorf("entry %s: %v", data, err)
	}
	journal, _ := os.ReadFile(filepath.Join(e.dir, "log", "journal.log"))
	if !strings.Contains(string(journal), `"msg":"hook queued"`) {
		t.Errorf("journal: %s", journal)
	}
}

// manage_hooks calls the script with --describe when a hook is added
// (observed); the answer must not register anything.
func TestHookEventDescribe(t *testing.T) {
	var out bytes.Buffer
	if code := Run([]string{"hook", "event", "--describe"}, &out, &bytes.Buffer{}); code != ExitOK || !strings.HasPrefix(out.String(), "1 ") {
		t.Errorf("code %d, out %q", code, out.String())
	}
}

func TestHookEventNotRoot(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 1000 }
	defer func() { geteuid = old }()
	e := hookEnv(t, "", "false")
	e.writeState(t, true)
	code, out, _ := e.hook(t, parkEvent, "event")
	if code != ExitOK || !strings.HasPrefix(out, "0 ") {
		t.Errorf("code %d, out %q", code, out)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "queue")); err == nil {
		t.Error("queue written")
	}
}

// A-2, M-4, A-6: drain registers the new domain of the account named by
// the events and applies everything in one operation.
func TestHookDrain(t *testing.T) {
	asRoot(t)
	e := hookEnv(t, `, {"name": "c.test", "docroot": "/home/alice/c"}`, "false")
	e.writeState(t, true)
	for range 3 {
		if code, out, _ := e.hook(t, parkEvent, "event"); code != ExitOK || !strings.HasPrefix(out, "1 ") {
			t.Fatalf("event: %d %q", code, out)
		}
	}
	code, out, errOut := e.hook(t, "", "drain")
	if code != ExitOK {
		t.Fatalf("drain: %d\n%s\n%s", code, out, errOut)
	}
	if strings.Count(out, "target: users=alice") != 1 || !strings.Contains(out, "registered  c.test") || !strings.Contains(out, "applied     c.test (alice, proxy)") {
		t.Errorf("output:\n%s", out)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.dir, "queue")); len(ents) != 0 {
		t.Errorf("queue not empty: %v", ents)
	}
	// Nothing queued: nothing to do.
	if code, out, _ := e.hook(t, "", "drain"); code != ExitOK || out != "queue empty\n" {
		t.Errorf("empty drain: %d %q", code, out)
	}
}

// A renamed account keeps its settings and client rules: the drain moves
// them to the new name before it rebuilds (Accounts::Modify, docs/hooks.md).
func TestHookDrainRename(t *testing.T) {
	asRoot(t)
	e := hookEnv(t, "", "false")
	e.writeState(t, true)
	// cPanel already has the new name when the post event runs.
	src := filepath.Join(e.dir, "source.json")
	data, err := os.ReadFile(src) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte(strings.Replace(string(data), `"user": "alice"`, `"user": "carol"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(e.dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	hybrid := model.ModeHybrid
	if err := st.SaveUser("alice", model.Settings{Mode: &hybrid}); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(e.dir, "settings", "client-rules")
	if err := clientrules.Open(rules).Save("alice", "a.test", "expires 1h;\n"); err != nil {
		t.Fatal(err)
	}
	ev := `{"context":{"category":"Whostmgr","event":"Accounts::Modify","stage":"post"},"data":{"user":"alice","newuser":"carol","DNS":"a.test"}}`
	if code, out, _ := e.hook(t, ev, "event"); code != ExitOK || !strings.HasPrefix(out, "1 ") {
		t.Fatalf("event: %d %q", code, out)
	}
	code, out, errOut := e.hook(t, "", "drain")
	if code != ExitOK {
		t.Fatalf("drain: %d\n%s\n%s", code, out, errOut)
	}
	if u, err := st.LoadUser("carol"); err != nil || u.Mode == nil || *u.Mode != model.ModeHybrid {
		t.Errorf("carol's layer: %+v, %v", u, err)
	}
	if _, err := st.LoadUser("alice"); err == nil {
		t.Error("alice's layer left behind")
	}
	if text, err := clientrules.Open(rules).Load("carol", "a.test"); err != nil || text != "expires 1h;\n" {
		t.Errorf("carol's rules: %q, %v", text, err)
	}
	if !strings.Contains(out, "(carol, ") {
		t.Errorf("output:\n%s", out)
	}
}

// The main domain changes together with the account's name
// (Accounts::Modify with newuser and DNS): the reconcile a first drain
// ran recorded a.test as alice's main domain, so the next drain moves the
// settings, the admin's rules and the client's rules of a.test to n.test
// (docs/hooks.md).
func TestHookDrainMainDomain(t *testing.T) {
	asRoot(t)
	e := hookEnv(t, "", "false")
	e.writeState(t, true)
	if code, out, errOut := e.hook(t, "", "reconcile"); code != ExitOK {
		t.Fatalf("reconcile: %d\n%s\n%s", code, out, errOut)
	}
	st, err := store.Open(filepath.Join(e.dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	hybrid := model.ModeHybrid
	if err := st.SaveDomain("a.test", model.Settings{Mode: &hybrid}); err != nil {
		t.Fatal(err)
	}
	crules := clientrules.Open(filepath.Join(e.dir, "settings", "client-rules"))
	if err := crules.Save("alice", "a.test", "expires 1h;\n"); err != nil {
		t.Fatal(err)
	}
	arules := adminrules.Open(filepath.Join(e.dir, "settings", "admin-rules"))
	if err := arules.Save("a.test", render.AdminRules{HTTPInclude: "add_header X-Admin 1;"}); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(e.dir, "source.json")
	data, err := os.ReadFile(src) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(string(data), `"user": "alice"`, `"user": "carol"`, 1)
	next = strings.Replace(next, `"name": "a.test"`, `"name": "n.test"`, 1)
	if err := os.WriteFile(src, []byte(next), 0o600); err != nil {
		t.Fatal(err)
	}
	ev := `{"context":{"category":"Whostmgr","event":"Accounts::Modify","stage":"post"},"data":{"user":"alice","newuser":"carol","DNS":"n.test"}}`
	if code, out, _ := e.hook(t, ev, "event"); code != ExitOK {
		t.Fatalf("event: %d %q", code, out)
	}
	code, out, errOut := e.hook(t, "", "drain")
	if code != ExitOK {
		t.Fatalf("drain: %d\n%s\n%s", code, out, errOut)
	}
	if s, err := st.LoadDomain("n.test"); err != nil || s.Mode == nil || *s.Mode != model.ModeHybrid {
		t.Errorf("n.test settings: %+v, %v", s, err)
	}
	if _, err := st.LoadDomain("a.test"); err == nil {
		t.Error("a.test settings left behind")
	}
	if text, err := crules.Load("carol", "n.test"); err != nil || text != "expires 1h;\n" {
		t.Errorf("client rules of n.test: %q, %v", text, err)
	}
	if r, err := arules.Load("n.test"); err != nil || r.HTTPInclude != "add_header X-Admin 1;" {
		t.Errorf("admin rules of n.test: %+v, %v", r, err)
	}
	if strings.Contains(out, "registered  n.test") || !strings.Contains(out, "n.test") {
		t.Errorf("output:\n%s", out)
	}
}

// A removed account and a new one of the same name in one drain: the
// Accounts::Create event drops the old account's record, so the new
// account's main domain is a new domain and the old one keeps its data.
func TestHookDrainRecreatedAccount(t *testing.T) {
	asRoot(t)
	e := hookEnv(t, "", "false")
	e.writeState(t, true)
	if code, out, errOut := e.hook(t, "", "reconcile"); code != ExitOK {
		t.Fatalf("reconcile: %d\n%s\n%s", code, out, errOut)
	}
	st, err := store.Open(filepath.Join(e.dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(e.dir, "source.json")
	data, err := os.ReadFile(src) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte(strings.Replace(string(data), `"name": "a.test"`, `"name": "n.test"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []string{
		`{"context":{"category":"Whostmgr","event":"Accounts::Remove","stage":"post"},"data":{"user":"alice"}}`,
		`{"context":{"category":"Whostmgr","event":"Accounts::Create","stage":"post"},"data":{"user":"alice","domain":"n.test"}}`,
	} {
		if code, out, _ := e.hook(t, ev, "event"); code != ExitOK {
			t.Fatalf("event: %d %q", code, out)
		}
	}
	code, out, errOut := e.hook(t, "", "drain")
	if code != ExitOK {
		t.Fatalf("drain: %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "registered  n.test") {
		t.Errorf("n.test not registered as new:\n%s", out)
	}
	if _, err := st.LoadDomain("a.test"); err != nil {
		t.Errorf("a.test settings: %v", err)
	}
}

// Before the existing sites are registered (M-5), queued events are
// dropped: registering would give existing sites the new-domain default.
func TestHookDrainNotInstalled(t *testing.T) {
	asRoot(t)
	e := hookEnv(t, `, {"name": "c.test", "docroot": "/home/alice/c"}`, "false")
	e.writeState(t, false)
	e.hook(t, parkEvent, "event")
	code, out, _ := e.hook(t, "", "drain")
	if code != ExitOK || !strings.Contains(out, "1 queued events dropped") {
		t.Fatalf("drain: %d %q", code, out)
	}
	st, _ := store.Open(filepath.Join(e.dir, "settings"))
	if _, err := st.LoadDomain("c.test"); err == nil {
		t.Error("c.test registered")
	}
}

// The periodic reconcile registers and applies every account.
func TestHookReconcile(t *testing.T) {
	e := hookEnv(t, `, {"name": "c.test", "docroot": "/home/alice/c"}`, "true")
	e.writeState(t, true)
	code, out, errOut := e.hook(t, "", "reconcile")
	if code != ExitOK {
		t.Fatalf("reconcile: %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "target: all") || !strings.Contains(out, "registered  c.test") {
		t.Errorf("output:\n%s", out)
	}
	e2 := hookEnv(t, "", "false")
	if code, out, _ := e2.hook(t, "", "reconcile"); code != ExitOK || !strings.Contains(out, "not installed") {
		t.Errorf("without state: %d %q", code, out)
	}
}

// A drain that cannot read the installer state keeps the queue, waits and
// fails, so the path unit does not restart it in a busy loop.
func TestHookDrainStuck(t *testing.T) {
	asRoot(t)
	old := drainRetryDelay
	drainRetryDelay = 0
	defer func() { drainRetryDelay = old }()
	e := hookEnv(t, "", "false")
	e.writeState(t, true)
	e.hook(t, parkEvent, "event")
	if err := os.WriteFile(filepath.Join(e.dir, "state", "install.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := e.hook(t, "", "drain")
	if code != ExitError || !strings.Contains(errOut, "retrying in") {
		t.Fatalf("drain: %d %q", code, errOut)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.dir, "queue")); len(ents) != 1 {
		t.Errorf("queue: %v", ents)
	}
}

// One broken domain does not fail the drain service.
func TestHookDrainDomainFailureIsNotServiceFailure(t *testing.T) {
	asRoot(t)
	e := hookEnv(t, `, {"name": "c.test", "docroot": "/home/alice/c"}`, "false")
	e.writeState(t, true)
	st, _ := store.Open(filepath.Join(e.dir, "settings"))
	nginx := model.ModeNginx // no PHP-FPM socket in the fixture: fails at render
	if err := st.SaveDomain("c.test", model.Settings{Mode: &nginx}); err != nil {
		t.Fatal(err)
	}
	e.hook(t, parkEvent, "event")
	code, out, errOut := e.hook(t, "", "drain")
	if code != ExitOK || !strings.Contains(out, "FAILED      c.test") {
		t.Fatalf("drain: %d\n%s\n%s", code, out, errOut)
	}
}

// T-3: commands without -templates use the directory recorded at install;
// "none" means the built-in templates.
func TestResolveTemplates(t *testing.T) {
	dir := t.TempDir()
	old := installStateDir
	installStateDir = dir
	defer func() { installStateDir = old }()
	if got := resolveTemplates(""); got != "" {
		t.Errorf("without state: %q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "install.json"), []byte(`{"installed": true, "templates": "/etc/fngx-tpl"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"": "/etc/fngx-tpl", "none": "", "/other": "/other"} {
		if got := resolveTemplates(in); got != want {
			t.Errorf("resolveTemplates(%q) = %q, want %q", in, got, want)
		}
	}
}

// After an uninstall a drain creates nothing.
func TestHookDrainNotInstalledCreatesNothing(t *testing.T) {
	e := hookEnv(t, "", "false")
	code, out, _ := e.hook(t, "", "drain")
	if code != ExitOK || !strings.Contains(out, "nothing queued") {
		t.Fatalf("drain: %d %q", code, out)
	}
	for _, p := range []string{"queue.tmp", "log"} {
		if _, err := os.Stat(filepath.Join(e.dir, p)); err == nil {
			t.Errorf("%s created", p)
		}
	}
}

// A reconcile waits while an install, enable or disable holds the
// installer's lock, so it never renders with Apache's ports of before the
// move (A-2, M-6), and goes on once the operation ends.
func TestHookReconcileWaitsForInstaller(t *testing.T) {
	e := hookEnv(t, "", "false")
	e.writeState(t, true)
	unlock, err := apply.Lock(context.Background(), filepath.Join(e.dir, "state", "install.lock"))
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		code     int
		out, err string
	}
	done := make(chan result, 1)
	go func() {
		code, out, errOut := e.hook(t, "", "reconcile")
		done <- result{code, out, errOut}
	}()
	select {
	case r := <-done:
		t.Fatalf("reconcile ran while the installer held its lock: %d\n%s\n%s", r.code, r.out, r.err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.code != ExitOK || !strings.Contains(r.out, "target: all") {
			t.Fatalf("reconcile after the lock: %d\n%s\n%s", r.code, r.out, r.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("reconcile did not go on after the lock was released")
	}
}
