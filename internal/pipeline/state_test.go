// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

func (e *env) setState(f *fx, d string, field model.Field, on bool) (*pipeline.StateResult, error) {
	e.t.Helper()
	src := f.source(e.t)
	return e.pipeline(src, src).SetState(context.Background(), model.Domain(d), field, on)
}

func (e *env) domainFile(d string) string {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.store.Root(), "domains", d)) //nolint:gosec // test file
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

func wantState(t *testing.T, res *pipeline.StateResult, blocked, limited, changed bool) {
	t.Helper()
	if res.Blocked == nil || res.RequestLimited == nil || *res.Blocked != blocked || *res.RequestLimited != limited || res.Changed != changed {
		t.Fatalf("result %+v, want blocked=%v limited=%v changed=%v", res, blocked, limited, changed)
	}
}

// TestSetStateBlock: blocking changes only the state key and makes every
// name of the domain answer 444; blocking again changes nothing; lifting
// the block restores the file and the configuration exactly (U-14, U-15,
// U-16).
func TestSetStateBlock(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	f.domain("b.test").ServiceName = "b.a.test"
	e.mustRun(f, pipeline.Target{All: true})
	vhost, file := e.liveFile("vhosts/b.test.conf"), e.domainFile("b.test")
	other := e.liveFile("vhosts/c.test.conf")
	if strings.Contains(vhost, "b.a.test") {
		t.Fatal("service name served before blocking")
	}

	res, err := e.setState(f, "b.test", model.FieldBlocked, true)
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, res, true, false, true)
	if res.User != "alice" || res.Mode != model.ModeProxy || !res.Rebuild.OK() {
		t.Errorf("result %+v, report %+v", res, res.Rebuild)
	}
	blocked := e.liveFile("vhosts/b.test.conf")
	if !strings.Contains(blocked, "server_name b.test b.a.test;") || !strings.Contains(blocked, "return 444;") || strings.Contains(blocked, "proxy_pass") {
		t.Errorf("blocked vhost:\n%s", blocked)
	}
	if e.liveFile("vhosts/c.test.conf") != other {
		t.Error("another domain changed")
	}
	st, err := e.store.LoadDomain("b.test")
	if err != nil || st.Mode == nil || *st.Mode != model.ModeProxy || st.Blocked == nil || !*st.Blocked {
		t.Errorf("stored settings %+v, %v", st, err)
	}

	res, err = e.setState(f, "b.test", model.FieldBlocked, true)
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, res, true, false, false)
	if !res.Rebuild.Unchanged {
		t.Errorf("second block: %+v", res.Rebuild)
	}

	res, err = e.setState(f, "b.test", model.FieldBlocked, false)
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, res, false, false, true)
	if got := e.liveFile("vhosts/b.test.conf"); got != vhost {
		t.Errorf("vhost after unblocking:\n%s\nwant\n%s", got, vhost)
	}
	if got := e.domainFile("b.test"); got != file {
		t.Errorf("settings after unblocking:\n%s\nwant\n%s", got, file)
	}
	if !strings.Contains(e.journal.String(), `"msg":"domain state"`) {
		t.Error("no journal record of the state change (N-9)")
	}
}

// TestSetStateLimit: the request limit adds its file to the domain and
// leaves the rest of the vhost as it was (decision 29, U-15).
func TestSetStateLimit(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	e.mustRun(f, pipeline.Target{All: true})
	vhost, file := e.liveFile("vhosts/c.test.conf"), e.domainFile("c.test")
	res, err := e.setState(f, "c.test", model.FieldRequestLimited, true)
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, res, false, true, true)
	got := e.liveFile("vhosts/c.test.conf")
	// Hybrid: the limit is in "location /" and "@backend", both to Apache.
	const inc = "        include domains/c.test/limit.conf;\n"
	if strings.Count(got, inc) != 2 || strings.ReplaceAll(got, inc, "") != vhost {
		t.Errorf("limited vhost:\n%s\nunlimited:\n%s", got, vhost)
	}
	if lim := e.liveFile("domains/c.test/limit.conf"); !strings.Contains(lim, "limit_req_status 445;") {
		t.Errorf("limit file:\n%s", lim)
	}
	// Blocked and limited: the block wins, the limit is kept for later.
	if _, err := e.setState(f, "c.test", model.FieldBlocked, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.setState(f, "c.test", model.FieldBlocked, false); err != nil {
		t.Fatal(err)
	}
	if e.liveFile("vhosts/c.test.conf") != got {
		t.Error("limit lost after block and unblock")
	}
	if _, err := e.setState(f, "c.test", model.FieldRequestLimited, false); err != nil {
		t.Fatal(err)
	}
	if e.liveFile("vhosts/c.test.conf") != vhost || e.domainFile("c.test") != file {
		t.Error("vhost or settings not restored after the limit was lifted")
	}
}

// TestSetStateUnknownDomain: a domain that is not in the cPanel data or
// has no settings is refused before anything changes; a rebuild of it
// would remove its configuration.
func TestSetStateUnknownDomain(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	e.mustRun(f, pipeline.Target{All: true})
	gone := baseFixture()
	gone.Accounts[1].Domains = nil // c.test is no longer in cPanel
	res, err := e.setState(gone, "c.test", model.FieldBlocked, true)
	if !errors.Is(err, pipeline.ErrUnknownDomain) || res.Blocked != nil || res.Rebuild != nil {
		t.Fatalf("not in cPanel: %+v, %v", res, err)
	}
	if units := e.liveUnits(); len(units) != 3 {
		t.Errorf("live units %v", units)
	}
	if err := e.store.DeleteDomain("c.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.setState(f, "c.test", model.FieldBlocked, true); !errors.Is(err, pipeline.ErrUnknownDomain) {
		t.Errorf("no settings file: %v", err)
	}
	if _, err := e.store.LoadDomain("c.test"); err == nil {
		t.Error("settings file created")
	}
	if _, err := e.setState(f, "c.test", model.FieldMode, true); err == nil {
		t.Error("SetState accepted the mode field")
	}
}

// TestSetStateRevertedWhenNotApplied: when the new configuration is not
// applied, the stored state goes back to the live one.
func TestSetStateRevertedWhenNotApplied(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	e.mustRun(f, pipeline.Target{All: true})
	file, vhost := e.domainFile("b.test"), e.liveFile("vhosts/b.test.conf")
	e.nginx.running = true
	e.nginx.reloadErr = errors.New("master did not start new workers")
	e.nginx.failReloads = 1 // the rollback's reload works
	res, err := e.setState(f, "b.test", model.FieldBlocked, true)
	if !errors.Is(err, pipeline.ErrNotApplied) {
		t.Fatalf("err = %v, want ErrNotApplied", err)
	}
	if !res.Reverted || res.Blocked == nil || *res.Blocked {
		t.Errorf("result %+v", res)
	}
	if e.domainFile("b.test") != file || e.liveFile("vhosts/b.test.conf") != vhost {
		t.Error("settings or configuration not as before")
	}

	// A domain that nginx -t refuses: the limit is undone, while a block,
	// which renders none of the broken rules, still works (U-16).
	e.nginx.reloadErr = nil
	f.domain("b.test").Admin = map[string]string{"http_include": "BROKEN;"}
	res, err = e.setState(f, "b.test", model.FieldRequestLimited, true)
	if !errors.Is(err, pipeline.ErrNotApplied) || !strings.Contains(err.Error(), "nginx") || !res.Reverted {
		t.Fatalf("limit with broken rules: %+v, %v", res, err)
	}
	if res, err := e.setState(f, "b.test", model.FieldBlocked, true); err != nil || !*res.Blocked {
		t.Fatalf("block with broken rules: %+v, %v", res, err)
	}
}

// TestBlockedServiceNames: the service name is blocked with the domain
// unless it is the account's shared technical domain or a name of another
// domain of the account (U-16).
func TestBlockedServiceNames(t *testing.T) {
	e := newEnv(t)
	srv := model.Server{DomainState: model.ServerDomainState{AccountTechSuffixes: []model.Domain{"host01.example"}}}
	if err := e.store.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	f := baseFixture()
	f.domain("a.test").PHPSocket = "" // nginx mode without a pool: blocking still works
	f.domain("c.test").Aliases = []string{"www.c.test"}
	e.mustRun(baseFixture(), pipeline.Target{All: true})

	for _, c := range []struct {
		svc, names string
		warn       string // part of the warning, "" for none
	}{
		{"alice.host01.example", "a.test www.a.test", ""},
		{"site.alice.host01.example", "a.test site.alice.host01.example www.a.test", ""},
		{"bob.host01.example", "a.test bob.host01.example www.a.test", ""}, // another account's technical name
		{"Site.A.TEST", "a.test site.a.test www.a.test", ""},
		{"www.a.test", "a.test www.a.test", ""},
		{"b.test", "a.test www.a.test", `name of domain "b.test"`},
		{"c.test", "a.test www.a.test", `name of domain "c.test"`},
		{"www.c.test", "a.test www.a.test", `name of domain "c.test"`}, // another account's alias
		{"bad_name.test", "a.test www.a.test", "left open"},
	} {
		f.domain("a.test").ServiceName = c.svc
		res, err := e.setState(f, "a.test", model.FieldBlocked, true)
		if err != nil {
			t.Fatalf("%s: %v", c.svc, err)
		}
		if got := e.liveFile("vhosts/a.test.conf"); !strings.Contains(got, "server_name "+c.names+";") {
			t.Errorf("service name %s:\n%s", c.svc, got)
		}
		warned := strings.Join(res.Warnings, "\n")
		if c.warn == "" && warned != "" || c.warn != "" && !strings.Contains(warned, c.warn) {
			t.Errorf("service name %s: warnings %q, want %q", c.svc, res.Warnings, c.warn)
		}
	}
	if _, err := e.setState(f, "a.test", model.FieldBlocked, false); err == nil {
		t.Error("unblocked a.test although its PHP-FPM socket is missing")
	} else if res, _ := e.store.LoadDomain("a.test"); res.Blocked == nil {
		t.Error("block lifted in the settings although not applied")
	}
}

// TestSetStateRepeatedOnWithFailingRebuild: a repeated "on" succeeds even
// when the rebuild of the domain fails, because the state was already in
// effect; the failure is a warning.
func TestSetStateRepeatedOnWithFailingRebuild(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	e.mustRun(f, pipeline.Target{All: true})
	if _, err := e.setState(f, "b.test", model.FieldRequestLimited, true); err != nil {
		t.Fatal(err)
	}
	f.domain("b.test").Admin = map[string]string{"http_include": "BROKEN;"}
	res, err := e.setState(f, "b.test", model.FieldRequestLimited, true)
	if err != nil || res.Changed || res.Reverted || !*res.RequestLimited {
		t.Fatalf("repeated on: %+v, %v", res, err)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[len(res.Warnings)-1], "already on") {
		t.Errorf("warnings %q", res.Warnings)
	}
}

// TestBlockWithBrokenUserLayer: a broken user layer fails the domains of
// the account, but not a blocked one, which uses nothing of it (U-16).
func TestBlockWithBrokenUserLayer(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	e.mustRun(f, pipeline.Target{All: true})
	if err := os.WriteFile(filepath.Join(e.store.Root(), "users", "alice"), []byte(`{"version":1,"blocked":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := e.setState(f, "b.test", model.FieldBlocked, true)
	if err != nil || !*res.Blocked || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "user settings") {
		t.Fatalf("block: %+v, %v", res, err)
	}
	if !strings.Contains(e.liveFile("vhosts/b.test.conf"), "return 444;") {
		t.Error("b.test not blocked")
	}
	if _, err := e.setState(f, "a.test", model.FieldRequestLimited, true); !errors.Is(err, pipeline.ErrNotApplied) {
		t.Errorf("limit with a broken user layer: %v", err)
	}
}

// TestUndoKeepsOtherChanges: undoing a state that was not applied rereads
// the settings and resets only that state, so a change written meanwhile
// is kept.
func TestUndoKeepsOtherChanges(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	e.mustRun(f, pipeline.Target{All: true})
	e.nginx.running = true
	e.nginx.reloadErr = errors.New("master did not start new workers")
	e.nginx.failReloads = 1
	e.nginx.onReload = func() {
		e.nginx.onReload = nil
		m := model.ModeHybrid
		st, err := e.store.LoadDomain("b.test")
		if err != nil {
			t.Error(err)
			return
		}
		st.Mode = &m
		if err := e.store.SaveDomain("b.test", st); err != nil {
			t.Error(err)
		}
	}
	res, err := e.setState(f, "b.test", model.FieldBlocked, true)
	if !errors.Is(err, pipeline.ErrNotApplied) || !res.Reverted {
		t.Fatalf("%+v, %v", res, err)
	}
	st, err := e.store.LoadDomain("b.test")
	if err != nil || st.Blocked != nil || st.Mode == nil || *st.Mode != model.ModeHybrid {
		t.Errorf("settings after undo: %+v, %v", st, err)
	}
}

// TestSetStateRetryAfterUnknownOutcome: after a change whose reload and
// rollback both failed, the state is stored but may not be live, so a
// retry fails until the rebuild succeeds.
func TestSetStateRetryAfterUnknownOutcome(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	e.mustRun(f, pipeline.Target{All: true})
	e.nginx.running = true
	e.nginx.reloadErr = errors.New("master did not start new workers")
	res, err := e.setState(f, "b.test", model.FieldBlocked, true)
	if !errors.Is(err, pipeline.ErrNotApplied) || !res.Rebuild.RollbackFailed || res.Reverted || !*res.Blocked {
		t.Fatalf("first: %+v, %v", res, err)
	}
	res, err = e.setState(f, "b.test", model.FieldBlocked, true)
	if !errors.Is(err, pipeline.ErrNotApplied) || res.Changed {
		t.Fatalf("retry while nginx fails: %+v, %v", res, err)
	}
	e.nginx.reloadErr = nil
	if res, err = e.setState(f, "b.test", model.FieldBlocked, true); err != nil || res.Changed {
		t.Fatalf("retry after nginx works: %+v, %v", res, err)
	}
}

// TestServiceNameWithUnreadableAccount: an unreadable account elsewhere
// does not leave the service name open; it is a warning.
func TestServiceNameWithUnreadableAccount(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	e.mustRun(f, pipeline.Target{All: true})
	f.domain("b.test").ServiceName = "b.a.test"
	src := f.source(t)
	p := e.pipeline(flakySource{src, map[model.User]bool{"bob": true}}, src)
	res, err := p.SetState(context.Background(), "b.test", model.FieldBlocked, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.liveFile("vhosts/b.test.conf"), "server_name b.test b.a.test;") {
		t.Errorf("service name left open:\n%s", e.liveFile("vhosts/b.test.conf"))
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), `account "bob" could not be read`) {
		t.Errorf("warnings %q", res.Warnings)
	}
}

// blockedPageServer saves server settings with the page of blocked
// domains (decision 94).
func (e *env) blockedPageServer(page string) {
	e.t.Helper()
	if err := e.store.SaveServer(model.Server{DomainState: model.ServerDomainState{BlockedPage: page}}); err != nil {
		e.t.Fatal(err)
	}
}

// TestBlockedPageRefused: a page the rebuild does not accept leaves the
// domain blocked with 444, and the result says why (decision 94).
func TestBlockedPageRefused(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	e.blockedPageServer(filepath.Join(e.dir, "missing.html"))
	res, err := e.setState(f, "b.test", model.FieldBlocked, true)
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, res, true, false, true)
	if !slices.ContainsFunc(res.Warnings, func(w string) bool {
		return strings.Contains(w, "blocked_page") && strings.Contains(w, "missing.html") && strings.Contains(w, "444")
	}) {
		t.Errorf("no warning about the page: %v", res.Warnings)
	}
	if v := e.liveFile("vhosts/b.test.conf"); !strings.Contains(v, "return 444;") || strings.Contains(v, "403") {
		t.Errorf("blocked vhost:\n%s", v)
	}
}

// TestBlockedPageReachesGenerator: an accepted page makes a blocked
// domain answer 403 with it (decision 94). The directories above the
// test's own must be searchable by others, as on Linux (/tmp).
func TestBlockedPageReachesGenerator(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a temporary directory searchable by others")
	}
	e := newEnv(t)
	dir := filepath.Join(e.dir, "pages")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // the page must be readable by nginx workers
		t.Fatal(err)
	}
	// t.TempDir makes two private directories under the system's
	// temporary directory; open them for search.
	for _, d := range []string{e.dir, filepath.Dir(e.dir)} {
		if err := os.Chmod(d, 0o711); err != nil { //nolint:gosec // see above
			t.Fatal(err)
		}
	}
	page := filepath.Join(dir, "blocked.html")
	if err := os.WriteFile(page, []byte("<p>blocked</p>\n"), 0o644); err != nil { //nolint:gosec // see above
		t.Fatal(err)
	}
	e.blockedPageServer(page)
	res, err := e.setState(baseFixture(), "b.test", model.FieldBlocked, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) > 0 {
		t.Errorf("warnings: %v", res.Warnings)
	}
	if v := e.liveFile("vhosts/b.test.conf"); !strings.Contains(v, "return 403;") || !strings.Contains(v, "alias "+page+";") || strings.Contains(v, "444") {
		t.Errorf("blocked vhost:\n%s", v)
	}
}
