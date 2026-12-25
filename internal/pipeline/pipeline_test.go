// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/pipeline/fixture"
	"github.com/fornex/fngx/internal/render"
)

// fakeNginx imitates nginx: "nginx -t" fails for every file that contains
// a line "BROKEN;" and names that file and line, the way nginx reports an
// unknown directive. Reload counts calls; nginx is "not running" unless
// running is set.
type fakeNginx struct {
	mu        sync.Mutex
	tests     int
	reloads   int
	running   bool
	reloadErr error
	// failReloads, when positive, fails only that many reloads.
	failReloads int
	// onReload, when set, runs at the start of every reload.
	onReload func()
	// refuse, when set, returns an error message of the test for the set in
	// dir, or "".
	refuse func(dir string) string
}

func (f *fakeNginx) Test(_ context.Context, conf string) (string, error) {
	f.mu.Lock()
	f.tests++
	f.mu.Unlock()
	var out []string
	err := filepath.WalkDir(filepath.Dir(conf), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p) //nolint:gosec // test file
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for n := 1; sc.Scan(); n++ {
			if strings.TrimSpace(sc.Text()) == "BROKEN;" {
				out = append(out, fmt.Sprintf("nginx: [emerg] unknown directive \"BROKEN\" in %s:%d", p, n))
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if f.refuse != nil {
		if msg := f.refuse(filepath.Dir(conf)); msg != "" {
			out = append(out, msg)
		}
	}
	if len(out) > 0 {
		return strings.Join(out, "\n") + "\nnginx: configuration file " + conf + " test failed\n",
			fmt.Errorf("%w: exit status 1", apply.ErrConfigInvalid)
	}
	return "nginx: configuration file " + conf + " test is successful\n", nil
}

func (f *fakeNginx) Reload(context.Context, string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onReload != nil {
		f.onReload()
	}
	f.reloads++
	if f.reloadErr != nil && f.failReloads >= 0 {
		if f.failReloads > 0 {
			f.failReloads--
			if f.failReloads == 0 {
				f.failReloads = -1 // later reloads succeed
			}
		}
		return "reload failed", f.reloadErr
	}
	if !f.running {
		return "", apply.ErrNotRunning
	}
	return "", nil
}

// Base fixture: two accounts, three domains in three modes.
type fx struct {
	Server   map[string]any `json:"server"`
	Accounts []fxAccount    `json:"accounts"`
}

type fxAccount struct {
	User      string     `json:"user"`
	Domains   []fxDomain `json:"domains"`
	Suspended bool       `json:"suspended,omitempty"`
}

type fxDomain struct {
	Name      string            `json:"name"`
	Kind      string            `json:"kind,omitempty"`
	Aliases   []string          `json:"aliases,omitempty"`
	DocRoot   string            `json:"docroot"`
	PHPSocket string            `json:"php_socket,omitempty"`
	Admin     map[string]string `json:"admin,omitempty"`
	// ServiceName is the cPanel service name (U-16).
	ServiceName string `json:"service_name,omitempty"`
	// cPanel service subdomains (M-2).
	ServiceSubdomains []string `json:"service_subdomains,omitempty"`
	OtherServiceNames []string `json:"other_service_names,omitempty"`
}

func baseFixture() *fx {
	return &fx{
		Server: map[string]any{"apache": map[string]string{"http": "127.0.0.1:8080"}},
		Accounts: []fxAccount{
			{User: "alice", Domains: []fxDomain{
				{Name: "a.test", Aliases: []string{"www.a.test"}, DocRoot: "/home/alice/public_html", PHPSocket: "/run/php/alice.sock"},
				{Name: "b.test", DocRoot: "/home/alice/b"},
			}},
			{User: "bob", Domains: []fxDomain{
				{Name: "c.test", DocRoot: "/home/bob/public_html"},
			}},
		},
	}
}

func (f *fx) domain(name string) *fxDomain {
	for i := range f.Accounts {
		for j := range f.Accounts[i].Domains {
			if f.Accounts[i].Domains[j].Name == name {
				return &f.Accounts[i].Domains[j]
			}
		}
	}
	panic("no domain " + name)
}

func (f *fx) source(t *testing.T) *fixture.Source {
	t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	s, err := fixture.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type env struct {
	t       *testing.T
	dir     string
	store   *store.Store
	engine  *apply.Engine
	nginx   *fakeNginx
	journal *bytes.Buffer
	jmu     *sync.Mutex
	// modsec is passed as Config.ModSecurity.
	modsec func(context.Context) (*render.ModSecInput, error)
	// domainData is passed as Config.DomainData.
	domainData []pipeline.DomainData
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	ng := &fakeNginx{}
	e := &env{t: t, dir: dir, store: st, nginx: ng, journal: &bytes.Buffer{}, jmu: &sync.Mutex{}}
	eng, err := apply.New(apply.Config{
		Root: filepath.Join(dir, "root"), MainFile: apply.DefaultMainFile, Keep: 2, MaxTests: 32,
		Nginx: ng, Logger: apply.NewLogger(lockedWriter{e.jmu, e.journal}),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.engine = eng
	// Modes: a.test nginx, b.test proxy, c.test hybrid.
	e.register("a.test", model.ModeNginx)
	e.register("b.test", model.ModeProxy)
	e.register("c.test", model.ModeHybrid)
	return e
}

func (e *env) register(d string, m model.Mode) {
	e.t.Helper()
	if err := e.store.SaveDomain(model.Domain(d), model.Settings{Mode: &m}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) pipeline(src pipeline.Source, extras pipeline.Extras) *pipeline.Pipeline {
	e.t.Helper()
	r, err := render.New(render.Config{})
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := pipeline.New(pipeline.Config{
		Store: e.store, Source: src, Extras: extras, Renderer: r, Server: render.DefaultServer(),
		Engine: e.engine, Logger: slog.New(slog.NewJSONHandler(lockedWriter{e.jmu, e.journal}, nil)),
		ModSecurity: e.modsec, DomainData: e.domainData,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e *env) run(f *fx, t pipeline.Target) (*pipeline.Report, error) {
	e.t.Helper()
	src := f.source(e.t)
	return e.pipeline(src, src).Rebuild(context.Background(), t)
}

func (e *env) mustRun(f *fx, t pipeline.Target) *pipeline.Report {
	e.t.Helper()
	rep, err := e.run(f, t)
	if err != nil {
		e.t.Fatalf("rebuild %v: %v", t, err)
	}
	return rep
}

func (e *env) liveUnits() []string {
	e.t.Helper()
	st, err := e.engine.Status()
	if err != nil {
		e.t.Fatal(err)
	}
	return st.Units
}

func (e *env) liveFile(rel string) string {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.dir, "root", "live", rel)) //nolint:gosec // test file
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

func outcomes(rep *pipeline.Report) map[string]string {
	m := map[string]string{}
	for _, d := range rep.Domains {
		v := string(d.Outcome)
		if d.Stage != "" {
			v += "/" + string(d.Stage)
		}
		m[string(d.Domain)] = v
	}
	return m
}

func wantOutcomes(t *testing.T, rep *pipeline.Report, want map[string]string) {
	t.Helper()
	got := outcomes(rep)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("outcomes = %v, want %v\nreport: %+v", got, want, rep)
	}
}

func TestRebuildAll(t *testing.T) {
	e := newEnv(t)
	rep := e.mustRun(baseFixture(), pipeline.Target{All: true})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "applied", "c.test": "applied"})
	if !rep.OK() || !rep.Applied || rep.Unchanged || rep.Generation == "" {
		t.Fatalf("report: %+v", rep)
	}
	if rep.Reloaded {
		t.Error("Reloaded set although nginx is not running")
	}
	if got := e.liveUnits(); !slices.Equal(got, []string{"a.test", "b.test", "c.test"}) {
		t.Errorf("live units = %v", got)
	}
	if e.nginx.reloads != 1 {
		t.Errorf("reloads = %d, want 1 (A-6)", e.nginx.reloads)
	}
	// Modes from the settings store reached the generator.
	for d, m := range map[string]model.Mode{"a.test": model.ModeNginx, "b.test": model.ModeProxy, "c.test": model.ModeHybrid} {
		for _, r := range rep.Domains {
			if string(r.Domain) == d && r.Mode != m {
				t.Errorf("%s: mode %s, want %s", d, r.Mode, m)
			}
		}
	}
	if !strings.Contains(e.liveFile("vhosts/a.test.conf"), "alice.sock") {
		t.Error("PHP-FPM socket from extras missing in a.test")
	}

	// Same input again: nothing changes, no reload.
	e.nginx.running = true
	rep = e.mustRun(baseFixture(), pipeline.Target{All: true})
	if !rep.OK() || !rep.Unchanged || rep.Reloaded {
		t.Fatalf("second run: %+v", rep)
	}
	if e.nginx.reloads != 1 {
		t.Errorf("reloads = %d after an unchanged run", e.nginx.reloads)
	}
}

// N-4: a domain nginx refuses keeps its live configuration; the others
// are applied with one reload.
func TestBrokenDomainIsolated(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	before := e.liveFile("vhosts/b.test.conf")
	e.nginx.running = true
	reloads := e.nginx.reloads

	f := baseFixture()
	f.domain("b.test").Admin = map[string]string{"http_include": "BROKEN;"}
	f.domain("a.test").Aliases = []string{"www.a.test", "new.a.test"}
	f.domain("c.test").DocRoot = "/home/bob/new"
	rep := e.mustRun(f, pipeline.Target{All: true})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "failed/nginx", "c.test": "applied"})
	if rep.OK() || !rep.Applied || !rep.Reloaded {
		t.Fatalf("report: %+v", rep)
	}
	for _, d := range rep.Domains {
		if d.Domain == "b.test" && !strings.Contains(d.Error, "BROKEN") {
			t.Errorf("b.test error does not show the nginx output: %q", d.Error)
		}
	}
	if e.liveFile("vhosts/b.test.conf") != before {
		t.Error("b.test live configuration changed")
	}
	if !strings.Contains(e.liveFile("vhosts/a.test.conf"), "new.a.test") ||
		!strings.Contains(e.liveFile("vhosts/c.test.conf"), "/home/bob/new") {
		t.Error("healthy domains not applied")
	}
	if got := e.nginx.reloads - reloads; got != 1 {
		t.Errorf("reloads = %d, want 1", got)
	}
	if got := e.liveUnits(); !slices.Equal(got, []string{"a.test", "b.test", "c.test"}) {
		t.Errorf("live units = %v", got)
	}
}

// A domain whose settings are missing or which the generator refuses
// fails alone (N-4), and "all" then removes nothing it should keep.
func TestPreApplyFailures(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	before := e.liveFile("vhosts/a.test.conf")

	if err := e.store.DeleteDomain("c.test"); err != nil {
		t.Fatal(err)
	}
	f := baseFixture()
	f.domain("a.test").PHPSocket = "" // nginx mode needs a socket
	f.domain("b.test").DocRoot = "/home/alice/b2"
	rep := e.mustRun(f, pipeline.Target{All: true})
	wantOutcomes(t, rep, map[string]string{"a.test": "failed/render", "b.test": "applied", "c.test": "failed/settings"})
	if got := e.liveUnits(); !slices.Equal(got, []string{"a.test", "b.test", "c.test"}) {
		t.Errorf("live units = %v; failed domains must stay", got)
	}
	if e.liveFile("vhosts/a.test.conf") != before {
		t.Error("a.test changed")
	}
	if !strings.Contains(e.liveFile("vhosts/b.test.conf"), "/home/alice/b2") {
		t.Error("b.test not applied")
	}
}

func TestRemoval(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})

	f := baseFixture()
	f.Accounts = f.Accounts[:1] // bob and c.test are gone from cPanel
	rep := e.mustRun(f, pipeline.Target{All: true})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "applied", "c.test": "removed"})
	if got := e.liveUnits(); !slices.Equal(got, []string{"a.test", "b.test"}) {
		t.Errorf("live units = %v", got)
	}

	// Removal while another domain fails: the change is not full, so the
	// stale domain is removed explicitly.
	e2 := newEnv(t)
	e2.mustRun(baseFixture(), pipeline.Target{All: true})
	f = baseFixture()
	f.Accounts[1].Domains = nil
	f.domain("a.test").PHPSocket = ""
	rep = e2.mustRun(f, pipeline.Target{All: true})
	wantOutcomes(t, rep, map[string]string{"a.test": "failed/render", "b.test": "applied", "c.test": "removed"})
	if got := e2.liveUnits(); !slices.Equal(got, []string{"a.test", "b.test"}) {
		t.Errorf("live units = %v", got)
	}
}

func TestRemovalByDomain(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	f := baseFixture()
	f.Accounts = f.Accounts[:1]
	rep := e.mustRun(f, pipeline.Target{Domains: []model.Domain{"c.test", "nosuch.test"}})
	wantOutcomes(t, rep, map[string]string{"c.test": "removed", "nosuch.test": "failed/source"})
	if got := e.liveUnits(); !slices.Equal(got, []string{"a.test", "b.test"}) {
		t.Errorf("live units = %v", got)
	}
}

// A rebuild of users and domains is one change and one reload (A-6), and
// leaves other domains alone.
func TestRebuildSubset(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	e.nginx.running = true
	reloads := e.nginx.reloads
	cBefore := e.liveFile("vhosts/c.test.conf")

	f := baseFixture()
	f.domain("a.test").DocRoot = "/home/alice/a2"
	f.domain("b.test").DocRoot = "/home/alice/b2"
	f.domain("c.test").DocRoot = "/home/bob/c2" // not in the target
	rep := e.mustRun(f, pipeline.Target{Users: []model.User{"alice", "alice"}, Domains: []model.Domain{"a.test"}})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "applied"})
	if !rep.OK() || !rep.Reloaded {
		t.Fatalf("report: %+v", rep)
	}
	if got := e.nginx.reloads - reloads; got != 1 {
		t.Errorf("reloads = %d, want 1", got)
	}
	if e.liveFile("vhosts/c.test.conf") != cBefore {
		t.Error("c.test changed by a rebuild of alice")
	}
	if !strings.Contains(e.liveFile("vhosts/b.test.conf"), "/home/alice/b2") {
		t.Error("b.test not applied")
	}

	// A user rebuild does not remove domains (their owner is unknown).
	f = baseFixture()
	f.Accounts[1].Domains = nil
	rep = e.mustRun(f, pipeline.Target{Users: []model.User{"bob"}})
	if len(rep.Domains) != 0 || rep.Applied {
		t.Fatalf("report: %+v", rep)
	}
	if got := e.liveUnits(); !slices.Equal(got, []string{"a.test", "b.test", "c.test"}) {
		t.Errorf("live units = %v", got)
	}
}

func TestNothingToApply(t *testing.T) {
	e := newEnv(t)
	if err := e.store.DeleteDomain("a.test"); err != nil {
		t.Fatal(err)
	}
	rep := e.mustRun(baseFixture(), pipeline.Target{Domains: []model.Domain{"a.test"}})
	wantOutcomes(t, rep, map[string]string{"a.test": "failed/settings"})
	if rep.Applied || rep.OK() || e.nginx.tests != 0 {
		t.Fatalf("report: %+v, tests %d", rep, e.nginx.tests)
	}
	if !strings.Contains(rep.Domains[0].Error, "not registered") {
		t.Errorf("error = %q", rep.Domains[0].Error)
	}
}

func TestDomainClaimedTwice(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	f.Accounts[1].Domains = append(f.Accounts[1].Domains, fxDomain{Name: "b.test", DocRoot: "/home/bob/b"})
	rep := e.mustRun(f, pipeline.Target{All: true})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "failed/source", "c.test": "applied"})
	if got := e.liveUnits(); !slices.Equal(got, []string{"a.test", "c.test"}) {
		t.Errorf("live units = %v", got)
	}
}

// flakySource fails Account for some users.
type flakySource struct {
	pipeline.Source
	fail map[model.User]bool
}

func (s flakySource) Account(ctx context.Context, u model.User) (pipeline.Account, error) {
	if s.fail[u] {
		return pipeline.Account{}, errors.New("cPanel API timeout")
	}
	return s.Source.Account(ctx, u)
}

func TestAccountFailureRemovesNothing(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	f := baseFixture()
	f.Accounts[0].Domains = f.Accounts[0].Domains[:1] // b.test gone
	src := f.source(t)
	rep, err := e.pipeline(flakySource{src, map[model.User]bool{"bob": true}}, src).
		Rebuild(context.Background(), pipeline.Target{All: true})
	if err != nil {
		t.Fatal(err)
	}
	wantOutcomes(t, rep, map[string]string{"a.test": "applied"})
	if len(rep.UserErrors) != 1 || rep.UserErrors[0].User != "bob" || rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
	if got := e.liveUnits(); !slices.Equal(got, []string{"a.test", "b.test", "c.test"}) {
		t.Errorf("live units = %v; nothing may be removed while an account is unknown", got)
	}
	if !strings.Contains(e.journal.String(), "not removing stale domains") {
		t.Error("journal does not explain why nothing was removed")
	}
}

// A-5, N-3: when the reload fails, the engine restores the previous set
// and the report says nothing was applied.
func TestReloadFailure(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	before := e.liveFile("vhosts/b.test.conf")
	e.nginx.running = true
	e.nginx.reloadErr = errors.New("master did not start new workers")
	e.nginx.failReloads = 1 // the rollback's reload works
	f := baseFixture()
	f.domain("b.test").DocRoot = "/home/alice/b2"
	rep, err := e.run(f, pipeline.Target{Domains: []model.Domain{"b.test"}})
	var rerr *apply.ReloadError
	if !errors.As(err, &rerr) {
		t.Fatalf("err = %v, want ReloadError", err)
	}
	wantOutcomes(t, rep, map[string]string{"b.test": "not-applied/apply"})
	if rep.Applied || rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
	if e.liveFile("vhosts/b.test.conf") != before {
		t.Error("live set not restored")
	}
}

func TestTargetValidation(t *testing.T) {
	e := newEnv(t)
	for _, tg := range []pipeline.Target{
		{},
		{All: true, Users: []model.User{"alice"}},
		{Domains: []model.Domain{"Bad..Name"}},
		{Users: []model.User{"no/slash"}},
	} {
		if _, err := e.run(baseFixture(), tg); err == nil {
			t.Errorf("target %+v accepted", tg)
		}
	}
	if e.nginx.tests != 0 {
		t.Error("nginx tested for an invalid target")
	}
}

// A-6: an operation waits for the one before it.
func TestLock(t *testing.T) {
	e := newEnv(t)
	unlock, err := apply.Lock(context.Background(), filepath.Join(e.store.Root(), pipeline.LockName))
	if err != nil {
		t.Fatal(err)
	}
	src := baseFixture().source(t)
	p := e.pipeline(src, src)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := p.Rebuild(ctx, pipeline.Target{All: true}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline while the lock is held", err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := p.Rebuild(context.Background(), pipeline.Target{All: true})
			done <- err
		}()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// N-9: the journal records the operation, failed domains and the summary,
// one JSON object per line, next to the engine's own records.
func TestJournal(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	f.domain("a.test").PHPSocket = ""
	rep := e.mustRun(f, pipeline.Target{All: true})

	var start, failed, done, engine bool
	for line := range strings.Lines(e.journal.String()) {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("journal line is not JSON: %q", line)
		}
		switch {
		case rec["component"] == "apply":
			engine = true
		case rec["component"] != "pipeline" || rec["op"] != rep.ID:
			t.Errorf("record without component/op: %v", rec)
		case rec["msg"] == "rebuild start" && rec["target"] == "all":
			start = true
		case rec["msg"] == "domain failed" && rec["domain"] == "a.test" && rec["stage"] == "render":
			failed = true
		case rec["msg"] == "rebuild done" && rec["failed"] == float64(1) && rec["ok"] == float64(2):
			done = true
		}
	}
	if !start || !failed || !done || !engine {
		t.Errorf("journal incomplete (start %v, failed %v, done %v, engine %v):\n%s", start, failed, done, engine, e.journal)
	}
}

func TestNewChecksConfig(t *testing.T) {
	if _, err := pipeline.New(pipeline.Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
}

// The engine needs a full first change; a subset rebuild on a server with
// nothing live yet is sent as one.
func TestFirstRebuildOfSubset(t *testing.T) {
	e := newEnv(t)
	rep := e.mustRun(baseFixture(), pipeline.Target{Domains: []model.Domain{"b.test"}})
	wantOutcomes(t, rep, map[string]string{"b.test": "applied"})
	if got := e.liveUnits(); !slices.Equal(got, []string{"b.test"}) {
		t.Errorf("live units = %v", got)
	}
}

// When the rollback's reload fails too, nobody knows which set nginx
// runs: the report must say so, not "nothing changed".
func TestReloadAndRollbackFailure(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	e.nginx.running = true
	e.nginx.reloadErr = errors.New("master did not start new workers")
	f := baseFixture()
	f.domain("b.test").DocRoot = "/home/alice/b2"
	rep, err := e.run(f, pipeline.Target{Domains: []model.Domain{"b.test"}})
	var rerr *apply.ReloadError
	if !errors.As(err, &rerr) || rerr.RolledBack {
		t.Fatalf("err = %v, want ReloadError without rollback", err)
	}
	wantOutcomes(t, rep, map[string]string{"b.test": "unknown/apply"})
	if !rep.RollbackFailed || rep.Generation == "" || rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
}

// A failure before the engine runs must not leave domains reported as
// applied.
func TestEarlyFailureReportsNotApplied(t *testing.T) {
	e := newEnv(t)
	src := baseFixture().source(t)
	r, err := render.New(render.Config{})
	if err != nil {
		t.Fatal(err)
	}
	bad := render.DefaultServer()
	bad.HTTPPort = 0 // invalid server input fails the whole render
	p, err := pipeline.New(pipeline.Config{
		Store: e.store, Source: src, Extras: src, Renderer: r, Server: bad,
		Engine: e.engine, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := p.Rebuild(context.Background(), pipeline.Target{All: true})
	if err == nil {
		t.Fatal("invalid server accepted")
	}
	if rep.Count(pipeline.OutcomeApplied) != 0 || rep.Count(pipeline.OutcomeNotApplied) != 3 {
		t.Fatalf("report: %+v", rep)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err = e.pipeline(src, src).Rebuild(ctx, pipeline.Target{All: true})
	if err == nil || rep.Count(pipeline.OutcomeApplied) != 0 {
		t.Fatalf("cancelled: err %v, report %+v", err, rep)
	}
}

// An account without domains is a successful no-op.
func TestEmptyAccountIsOK(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	f := baseFixture()
	f.Accounts[1].Domains = nil
	rep := e.mustRun(f, pipeline.Target{Users: []model.User{"bob"}})
	if !rep.Nothing || !rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
}

// A source that suddenly lists no accounts must not take every site down.
func TestMassRemovalRefused(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	f := baseFixture()
	f.Accounts = nil
	rep, err := e.run(f, pipeline.Target{All: true})
	if !errors.Is(err, pipeline.ErrMassRemoval) {
		t.Fatalf("err = %v", err)
	}
	if rep.Count(pipeline.OutcomeRemoved) != 0 || rep.Count(pipeline.OutcomeNotApplied) != 3 {
		t.Errorf("report: %+v", rep)
	}
	if got := e.liveUnits(); len(got) != 3 {
		t.Fatalf("live units = %v", got)
	}
	src := f.source(t)
	rep, err = e.pipeline(src, src).Rebuild(context.Background(), pipeline.Target{All: true, Force: true})
	if err != nil || rep.Count(pipeline.OutcomeRemoved) != 3 || len(e.liveUnits()) != 0 {
		t.Fatalf("forced: err %v, report %+v, live %v", err, rep, e.liveUnits())
	}
	// Removing one of three is not mass removal.
	e2 := newEnv(t)
	e2.mustRun(baseFixture(), pipeline.Target{All: true})
	f = baseFixture()
	f.Accounts = f.Accounts[:1]
	if rep := e2.mustRun(f, pipeline.Target{All: true}); !rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
}

// Every changed domain rejected by nginx: the live set stays, no reload.
func TestAllChangesRejected(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	gen := e.mustRun(baseFixture(), pipeline.Target{All: true}).Generation
	reloads := e.nginx.reloads
	f := baseFixture()
	f.domain("b.test").Admin = map[string]string{"http_include": "BROKEN;"}
	rep := e.mustRun(f, pipeline.Target{Domains: []model.Domain{"b.test"}})
	wantOutcomes(t, rep, map[string]string{"b.test": "failed/nginx"})
	if !rep.Applied || !rep.Unchanged || rep.Generation != gen || rep.OK() || e.nginx.reloads != reloads {
		t.Fatalf("report: %+v, reloads %d->%d", rep, reloads, e.nginx.reloads)
	}
}

// rebuild domain refuses a domain two accounts claim, like "all" does.
func TestRebuildDomainClaimedTwice(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	f.Accounts[1].Domains = append(f.Accounts[1].Domains, fxDomain{Name: "b.test", DocRoot: "/home/bob/b"})
	rep := e.mustRun(f, pipeline.Target{Domains: []model.Domain{"a.test", "b.test"}})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "failed/source"})
}

// domainErrSource reports a read error for some domains.
type domainErrSource struct {
	pipeline.Source
	bad model.Domain
}

func (s domainErrSource) Account(ctx context.Context, u model.User) (pipeline.Account, error) {
	a, err := s.Source.Account(ctx, u)
	for i := range a.Domains {
		if a.Domains[i].Name == s.bad {
			a.Domains[i] = pipeline.Domain{Name: s.bad, Err: errors.New("vhost file unreadable")}
		}
	}
	return a, err
}

// N-4: a domain the source could not read fails alone and keeps its live
// configuration, even in "rebuild all".
func TestDomainReadErrorN4(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	src := baseFixture().source(t)
	for _, tg := range []pipeline.Target{{All: true}, {Domains: []model.Domain{"b.test"}}} {
		rep, err := e.pipeline(domainErrSource{src, "b.test"}, src).Rebuild(context.Background(), tg)
		if err != nil {
			t.Fatal(err)
		}
		r := rep.Domains[slices.IndexFunc(rep.Domains, func(r pipeline.DomainResult) bool { return r.Domain == "b.test" })]
		if r.Outcome != pipeline.OutcomeFailed || r.Stage != pipeline.StageSource || r.User != "alice" ||
			!strings.Contains(r.Error, "vhost file unreadable") {
			t.Errorf("%v: b.test = %+v", tg, r)
		}
		if got := e.liveUnits(); !slices.Equal(got, []string{"a.test", "b.test", "c.test"}) {
			t.Errorf("%v: live units = %v", tg, got)
		}
	}
}

// partialErrSource keeps the names and document root of a domain next to
// Err, as the cPanel source does when only the certificate is missing.
type partialErrSource struct {
	pipeline.Source
	bad model.Domain
}

func (s partialErrSource) Account(ctx context.Context, u model.User) (pipeline.Account, error) {
	a, err := s.Source.Account(ctx, u)
	for i := range a.Domains {
		if a.Domains[i].Name == s.bad {
			a.Domains[i].Err = errors.New("certificate file missing")
		}
	}
	return a, err
}

// U-16, N-4: a blocked domain is still blocked when only part of its
// cPanel data is missing; a domain that is not blocked fails.
func TestBlockedDomainWithPartialData(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	src := baseFixture().source(t)
	ps := partialErrSource{src, "b.test"}
	tg := pipeline.Target{Domains: []model.Domain{"b.test"}}

	rep, err := e.pipeline(ps, src).Rebuild(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	wantOutcomes(t, rep, map[string]string{"b.test": "failed/source"})

	ds, err := e.store.LoadDomain("b.test")
	if err != nil {
		t.Fatal(err)
	}
	blocked := true
	ds.Blocked = &blocked
	if err := e.store.SaveDomain("b.test", ds); err != nil {
		t.Fatal(err)
	}
	rep, err = e.pipeline(ps, src).Rebuild(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	wantOutcomes(t, rep, map[string]string{"b.test": "applied"})
	if !slices.ContainsFunc(rep.Warnings, func(w string) bool { return strings.Contains(w, "incomplete cPanel data") }) {
		t.Errorf("no warning: %v", rep.Warnings)
	}
	if !strings.Contains(e.liveFile("vhosts/b.test.conf"), "return 444") {
		t.Errorf("b.test not blocked:\n%s", e.liveFile("vhosts/b.test.conf"))
	}
}

// M-1: the IPv6 flag of the cPanel data reaches the generator, so nginx
// listens on the IPv6 wildcard address when Apache did.
func TestServerIPv6FromSource(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	if got := e.liveFile("vhosts/b.test.conf"); strings.Contains(got, "[::]") {
		t.Fatalf("IPv6 listen without the flag:\n%s", got)
	}
	f := baseFixture()
	f.Server["ipv6"] = true
	e.mustRun(f, pipeline.Target{All: true})
	if got := e.liveFile("vhosts/b.test.conf"); !strings.Contains(got, "listen [::]:80;") {
		t.Errorf("no IPv6 listen with the flag:\n%s", got)
	}
}

// The server-only firewall and site settings reach the generator (S-6,
// U-3, U-5): the blocked address list and the hotlink extensions of the
// server file appear in the live configuration.
func TestServerSettingsReachGenerator(t *testing.T) {
	e := newEnv(t)
	deny := []model.IPBlock{"192.0.2.0/24"}
	exts := []model.Extension{"zzz"}
	on := true
	srv := model.Server{
		Defaults: model.Settings{SiteSettings: model.SiteSettings{Hotlink: &on}},
		Firewall: model.ServerFirewall{Deny: &deny},
		Site:     model.ServerSite{HotlinkExtensions: &exts},
	}
	if err := e.store.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	if fw := e.liveFile("firewall/http.conf"); !strings.Contains(fw, "192.0.2.0/24") {
		t.Errorf("server deny list not in firewall/http.conf:\n%s", fw)
	}
	if site := e.liveFile("domains/b.test/site.conf"); !strings.Contains(site, `"\.(?:zzz)$"`) {
		t.Errorf("server hotlink extensions not in site.conf:\n%s", site)
	}
}

// M-2, decision 45: the cPanel service subdomains of a domain go to Apache
// in its own server block whatever the mode, a blocked domain answers them
// and its other service names with 444, and the server's own name gets
// hostname.conf.
func TestServiceNamesReachGenerator_M2(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	f.Server["hostname"] = map[string]any{"Name": "host.test"}
	f.domain("a.test").ServiceSubdomains = []string{"cpanel.a.test", "webmail.a.test"}
	f.domain("a.test").OtherServiceNames = []string{"whm.a.test"}
	f.domain("c.test").ServiceSubdomains = []string{"cpanel.c.test"}
	f.domain("c.test").OtherServiceNames = []string{"whm.c.test", "cpanel.parked.test"}
	blocked, hybrid := true, model.ModeHybrid
	if err := e.store.SaveDomain("c.test", model.Settings{Mode: &hybrid, DomainState: model.DomainState{Blocked: &blocked}}); err != nil {
		t.Fatal(err)
	}
	if rep := e.mustRun(f, pipeline.Target{All: true}); !rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
	a := e.liveFile("vhosts/a.test.conf") // nginx mode
	if !strings.Contains(a, "server_name cpanel.a.test webmail.a.test;") || !strings.Contains(a, "proxy_pass http://127.0.0.1:8080;") ||
		strings.Contains(a, "whm.a.test") {
		t.Errorf("a.test:\n%s", a)
	}
	c := e.liveFile("vhosts/c.test.conf")
	if !strings.Contains(c, "server_name c.test cpanel.c.test cpanel.parked.test whm.c.test;") || strings.Contains(c, "proxy_pass") {
		t.Errorf("blocked c.test:\n%s", c)
	}
	if h := e.liveFile("hostname.conf"); !strings.Contains(h, "server_name host.test;") {
		t.Errorf("hostname.conf:\n%s", h)
	}
	if m := e.liveFile("nginx.conf"); !strings.Contains(m, "include hostname.conf;") {
		t.Errorf("nginx.conf does not include hostname.conf")
	}
}

// M-7, row 11: the server's static list decides what nginx serves itself
// for a hybrid domain; without one the built-in list applies, and an empty
// list leaves every request to Apache.
func TestServerStaticExtensions_M7(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	if v := e.liveFile("vhosts/c.test.conf"); !strings.Contains(v, "|woff2|") {
		t.Errorf("built-in list not used:\n%s", v)
	}
	for _, tc := range []struct {
		exts []model.Extension
		want string // in the hybrid vhost; empty: no static location
	}{
		{[]model.Extension{"qqq", "css"}, `location ~* "\.(?:css|qqq)$"`},
		{[]model.Extension{}, ""},
	} {
		exts := tc.exts
		if err := e.store.SaveServer(model.Server{Site: model.ServerSite{StaticExtensions: &exts}}); err != nil {
			t.Fatal(err)
		}
		if rep := e.mustRun(baseFixture(), pipeline.Target{All: true}); !rep.OK() {
			t.Fatalf("report: %+v", rep)
		}
		v := e.liveFile("vhosts/c.test.conf")
		if tc.want != "" && !strings.Contains(v, tc.want) || strings.Contains(v, "woff2") {
			t.Errorf("list %v: vhost:\n%s", tc.exts, v)
		}
		if tc.want == "" && strings.Contains(v, "try_files $uri @backend") {
			t.Errorf("empty list still serves files:\n%s", v)
		}
	}
}

// U-2, M-1: the server's body limit, proxy values and SSL protocols reach
// the main file; TLS 1.0 lowers OpenSSL's security level; without TLSv1.3
// HTTP/3 is left out instead of failing.
func TestServerTuningReachesMain(t *testing.T) {
	e := newEnv(t)
	body, timeout := model.Size("10m"), 42
	protocols := []model.TLSProtocol{model.TLSv1, model.TLSv12}
	srv := model.Server{
		Defaults: model.Settings{TuningSettings: model.TuningSettings{MaxBodySize: &body, ProxyReadTimeout: &timeout}},
		TLS:      model.ServerTLS{Protocols: &protocols},
	}
	if err := e.store.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	rep := e.mustRun(baseFixture(), pipeline.Target{All: true})
	if !rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
	main := e.liveFile("nginx.conf")
	for _, want := range []string{"client_max_body_size 10m;", "proxy_read_timeout 42s;", "proxy_send_timeout 300s;",
		"ssl_protocols TLSv1 TLSv1.2;", `ssl_ciphers "HIGH:!aNULL:!MD5:@SECLEVEL=0";`} {
		if !strings.Contains(main, want) {
			t.Errorf("nginx.conf lacks %q", want)
		}
	}
	if strings.Contains(main, "quic") {
		t.Error("HTTP/3 listeners without TLSv1.3")
	}
}
