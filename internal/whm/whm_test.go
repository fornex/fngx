// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/i18n"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/pipeline/fixture"
)

const session = "/cpsess0123456789"

const fixtureJSON = `{
  "accounts": [
    {"user": "alice", "domains": [
      {"name": "alice.example", "kind": "main", "aliases": ["www.alice.example", "parked.example", "www.parked.example"]},
      {"name": "blog.alice.example", "kind": "sub"},
      {"name": "new.alice.example", "kind": "sub"}
    ]},
    {"user": "bob", "suspended": true, "domains": [{"name": "bob.example"}]}
  ]
}`

// fakeCore is an ops.Core on a settings directory and a fixture; its
// rebuild applies unless fail is set, and undoes a failed change.
type fakeCore struct {
	st      *store.Store
	fixture string
	fail    error
	busy    bool
}

func (c *fakeCore) Store() (*store.Store, error) { return c.st, nil }

func (c *fakeCore) Source() (pipeline.Source, func(), error) {
	src, err := fixture.Load(c.fixture)
	return src, func() {}, err
}

func (c *fakeCore) PHPVersions(context.Context) ([]model.PHPVersion, error) {
	return []model.PHPVersion{"ea-php82", "ea-php83"}, nil
}

func (c *fakeCore) Change(ctx context.Context, t pipeline.Target, change pipeline.ChangeFunc) (*pipeline.ChangeResult, error) {
	res := &pipeline.ChangeResult{}
	if c.busy {
		<-ctx.Done()
		return res, fmt.Errorf("pipeline: lock: %w", ctx.Err())
	}
	undo, err := change(c.st)
	if err != nil {
		return res, err
	}
	res.Changed = undo != nil
	res.Rebuild = &pipeline.Report{ID: "20261130-120000-abcd", Applied: c.fail == nil, Reloaded: c.fail == nil, Tests: 1}
	for _, d := range t.Domains {
		r := pipeline.DomainResult{Domain: d, Outcome: pipeline.OutcomeApplied}
		if c.fail != nil {
			r.Outcome, r.Stage, r.Error = pipeline.OutcomeFailed, pipeline.StageNginx, c.fail.Error()
		}
		res.Rebuild.Domains = append(res.Rebuild.Domains, r)
	}
	if c.fail != nil {
		if res.Changed {
			_ = undo(c.st)
			res.Reverted = true
		}
		return res, fmt.Errorf("%w: %w", pipeline.ErrNotApplied, c.fail)
	}
	return res, nil
}

type rig struct {
	t      *testing.T
	core   *fakeCore
	h      *Handler
	env    map[string]string
	jobs   []string
	resell string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	fx := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(fx, []byte(fixtureJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy, nginx := model.ModeProxy, model.ModeNginx
	_ = st.SaveDomain("alice.example", model.Settings{Mode: &proxy})
	_ = st.SaveDomain("blog.alice.example", model.Settings{Mode: &nginx})
	_ = st.SaveDomain("bob.example", model.Settings{Mode: &proxy})
	r := &rig{t: t, core: &fakeCore{st: st, fixture: fx}, resell: filepath.Join(dir, "resellers")}
	if err := os.WriteFile(r.resell, []byte("admin2:list-accts,all\nhelper:list-accts,suspend-acct\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.env = map[string]string{EnvUser: "root", EnvSession: session}
	r.h = &Handler{
		Core: r.core, Jobs: ops.Jobs{Dir: filepath.Join(dir, "jobs")}, ACL: ACL{Resellers: r.resell},
		Secret: []byte("0123456789abcdef0123456789abcdef"), Script: "/cgi/fngx/index.cgi",
		LockWait: 50 * time.Millisecond, Getenv: func(k string) string { return r.env[k] },
		StartJob: func(id string) error { r.jobs = append(r.jobs, id); return nil },
	}
	return r
}

func (r *rig) csrf() string { return csrfToken(r.h.Secret, r.env[EnvUser], r.env[EnvSession]) }

func (r *rig) get(query string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://whm.test:2087"+session+"/cgi/fngx/index.cgi?"+query, nil)
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	return w
}

func (r *rig) post(query string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://whm.test:2087"+session+"/cgi/fngx/index.cgi?"+query, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	return w
}

func mustContain(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(body, s) {
			t.Errorf("body lacks %q", s)
		}
	}
}

// W2: only root and WHM users with the "all" privilege get the pages.
func TestACL(t *testing.T) {
	r := newRig(t)
	for user, want := range map[string]int{"root": 200, "admin2": 200, "helper": 403, "": 403, "nobody": 403} {
		r.env[EnvUser] = user
		if w := r.get("page=server"); w.Code != want {
			t.Errorf("%q: status %d, want %d", user, w.Code, want)
		}
	}
	if ok, err := (ACL{Resellers: filepath.Join(t.TempDir(), "none")}).Allowed("admin2"); ok || err != nil {
		t.Errorf("missing file: %v, %v", ok, err)
	}
}

// A changing request needs POST, the form token of this session, and no
// foreign Origin.
func TestCSRF(t *testing.T) {
	r := newRig(t)
	srv, _ := ops.LoadServer(r.core.st)
	form := url.Values{"version": {ops.Version(srv)}, "mode": {"proxy"}}
	if w := r.post("page=server", form); w.Code != http.StatusForbidden {
		t.Errorf("no token: %d", w.Code)
	}
	form.Set("csrf", csrfToken(r.h.Secret, "root", "/cpsess9999999999"))
	if w := r.post("page=server", form); w.Code != http.StatusForbidden {
		t.Errorf("token of another session: %d", w.Code)
	}
	form.Set("csrf", r.csrf())
	req := httptest.NewRequest(http.MethodPost, "http://whm.test:2087"+session+"/cgi/fngx/index.cgi?page=server", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("foreign origin: %d", w.Code)
	}
	if len(r.jobs) > 0 {
		t.Errorf("jobs started: %v", r.jobs)
	}
	if w := r.post("page=server", form); w.Code != http.StatusSeeOther {
		t.Errorf("valid token: %d\n%s", w.Code, w.Body)
	}
}

// U-1: the page lists the defaults with their access levels; links carry
// the session token; the form carries its token and version.
func TestServerPage(t *testing.T) {
	r := newRig(t)
	w := r.get("page=server")
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	body := w.Body.String()
	mustContain(t, body,
		"<!DOCTYPE html>", `<title>Server settings</title>`,
		`name="csrf" value="`+r.csrf()+`"`,
		`href="`+session+`/cgi/fngx/index.cgi?page=server" aria-current="page"`,
		`href="`+session+`/cgi/fngx/index.cgi?page=domains"`,
		`<select class="form-control" id="f-mode" name="mode"`,
		`<option value="" selected>Not set (built-in: nginx (standalone))</option>`,
		`name="access.mode"`, `<option value="client" selected>`,
		`id="f-cache.proxy" name="cache.proxy"`,
		`<option value="ea-php83">ea-php83</option>`,
		`name="tls.protocols" value="TLSv1.3"`,
		`aria-describedby="h-mode"`,
		// Server-only fields show their built-in value; a long list is
		// cut short with its length.
		`placeholder="Not set (built-in: 1)"`,
		`>Not set (built-in: Off)</option>`,
		`placeholder="Not set (built-in: 60m)"`,
	)
	n := len(model.BuiltinStaticExtensions())
	mustContain(t, body, fmt.Sprintf(", … (%d)", n))
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", w.Header().Get("Cache-Control"))
	}
}

// W1: with the wrapper the body is a fragment and the title goes in a
// header the wrapper reads.
func TestWrapped(t *testing.T) {
	r := newRig(t)
	r.env[EnvWrap] = "1"
	r.env[EnvLang] = "ru"
	w := r.get("page=server")
	if strings.Contains(w.Body.String(), "<html") {
		t.Error("wrapped page has <html>")
	}
	if got := w.Header().Get(TitleHeader); got != url.PathEscape("Настройки сервера") {
		t.Errorf("%s = %q", TitleHeader, got)
	}
	mustContain(t, w.Body.String(), `<div class="fngx" lang="ru">`, "Кто может менять")
}

// U-1, W3: a valid change goes to a background job and the browser to
// its page; nothing is saved before the job runs.
func TestServerChangeQueuesJob(t *testing.T) {
	r := newRig(t)
	srv, _ := ops.LoadServer(r.core.st)
	form := url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "mode": {"hybrid"}, "access.mode": {"locked"}, "cache.proxy": {"on"}}
	w := r.post("page=server", form)
	if w.Code != http.StatusSeeOther || len(r.jobs) != 1 {
		t.Fatalf("status %d, jobs %v\n%s", w.Code, r.jobs, w.Body)
	}
	if loc := w.Header().Get("Location"); loc != session+"/cgi/fngx/index.cgi?id="+r.jobs[0]+"&page=job" {
		t.Errorf("Location = %q", loc)
	}
	if _, err := r.core.st.LoadServer(); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("server file written before the job: %v", err)
	}
	job, err := r.h.Jobs.Load(r.jobs[0])
	if err != nil || job.User != "root" || len(job.Edits) != 3 {
		t.Fatalf("job = %+v, %v", job, err)
	}
	// While it is queued, the page says so and the form is read-only.
	body := r.get("page=server").Body.String()
	mustContain(t, body, "is being applied", `disabled>Save and apply`)
	if w := r.post("page=server", form); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "still being applied") {
		t.Errorf("second change while queued: %d", w.Code)
	}
	// The job page shows the changes and polls.
	w = r.get("page=job&id=" + job.ID)
	mustContain(t, w.Body.String(), "Waiting to start", `data-poll="`+session, "Access: Mode", "<code>Locked: server value</code>", "Allow the proxy cache")
	w = r.get("page=job&format=json&id=" + job.ID)
	if !strings.Contains(w.Body.String(), `"running":true`) {
		t.Errorf("json = %s", w.Body)
	}
	// Run it as the job process would.
	if err := r.h.Jobs.Run(context.Background(), r.core, job.ID); err != nil {
		t.Fatal(err)
	}
	mustContain(t, r.get("page=job&id="+job.ID).Body.String(), "Done", "Applied; nginx was reloaded.")
	srv, _ = ops.LoadServer(r.core.st)
	if *srv.Defaults.Mode != model.ModeHybrid || srv.AccessFor(model.FieldMode) != model.AccessLocked || !*srv.Cache.Proxy {
		t.Errorf("server = %+v", srv)
	}
	if w := r.get("page=job&id=20260101-000000-deadbeef"); w.Code != http.StatusNotFound {
		t.Errorf("unknown job: %d", w.Code)
	}
	if w := r.get("page=job&id=../x"); w.Code != http.StatusBadRequest {
		t.Errorf("bad job id: %d", w.Code)
	}
}

// N-6: invalid values come back with the model's message next to the
// field and the submitted values kept; nothing is queued.
func TestServerChangeInvalid(t *testing.T) {
	r := newRig(t)
	srv, _ := ops.LoadServer(r.core.st)
	form := url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "cache_valid": {"forever"}, "proxy_read_timeout": {"abc"}, "mode": {"proxy"}}
	w := r.post("page=server", form)
	if w.Code != http.StatusUnprocessableEntity || len(r.jobs) > 0 {
		t.Fatalf("status %d, jobs %v", w.Code, r.jobs)
	}
	body := w.Body.String()
	mustContain(t, body, `id="e-proxy_read_timeout"`, "not a whole number", `value="abc"`, `aria-invalid="true"`,
		`id="fngx-invalid"`, `<a href="#f-proxy_read_timeout">Read timeout, seconds</a>`)
	// Shape errors are reported first; then the model's.
	form.Set("proxy_read_timeout", "")
	body = r.post("page=server", form).Body.String()
	mustContain(t, body, `id="e-cache_valid"`, `value="forever"`, `<option value="proxy" selected>`)
	// A stale form.
	form = url.Values{"csrf": {r.csrf()}, "version": {"0000"}, "mode": {"proxy"}}
	if w := r.post("page=server", form); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "changed by someone else") {
		t.Errorf("stale: %d", w.Code)
	}
	// A POST to a page that does not exist.
	if w := r.post("page=nosuch", form); w.Code != http.StatusNotFound {
		t.Errorf("unknown page: %d", w.Code)
	}
	// Nothing changed.
	form = url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "mode": {""}}
	if w := r.post("page=server", form); w.Code != 200 || !strings.Contains(w.Body.String(), "Nothing changed.") || len(r.jobs) > 0 {
		t.Errorf("unchanged: %d %v", w.Code, r.jobs)
	}
}

func TestAsset(t *testing.T) {
	r := newRig(t)
	r.env[EnvUser] = ""
	w := r.get("page=asset&name=app.css")
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
		t.Errorf("css: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	if w := r.get("page=asset&name=../handler.go"); w.Code != http.StatusNotFound {
		t.Errorf("other file: %d", w.Code)
	}
}

// U-13: every text the pages ask for exists in English.
func TestTranslationKeys(t *testing.T) {
	en := map[string]bool{}
	for _, k := range i18n.Keys() {
		en[k] = true
	}
	need := map[string]bool{}
	re := regexp.MustCompile(`(?:\.T|p\.T|\$p\.T|\.P\.T|cat\.T)\(?\s*"([a-z_.\-]+)"`)
	add := func(text string) {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			need[m[1]] = true
		}
	}
	entries, _ := fs.ReadDir(templateFS, "templates")
	for _, e := range entries {
		data, _ := fs.ReadFile(templateFS, "templates/"+e.Name())
		add(string(data))
	}
	sources, _ := filepath.Glob("*.go")
	for _, f := range sources {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		data, err := os.ReadFile(f) //nolint:gosec // a source file of this package
		if err != nil {
			t.Fatal(err)
		}
		add(string(data))
	}
	all := [][]ops.Group{ops.ServerPage(), ops.DomainPage(), ops.FirewallPage(), ops.ModSecPage()}
	for _, tab := range ops.DomainTabs {
		groups, _ := ops.DomainTab(tab)
		all = append(all, groups)
		need["tab."+tab] = true
	}
	for _, groups := range all {
		for _, g := range groups {
			need["group."+g.ID] = true
			for _, f := range g.Fields {
				need["field."+f.Key] = true
			}
		}
	}
	for _, m := range []string{"proxy", "hybrid", "nginx"} {
		need["option.mode."+m] = true
	}
	for _, k := range []string{"main", "sub", "addon"} {
		need["kind."+k] = true
	}
	for _, o := range []pipeline.Outcome{pipeline.OutcomeApplied, pipeline.OutcomeFailed, pipeline.OutcomeRemoved, pipeline.OutcomeNotApplied, pipeline.OutcomeUnknown} {
		need["outcome."+string(o)] = true
	}
	for _, s := range []ops.JobState{ops.JobQueued, ops.JobRunning, ops.JobDone, ops.JobFailed} {
		need["job.state."+string(s)] = true
	}
	for _, l := range []model.Layer{model.LayerBuiltin, model.LayerServer, model.LayerUser, model.LayerDomain} {
		need["layer."+l.String()] = true
	}
	for _, a := range ops.Access {
		need["access."+string(a)] = true
	}
	for k := range need {
		if !en[k] && !strings.HasSuffix(k, ".") {
			t.Errorf("text %q missing in en.json", k)
		}
	}
	if len(need) < 100 {
		t.Errorf("only %d keys found; is the pattern right?", len(need))
	}
}

// fullForm is the server form as the browser sends it: every field with
// its current value and every access level.
func fullForm(r *rig, srv model.Server) url.Values {
	form := url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}}
	for _, g := range ops.ServerPage() {
		for _, f := range g.Fields {
			vals := f.Decode(ops.ServerValue(srv, f))
			if f.Kind == ops.KindSet {
				vals = append([]string{""}, vals...)
			}
			if len(vals) == 0 {
				vals = []string{""}
			}
			form[f.Key] = vals
			if f.Kind == ops.KindList && ops.ServerValue(srv, f) != nil {
				form.Set(ops.CustomKey(f.Key), ops.On)
			}
			if mf, ok := f.Setting(); ok {
				form.Set(ops.AccessKey(mf), string(srv.AccessFor(mf)))
			}
		}
	}
	return form
}

// The browser sends the whole form: a job holds only what changed, and
// clearing a value survives the job file (found on the test server).
func TestServerFullForm(t *testing.T) {
	r := newRig(t)
	none := []model.CookieName{}
	if err := r.core.st.SaveServer(model.Server{Cache: model.ServerCache{ZoneMB: ptrInt(2), SessionCookies: &none}}); err != nil {
		t.Fatal(err)
	}
	srv, _ := ops.LoadServer(r.core.st)
	form := fullForm(r, srv)
	if w := r.post("page=server", form); w.Code != 200 || !strings.Contains(w.Body.String(), "Nothing changed.") {
		t.Fatalf("unchanged full form: %d", w.Code)
	}
	form.Set("cache.zone_mb", "")
	if w := r.post("page=server", form); w.Code != http.StatusSeeOther {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	job, _ := r.h.Jobs.Load(r.jobs[0])
	if len(job.Edits) != 1 || job.Edits[0].Key != "cache.zone_mb" {
		t.Fatalf("edits = %+v", job.Edits)
	}
	mustContain(t, r.get("page=job&id="+job.ID).Body.String(), "(not set: inherited)")
	if err := r.h.Jobs.Run(context.Background(), r.core, job.ID); err != nil {
		t.Fatal(err)
	}
	srv, _ = ops.LoadServer(r.core.st)
	if srv.Cache.ZoneMB != nil {
		t.Errorf("zone_mb = %v", *srv.Cache.ZoneMB)
	}
	// The empty list ("no session cookies") is kept, not replaced by the
	// built-in list (found in review).
	if srv.Cache.SessionCookies == nil || len(*srv.Cache.SessionCookies) != 0 {
		t.Errorf("session_cookies = %v", srv.Cache.SessionCookies)
	}
	// Unticking makes it inherited.
	form = fullForm(r, srv)
	form.Del(ops.CustomKey("cache.session_cookies"))
	if w := r.post("page=server", form); w.Code != http.StatusSeeOther {
		t.Fatalf("status %d", w.Code)
	}
	job, _ = r.h.Jobs.Load(r.jobs[1])
	if len(job.Edits) != 1 || job.Edits[0].Key != "cache.session_cookies" || job.Edits[0].Value != nil {
		t.Errorf("edits = %+v", job.Edits)
	}
}

func ptrInt(n int) *int { return &n }

// A job whose process cannot start is marked failed at once, so the form
// is not read-only for a minute (found in review).
func TestServerStartJobFails(t *testing.T) {
	r := newRig(t)
	r.h.StartJob = func(string) error { return errors.New("exec: no such file") }
	srv, _ := ops.LoadServer(r.core.st)
	form := url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "mode": {"hybrid"}}
	if w := r.post("page=server", form); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "no such file") {
		t.Fatalf("status %d", w.Code)
	}
	if a, _ := r.h.Jobs.Active(); a != nil {
		t.Errorf("active job left: %+v", a)
	}
	if strings.Contains(r.get("page=server").Body.String(), "disabled>") {
		t.Error("form read-only after a failed start")
	}
}

// The Origin check compares host names, so a proxy that changes the port
// does not break the forms.
func TestOriginPort(t *testing.T) {
	r := newRig(t)
	srv, _ := ops.LoadServer(r.core.st)
	form := url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "mode": {"hybrid"}}
	req := httptest.NewRequest(http.MethodPost, "http://WHM.test:2087"+session+"/cgi/fngx/index.cgi?page=server", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://whm.test")
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Errorf("same host, other port: %d", w.Code)
	}
}

func TestLoadSecret(t *testing.T) {
	p := filepath.Join(t.TempDir(), "whm", "secret")
	a, err := LoadSecret(p)
	if err != nil || len(a) != 32 {
		t.Fatalf("%x %v", a, err)
	}
	b, _ := LoadSecret(p)
	if string(a) != string(b) {
		t.Error("key changed")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
}
