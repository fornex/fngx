// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/fsmove"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// mainFx is the base accounts with alice's main domain named main: the
// main domain, a subdomain of it and an addon domain.
func mainFx(user, main string) *fx {
	return &fx{
		Server: map[string]any{"apache": map[string]string{"http": "127.0.0.1:8080"}},
		Accounts: []fxAccount{
			{User: user, Domains: []fxDomain{
				{Name: main, Kind: "main", Aliases: []string{"www." + main}, DocRoot: "/home/alice/public_html", PHPSocket: "/run/php/alice.sock"},
				{Name: "blog." + main, Kind: "sub", DocRoot: "/home/alice/blog"},
				{Name: "b.test", Kind: "addon", DocRoot: "/home/alice/b"},
			}},
			{User: "bob", Domains: []fxDomain{
				{Name: "c.test", Kind: "main", DocRoot: "/home/bob/public_html"},
			}},
		},
	}
}

// mainEnv is an environment whose first reconcile saw alice with the main
// domain a.test; "extra" is DomainData kept in a directory of its own.
func mainEnv(t *testing.T) (*env, string) {
	t.Helper()
	e := newEnv(t)
	extra := filepath.Join(e.dir, "extra")
	if err := os.Mkdir(extra, 0o700); err != nil {
		t.Fatal(err)
	}
	e.domainData = []pipeline.DomainData{{What: "extra", Move: func(_ model.User, from, to model.Domain) (*fsmove.Moved, error) {
		return fsmove.Move(filepath.Join(extra, string(from)), filepath.Join(extra, string(to)))
	}}}
	e.register("blog.a.test", model.ModeHybrid)
	if err := os.WriteFile(filepath.Join(extra, "a.test"), []byte("rules of a.test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := e.reconcile(mainFx("alice", "a.test"), pipeline.Target{All: true}); !rep.OK() || len(rep.Registered) != 0 {
		t.Fatalf("first reconcile: %+v", rep)
	}
	return e, extra
}

func (e *env) noSettings(d string) {
	e.t.Helper()
	if _, err := e.store.LoadDomain(model.Domain(d)); !errors.Is(err, fs.ErrNotExist) {
		e.t.Errorf("%s has settings: %v", d, err)
	}
}

func (e *env) names() map[string]any {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.store.Root(), pipeline.NamesFile))
	if err != nil {
		e.t.Fatal(err)
	}
	var f struct {
		Accounts map[string]any `json:"accounts"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		e.t.Fatalf("names file: %v\n%s", err, data)
	}
	return f.Accounts
}

// wantExtra checks that p holds the extra data of a.test.
func wantExtra(t *testing.T, p string) {
	t.Helper()
	const want = "rules of a.test"
	got, err := os.ReadFile(p) //nolint:gosec // test file
	if err != nil || string(got) != want {
		t.Errorf("%s = %q, %v; want %q", p, got, err, want)
	}
}

// A-2: the main domain of an account changed (Accounts::Modify, or a
// reconcile that finds it): the settings, the subdomain's settings and the
// other data of the old name follow the new name, which is not registered
// with the default mode; the old names leave nginx. A second reconcile
// changes nothing.
func TestMainDomainChangeFollowed(t *testing.T) {
	e, extra := mainEnv(t)
	f := mainFx("alice", "n.test")
	rep := e.reconcile(f, pipeline.Target{All: true})
	wantOutcomes(t, rep, map[string]string{
		"a.test": "removed", "blog.a.test": "removed",
		"n.test": "applied", "blog.n.test": "applied", "b.test": "applied", "c.test": "applied",
	})
	if len(rep.Registered) != 0 || len(rep.Warnings) != 0 {
		t.Errorf("registered %v, warnings %v", rep.Registered, rep.Warnings)
	}
	if got := e.mode("n.test"); got != model.ModeNginx {
		t.Errorf("n.test mode %q, want a.test's nginx", got)
	}
	if got := e.mode("blog.n.test"); got != model.ModeHybrid {
		t.Errorf("blog.n.test mode %q, want blog.a.test's hybrid", got)
	}
	e.noSettings("a.test")
	e.noSettings("blog.a.test")
	wantExtra(t, filepath.Join(extra, "n.test"))
	if _, err := os.Stat(filepath.Join(extra, "a.test")); !os.IsNotExist(err) {
		t.Errorf("extra data of a.test left: %v", err)
	}
	if !strings.Contains(e.journal.String(), `"msg":"domain renamed: settings moved"`) {
		t.Error("no journal record of the move (N-9)")
	}
	alice, _ := e.names()["alice"].(map[string]any)
	if alice["main"] != "n.test" {
		t.Errorf("names record: %v", e.names())
	}

	rep = e.reconcile(f, pipeline.Target{All: true})
	if !rep.OK() || len(rep.Registered) != 0 || len(rep.Warnings) != 0 || e.mode("n.test") != model.ModeNginx {
		t.Errorf("second reconcile: %+v", rep)
	}
}

// A hook names one account: the change is followed as well; the old
// name's absence is checked with cPanel's owner of the name.
func TestMainDomainChangeUserTarget(t *testing.T) {
	e, _ := mainEnv(t)
	rep := e.reconcile(mainFx("alice", "n.test"), pipeline.Target{Users: []model.User{"alice"}})
	if !rep.OK() || len(rep.Registered) != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if got := e.mode("n.test"); got != model.ModeNginx {
		t.Errorf("n.test mode %q", got)
	}
	e.noSettings("a.test")
	// bob was not read: his record stays.
	if _, ok := e.names()["bob"]; !ok {
		t.Errorf("bob's record dropped: %v", e.names())
	}
}

// A-5: the new name fails to build; the move is undone, so the data is
// where it was, and the next reconcile moves it again.
func TestMainDomainChangeRollback(t *testing.T) {
	e, extra := mainEnv(t)
	f := mainFx("alice", "n.test")
	f.domain("n.test").Admin = map[string]string{"http_include": "BROKEN;"}
	rep := e.reconcile(f, pipeline.Target{All: true})
	if got := outcomes(rep)["n.test"]; got != "failed/nginx" {
		t.Fatalf("n.test %q", got)
	}
	if got := e.mode("a.test"); got != model.ModeNginx {
		t.Errorf("a.test mode %q after the undo", got)
	}
	e.noSettings("n.test")
	wantExtra(t, filepath.Join(extra, "a.test"))
	if !slices.ContainsFunc(rep.Warnings, func(w string) bool { return strings.Contains(w, `"a.test" renamed to "n.test": not applied`) }) {
		t.Errorf("warnings: %v", rep.Warnings)
	}
	alice, _ := e.names()["alice"].(map[string]any)
	if alice["main"] != "a.test" {
		t.Errorf("names record moved on: %v", e.names())
	}

	f.domain("n.test").Admin = nil
	rep = e.reconcile(f, pipeline.Target{All: true})
	if !rep.OK() || len(rep.Registered) != 0 {
		t.Fatalf("retry: %+v", rep)
	}
	if e.mode("n.test") != model.ModeNginx || e.mode("blog.n.test") != model.ModeHybrid {
		t.Error("retry did not move the settings")
	}
	wantExtra(t, filepath.Join(extra, "n.test"))
}

// A-5: the operation fails as a whole (the reload); every move is undone.
func TestMainDomainChangeOperationFails(t *testing.T) {
	e, _ := mainEnv(t)
	e.nginx.running = true
	e.nginx.reloadErr = errors.New("master did not start new workers")
	e.nginx.failReloads = 1
	src := mainFx("alice", "n.test").source(t)
	if _, err := e.pipeline(src, src).Reconcile(context.Background(), pipeline.Target{All: true}); err == nil {
		t.Fatal("no error")
	}
	if e.mode("a.test") != model.ModeNginx || e.mode("blog.a.test") != model.ModeHybrid {
		t.Error("settings not moved back")
	}
	e.noSettings("n.test")
	e.noSettings("blog.n.test")
	rep := e.reconcile(mainFx("alice", "n.test"), pipeline.Target{All: true})
	if !rep.OK() || e.mode("n.test") != model.ModeNginx {
		t.Errorf("retry: %+v", rep)
	}
}

// The new name had settings already (a removed domain's, kept by the
// customer decision on removed domains): they are moved aside, not lost.
func TestMainDomainChangeNewNameHasSettings(t *testing.T) {
	e, _ := mainEnv(t)
	e.register("n.test", model.ModeProxy)
	rep := e.reconcile(mainFx("alice", "n.test"), pipeline.Target{All: true})
	if !rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
	if got := e.mode("n.test"); got != model.ModeNginx {
		t.Errorf("n.test mode %q", got)
	}
	aside, _ := filepath.Glob(filepath.Join(e.store.Root(), "domains", ".n.test.replaced-*"))
	if len(aside) != 1 {
		t.Errorf("aside files: %v", aside)
	}
	if !strings.Contains(e.journal.String(), "the new name had already moved aside") {
		t.Error("no journal record of the aside")
	}
}

// The old name is still a domain in cPanel (here bob's): it keeps its
// data, and the new main domain is registered like any new domain.
func TestMainDomainChangeOldNameStillUsed(t *testing.T) {
	e, extra := mainEnv(t)
	f := mainFx("alice", "n.test")
	f.Accounts[1].Domains = append(f.Accounts[1].Domains, fxDomain{Name: "a.test", Kind: "addon", DocRoot: "/home/bob/a", PHPSocket: "/run/php/bob.sock"})
	rep := e.reconcile(f, pipeline.Target{All: true})
	if !slices.Contains(rep.Registered, "n.test") {
		t.Errorf("registered %v", rep.Registered)
	}
	if e.mode("a.test") != model.ModeNginx {
		t.Error("a.test lost its settings")
	}
	wantExtra(t, filepath.Join(extra, "a.test"))
	// blog.a.test is gone from cPanel and blog.n.test is new: the
	// subdomain followed.
	if e.mode("blog.n.test") != model.ModeHybrid {
		t.Error("blog.n.test did not follow")
	}
}

// Accounts::Modify that renames the account too: the drain moves the
// account's record with RenameAccountNames before the reconcile, which
// then finds the main domain change under the new name. Without it the
// change is not followed (the record of the old account is dropped).
func TestMainDomainChangeWithAccountRename(t *testing.T) {
	for _, renamed := range []bool{true, false} {
		e, _ := mainEnv(t)
		if renamed {
			if err := pipeline.RenameAccountNames(filepath.Join(e.store.Root(), pipeline.NamesFile), "alice", "carol"); err != nil {
				t.Fatal(err)
			}
		}
		rep := e.reconcile(mainFx("carol", "n.test"), pipeline.Target{All: true})
		// Registered, the new names get the built-in default nginx, and
		// blog.n.test has no PHP-FPM socket in the fixture.
		if renamed && !rep.OK() {
			t.Fatalf("report: %+v", rep)
		}
		if moved := !slices.Contains(rep.Registered, "n.test"); moved != renamed {
			t.Errorf("renamed %t: registered %v", renamed, rep.Registered)
		}
		if _, ok := e.names()["alice"]; ok {
			t.Errorf("renamed %t: alice's record kept: %v", renamed, e.names())
		}
	}
}

// A record that cannot be read is reported and written again; nothing is
// moved from it.
func TestMainDomainBrokenRecord(t *testing.T) {
	e, _ := mainEnv(t)
	if err := os.WriteFile(filepath.Join(e.store.Root(), pipeline.NamesFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := e.reconcile(mainFx("alice", "n.test"), pipeline.Target{All: true})
	if !slices.ContainsFunc(rep.Warnings, func(w string) bool { return strings.Contains(w, "domain names record") }) {
		t.Errorf("warnings: %v", rep.Warnings)
	}
	if !slices.Contains(rep.Registered, "n.test") || e.mode("a.test") != model.ModeNginx {
		t.Errorf("report: %+v", rep)
	}
	if alice, _ := e.names()["alice"].(map[string]any); alice["main"] != "n.test" {
		t.Errorf("record not rewritten: %v", e.names())
	}
}

// A new account with the name of a removed one (Accounts::Create, which
// the drain reports with ForgetAccountNames) does not take over the
// removed account's domain data.
func TestMainDomainRecreatedAccount(t *testing.T) {
	e, extra := mainEnv(t)
	if err := pipeline.ForgetAccountNames(filepath.Join(e.store.Root(), pipeline.NamesFile), []model.User{"alice"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.names()["alice"]; ok {
		t.Fatalf("alice's record kept: %v", e.names())
	}
	rep := e.reconcile(mainFx("alice", "n.test"), pipeline.Target{All: true})
	if !slices.Contains(rep.Registered, "n.test") || e.mode("a.test") != model.ModeNginx {
		t.Errorf("report: %+v", rep)
	}
	wantExtra(t, filepath.Join(extra, "a.test"))
}

// A DomainData move fails: the moves done before it are undone, the
// record stays, and the new name is registered meanwhile.
func TestMainDomainMoveFails(t *testing.T) {
	e, _ := mainEnv(t)
	e.domainData = append(e.domainData, pipeline.DomainData{What: "broken", Move: func(model.User, model.Domain, model.Domain) (*fsmove.Moved, error) {
		return nil, errors.New("disk full")
	}})
	rep := e.reconcile(mainFx("alice", "n.test"), pipeline.Target{All: true})
	if !slices.ContainsFunc(rep.Warnings, func(w string) bool { return strings.Contains(w, "broken not moved: disk full") }) {
		t.Errorf("warnings: %v", rep.Warnings)
	}
	if e.mode("a.test") != model.ModeNginx {
		t.Error("a.test settings not moved back")
	}
	if alice, _ := e.names()["alice"].(map[string]any); alice["main"] != "a.test" {
		t.Errorf("record moved on: %v", e.names())
	}
}

// A record that cannot be read at all (not a broken file) is left alone.
func TestMainDomainUnreadableRecord(t *testing.T) {
	e, _ := mainEnv(t)
	p := filepath.Join(e.store.Root(), pipeline.NamesFile)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	rep := e.reconcile(mainFx("alice", "n.test"), pipeline.Target{Users: []model.User{"alice"}})
	if !slices.ContainsFunc(rep.Warnings, func(w string) bool { return strings.Contains(w, "domain names record") }) {
		t.Errorf("warnings: %v", rep.Warnings)
	}
	if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
		t.Errorf("record replaced: %v", err)
	}
}

// smallFx is a server with one account and its main domain main and a
// subdomain of it: changing the main domain replaces every domain name.
func smallFx(main string) *fx {
	f := mainFx("alice", main)
	f.Accounts = f.Accounts[:1]
	f.Accounts[0].Domains = f.Accounts[0].Domains[:2]
	return f
}

// The names cPanel renamed with the main domain leave nginx, but they are
// moved, not lost: the guard against mass removal does not count them,
// also on a server where they are most of the domains (seen on the test
// server with three domains). A removal that is no rename still counts.
func TestMainDomainChangeNotMassRemoval(t *testing.T) {
	e := newEnv(t)
	e.register("blog.a.test", model.ModeHybrid)
	if rep := e.reconcile(smallFx("a.test"), pipeline.Target{All: true}); !rep.OK() {
		t.Fatalf("first reconcile: %+v", rep)
	}
	rep := e.reconcile(smallFx("n.test"), pipeline.Target{All: true})
	wantOutcomes(t, rep, map[string]string{
		"a.test": "removed", "blog.a.test": "removed",
		"n.test": "applied", "blog.n.test": "applied",
	})
	if got := e.mode("blog.n.test"); got != model.ModeHybrid {
		t.Errorf("blog.n.test mode %q, want blog.a.test's hybrid", got)
	}
	e.noSettings("blog.a.test")

	f := smallFx("n.test")
	f.Accounts[0].Domains = f.Accounts[0].Domains[:1]
	f.Accounts = append(f.Accounts,
		fxAccount{User: "bob", Domains: []fxDomain{{Name: "c.test", Kind: "main", DocRoot: "/home/bob/public_html", PHPSocket: "/run/php/bob.sock"}}},
		fxAccount{User: "eve", Domains: []fxDomain{{Name: "e.test", Kind: "main", DocRoot: "/home/eve/public_html", PHPSocket: "/run/php/eve.sock"}}})
	if rep := e.reconcile(f, pipeline.Target{All: true}); !rep.OK() {
		t.Fatalf("three accounts: %+v", rep)
	}
	// n.test and e.test go, and no name took their place: 2 of 3.
	f.Accounts = f.Accounts[1:2]
	src := f.source(t)
	if _, err := e.pipeline(src, src).Reconcile(context.Background(), pipeline.Target{All: true}); !errors.Is(err, pipeline.ErrMassRemoval) {
		t.Fatalf("removal that is no rename: err = %v, want ErrMassRemoval", err)
	}
}
