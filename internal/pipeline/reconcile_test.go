// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

func (e *env) reconcile(f *fx, t pipeline.Target) *pipeline.Report {
	e.t.Helper()
	src := f.source(e.t)
	rep, err := e.pipeline(src, src).Reconcile(context.Background(), t)
	if err != nil {
		e.t.Fatalf("reconcile %v: %v", t, err)
	}
	return rep
}

func (e *env) mode(d string) model.Mode {
	e.t.Helper()
	st, err := e.store.LoadDomain(model.Domain(d))
	if err != nil {
		e.t.Fatalf("settings of %s: %v", d, err)
	}
	if st.Mode == nil {
		return ""
	}
	return *st.Mode
}

// A-2, M-4: a domain created in cPanel gets the default mode for new
// domains and is applied in the same operation; a second reconcile
// registers nothing.
func TestReconcileRegistersNewDomain(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	proxy := model.ModeProxy
	if err := e.store.SaveServer(model.Server{Defaults: model.Settings{Mode: &proxy}}); err != nil {
		t.Fatal(err)
	}
	f := baseFixture()
	f.Accounts[0].Domains = append(f.Accounts[0].Domains, fxDomain{Name: "d.test", DocRoot: "/home/alice/d"})
	rep := e.reconcile(f, pipeline.Target{Users: []model.User{"alice"}})
	if !slices.Equal(rep.Registered, []model.Domain{"d.test"}) {
		t.Fatalf("registered = %v", rep.Registered)
	}
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "applied", "d.test": "applied"})
	if got := e.mode("d.test"); got != model.ModeProxy {
		t.Errorf("d.test mode %q, want the server default proxy", got)
	}
	// Existing domains keep their modes (M-4: the default applies to new
	// domains only).
	if got := e.mode("a.test"); got != model.ModeNginx {
		t.Errorf("a.test mode %q", got)
	}
	if !slices.Contains(e.liveUnits(), "d.test") {
		t.Errorf("d.test not live: %v", e.liveUnits())
	}
	rep = e.reconcile(f, pipeline.Target{Users: []model.User{"alice"}})
	if len(rep.Registered) != 0 || !rep.OK() {
		t.Errorf("second reconcile: %+v", rep)
	}
	if !strings.Contains(e.journal.String(), `"msg":"domain registered"`) {
		t.Error("no journal record for the registration (N-9)")
	}
}

// M-4: without a server default the new domain gets the built-in default,
// nginx, stamped into its layer.
func TestReconcileBuiltinDefault(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	f.Accounts[1].Domains = append(f.Accounts[1].Domains, fxDomain{Name: "e.test", DocRoot: "/home/bob/e", PHPSocket: "/run/php/bob.sock"})
	rep := e.reconcile(f, pipeline.Target{All: true})
	if !slices.Equal(rep.Registered, []model.Domain{"e.test"}) || !rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
	if got := e.mode("e.test"); got != model.BuiltinMode {
		t.Errorf("e.test mode %q, want %q", got, model.BuiltinMode)
	}
}

// A-2, customer decision on removed domains: a domain removed from cPanel leaves nginx with
// "all"; its settings stay, so it comes back with its mode.
func TestReconcileAllRemovesKeepsSettings(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	f := baseFixture()
	f.Accounts[1].Domains = nil // c.test removed
	rep := e.reconcile(f, pipeline.Target{All: true})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "applied", "c.test": "removed"})
	if slices.Contains(e.liveUnits(), "c.test") {
		t.Error("c.test still live")
	}
	if got := e.mode("c.test"); got != model.ModeHybrid {
		t.Errorf("c.test settings: mode %q, want hybrid kept", got)
	}
	rep = e.reconcile(baseFixture(), pipeline.Target{All: true})
	if len(rep.Registered) != 0 || !slices.Contains(e.liveUnits(), "c.test") {
		t.Errorf("c.test not back: %+v", rep)
	}
}

// A-2: an addon domain fires Domain::addsubdomain, then Domain::park
// onto that subdomain (observed). A batch between the two makes the
// subdomain a domain of its own; the next batch names it by Domains and
// removes it, since it is now only the addon domain's service name. A
// named domain nginx never served is skipped, not failed.
func TestReconcileDomainsRemovesFormerSubdomain(t *testing.T) {
	e := newEnv(t)
	proxy := model.ModeProxy
	if err := e.store.SaveServer(model.Server{Defaults: model.Settings{Mode: &proxy}}); err != nil {
		t.Fatal(err)
	}
	f := baseFixture()
	f.Accounts[1].Domains = append(f.Accounts[1].Domains, fxDomain{Name: "sub.c.test", DocRoot: "/home/bob/sub"})
	e.reconcile(f, pipeline.Target{Users: []model.User{"bob"}})
	if !slices.Contains(e.liveUnits(), "sub.c.test") {
		t.Fatalf("sub.c.test not live: %v", e.liveUnits())
	}
	f = baseFixture()
	f.Accounts[1].Domains = append(f.Accounts[1].Domains, fxDomain{Name: "addon.test", DocRoot: "/home/bob/sub", ServiceName: "sub.c.test"})
	rep := e.reconcile(f, pipeline.Target{Users: []model.User{"bob"}, Domains: []model.Domain{"sub.c.test", "never.test"}, SkipUnknown: true})
	wantOutcomes(t, rep, map[string]string{"c.test": "applied", "addon.test": "applied", "sub.c.test": "removed"})
	if !rep.OK() || slices.Contains(e.liveUnits(), "sub.c.test") {
		t.Errorf("report %+v, live %v", rep, e.liveUnits())
	}
}

// A broken user layer keeps the account's new domains unregistered: the
// user's default mode is unknown.
func TestReconcileBrokenUserLayer(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(filepath.Join(e.store.Root(), "users", "bob"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := baseFixture()
	f.Accounts[1].Domains = append(f.Accounts[1].Domains, fxDomain{Name: "e.test", DocRoot: "/home/bob/e"})
	rep := e.reconcile(f, pipeline.Target{Users: []model.User{"bob"}})
	if len(rep.Registered) != 0 || len(rep.Warnings) == 0 {
		t.Fatalf("report: %+v", rep)
	}
	if _, err := e.store.LoadDomain("e.test"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("e.test registered: %v", err)
	}
}

// Customer decision on suspended accounts: the domains of a suspended account go to Apache uncached,
// whatever their mode; the settings stay, and unsuspending brings the
// mode back.
func TestSuspendedAccountGoesToApache(t *testing.T) {
	e := newEnv(t)
	on := true
	if err := e.store.SaveServer(model.Server{Cache: model.ServerCache{Proxy: &on, FastCGI: &on}}); err != nil {
		t.Fatal(err)
	}
	m := model.ModeNginx
	if err := e.store.SaveDomain("a.test", model.Settings{Mode: &m, Cache: &on}); err != nil {
		t.Fatal(err)
	}
	f := baseFixture()
	f.Accounts[0].Suspended = true
	rep := e.mustRun(f, pipeline.Target{All: true})
	if !rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
	for _, r := range rep.Domains {
		suspended := r.User == "alice"
		if r.Suspended != suspended || (suspended && r.Mode != model.ModeProxy) {
			t.Errorf("%s: suspended %t, mode %s", r.Domain, r.Suspended, r.Mode)
		}
	}
	conf := e.liveFile("vhosts/a.test.conf")
	if !strings.Contains(conf, "proxy_pass") || strings.Contains(conf, "fastcgi_pass") || strings.Contains(conf, "/cache.conf") {
		t.Errorf("a.test while suspended:\n%s", conf)
	}
	if got := e.mode("a.test"); got != model.ModeNginx {
		t.Errorf("settings changed to %q", got)
	}
	f.Accounts[0].Suspended = false
	e.mustRun(f, pipeline.Target{All: true})
	if conf := e.liveFile("vhosts/a.test.conf"); !strings.Contains(conf, "fastcgi_pass") || !strings.Contains(conf, "/cache.conf") {
		t.Errorf("a.test after unsuspend:\n%s", conf)
	}
}

// A blocked domain stays blocked while its account is suspended (U-16).
func TestSuspendedBlockedStaysBlocked(t *testing.T) {
	e := newEnv(t)
	m, on := model.ModeProxy, true
	if err := e.store.SaveDomain("b.test", model.Settings{Mode: &m, DomainState: model.DomainState{Blocked: &on}}); err != nil {
		t.Fatal(err)
	}
	f := baseFixture()
	f.Accounts[0].Suspended = true
	e.mustRun(f, pipeline.Target{All: true})
	if conf := e.liveFile("vhosts/b.test.conf"); !strings.Contains(conf, "return 444") {
		t.Errorf("b.test:\n%s", conf)
	}
}
