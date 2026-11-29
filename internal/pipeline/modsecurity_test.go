// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// TestRebuildModSecurity_S2: the server switch from the settings store and
// the rule set located by Config.ModSecurity reach the generator; without
// a rule set the domains still apply, without ModSecurity, and the report
// warns (S-1, S-3, decision 42).
func TestRebuildModSecurity_S2(t *testing.T) {
	on := true
	in := &render.ModSecInput{
		Module: "/opt/fngx/nginx/modules/" + render.ModSecModuleName, CRS: "/opt/fngx/crs/4.25.2",
		CRSVersion: "4.25.2", AuditLog: "/var/log/fngx/modsecurity/audit.log",
	}
	for _, c := range []struct {
		name    string
		allowed bool
		locate  func(context.Context) (*render.ModSecInput, error)
		want    bool   // ModSecurity generated
		warning string // part of a report warning
	}{
		{name: "not allowed (S-3)", locate: func(context.Context) (*render.ModSecInput, error) { return in, nil }},
		{name: "allowed with a rule set", allowed: true, locate: func(context.Context) (*render.ModSecInput, error) { return in, nil }, want: true},
		{name: "allowed without a rule set", allowed: true, locate: func(context.Context) (*render.ModSecInput, error) {
			return nil, errors.New("no rule set is installed")
		}, warning: "no rule set is installed"},
		{name: "allowed, not available", allowed: true, warning: "not available"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.modsec = c.locate
			srv := model.Server{}
			if c.allowed {
				srv.ModSecurity.Enabled = &on
			}
			if err := e.store.SaveServer(srv); err != nil {
				t.Fatal(err)
			}
			m := model.ModeProxy
			if err := e.store.SaveDomain("b.test", model.Settings{Mode: &m, ModSecSettings: model.ModSecSettings{On: &on}}); err != nil {
				t.Fatal(err)
			}
			rep := e.mustRun(baseFixture(), pipeline.Target{All: true})
			if !rep.OK() {
				t.Fatalf("report: %+v", rep)
			}
			got := strings.Contains(e.liveFile("vhosts/b.test.conf"), "modsecurity.conf") &&
				strings.Contains(e.liveFile("nginx.conf"), "load_module")
			if got != c.want {
				t.Errorf("ModSecurity generated = %t, want %t", got, c.want)
			}
			found := c.warning == ""
			for _, w := range rep.Warnings {
				found = found || strings.Contains(w, c.warning)
			}
			if !found {
				t.Errorf("warnings %q lack %q", rep.Warnings, c.warning)
			}
		})
	}
}

// TestChange covers Change: a change is applied with its rebuild, undone
// when the rebuild does not apply, and refused for an unknown domain.
func TestChange(t *testing.T) {
	on := true
	switchOn := func(st *store.Store) (func(*store.Store) error, error) {
		before, err := st.LoadDomain("b.test")
		if err != nil {
			return nil, err
		}
		next := before
		next.ModSecSettings.On = &on
		if err := st.SaveDomain("b.test", next); err != nil {
			return nil, err
		}
		return func(st *store.Store) error { return st.SaveDomain("b.test", before) }, nil
	}
	e := newEnv(t)
	e.modsec = func(context.Context) (*render.ModSecInput, error) {
		return &render.ModSecInput{
			Module: "/opt/fngx/nginx/modules/" + render.ModSecModuleName, CRS: "/opt/fngx/crs/4.25.2",
			CRSVersion: "4.25.2", AuditLog: "/var/log/fngx/modsecurity/audit.log",
		}, nil
	}
	if err := e.store.SaveServer(model.Server{ModSecurity: model.ServerModSecurity{Enabled: &on}}); err != nil {
		t.Fatal(err)
	}
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	p := e.pipeline(baseFixture().source(t), nil)

	e.nginx.running = true
	e.nginx.reloadErr = errors.New("master did not start new workers")
	e.nginx.failReloads = 1 // the rollback reload succeeds
	res, err := p.Change(context.Background(), pipeline.Target{Domains: []model.Domain{"b.test"}}, switchOn)
	if !errors.Is(err, pipeline.ErrNotApplied) || !res.Changed || !res.Reverted {
		t.Fatalf("failed reload: %+v %v", res, err)
	}
	if s, _ := e.store.LoadDomain("b.test"); s.ModSecSettings.On != nil {
		t.Fatal("change not undone")
	}

	e.nginx.reloadErr = nil
	res, err = p.Change(context.Background(), pipeline.Target{Domains: []model.Domain{"b.test"}}, switchOn)
	if err != nil || !res.Changed || res.Reverted || !res.Rebuild.Applied {
		t.Fatalf("change: %+v %v", res, err)
	}
	if s, _ := e.store.LoadDomain("b.test"); s.ModSecSettings.On == nil || !*s.ModSecSettings.On {
		t.Fatal("change not stored")
	}

	called := false
	_, err = p.Change(context.Background(), pipeline.Target{Domains: []model.Domain{"nope.test"}}, func(*store.Store) (func(*store.Store) error, error) {
		called = true
		return nil, nil
	})
	if !errors.Is(err, pipeline.ErrUnknownDomain) || called {
		t.Fatalf("unknown domain: %v, change called %t", err, called)
	}
}
