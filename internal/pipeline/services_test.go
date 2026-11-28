// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/pipeline/fixture"
)

// fakeServices wraps the fixture's Extras with Services that record what
// the pipeline asks for (PHP-4, PHP-8).
type fakeServices struct {
	*fixture.Source
	prepared []pipeline.ServiceDomain
	cleanups []pipeline.Cleanup
	fail     map[model.Domain]error
	// domains records the cPanel data Domain was called with.
	domains []pipeline.Domain
}

func (f *fakeServices) Domain(ctx context.Context, u model.User, d pipeline.Domain, eff model.Effective) (pipeline.DomainExtras, error) {
	f.domains = append(f.domains, d)
	return f.Source.Domain(ctx, u, d, eff)
}

func (f *fakeServices) Prepare(_ context.Context, domains []pipeline.ServiceDomain) map[model.Domain]error {
	f.prepared = append(f.prepared, domains...)
	return f.fail
}

func (f *fakeServices) Cleanup(_ context.Context, c pipeline.Cleanup) []string {
	f.cleanups = append(f.cleanups, c)
	return []string{"cleanup warning"}
}

func names(sds []pipeline.ServiceDomain) []string {
	var out []string
	for _, sd := range sds {
		out = append(out, fmt.Sprintf("%s:%s:%s:%v", sd.Domain, sd.User, sd.Mode, sd.Off))
	}
	return out
}

func TestServices_PHP8(t *testing.T) {
	e := newEnv(t)
	blocked := true
	mode := model.ModeNginx
	if err := e.store.SaveDomain("c.test", model.Settings{Mode: &mode, DomainState: model.DomainState{Blocked: &blocked}}); err != nil {
		t.Fatal(err)
	}
	f := baseFixture()
	f.domain("b.test").Admin = map[string]string{"http_include": "BROKEN;"}
	svc := &fakeServices{Source: f.source(t)}
	rep, err := e.pipeline(svc, svc).Rebuild(context.Background(), pipeline.Target{All: true})
	if err != nil {
		t.Fatal(err)
	}
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "failed/nginx", "c.test": "applied"})
	if got := names(svc.prepared); !slices.Equal(got, []string{"a.test:alice:nginx:false", "b.test:alice:proxy:false", "c.test:bob:nginx:true"}) {
		t.Fatalf("prepared %v", got)
	}
	if len(svc.cleanups) != 1 {
		t.Fatalf("cleanups %v", svc.cleanups)
	}
	c := svc.cleanups[0]
	// b.test failed, so it is kept; every account was listed, so whatever
	// belongs to no domain may go.
	if got := names(c.Live); !slices.Equal(got, []string{"a.test:alice:nginx:false", "c.test:bob:nginx:true"}) ||
		!slices.Equal(c.Kept, []model.Domain{"b.test"}) || !c.All {
		t.Fatalf("cleanup %+v", c)
	}
	if !slices.Contains(rep.Warnings, "cleanup warning") {
		t.Errorf("warnings %v", rep.Warnings)
	}
	// Extras get the cPanel data of the domain (the vhost of an addon
	// domain is its service name).
	if len(svc.domains) == 0 || svc.domains[0].DocRoot != "/home/alice/public_html" {
		t.Errorf("domains %+v", svc.domains)
	}
}

func TestServicesPrepareFailure_N4(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	svc := &fakeServices{Source: f.source(t), fail: map[model.Domain]error{"a.test": errors.New("php-fpm -t failed")}}
	rep, err := e.pipeline(svc, svc).Rebuild(context.Background(), pipeline.Target{All: true})
	if err != nil {
		t.Fatal(err)
	}
	wantOutcomes(t, rep, map[string]string{"a.test": "failed/extras", "b.test": "applied", "c.test": "applied"})
	if slices.Contains(e.liveUnits(), "a.test") {
		t.Error("a.test applied without its pool")
	}
	c := svc.cleanups[0]
	if !slices.Equal(c.Kept, []model.Domain{"a.test"}) || !c.All || len(c.Live) != 2 {
		t.Fatalf("cleanup %+v", c)
	}
}

func TestServicesRemovedDomain(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	f := baseFixture()
	f.Accounts = f.Accounts[:1] // bob and c.test are gone
	svc := &fakeServices{Source: f.source(t)}
	if _, err := e.pipeline(svc, svc).Rebuild(context.Background(), pipeline.Target{All: true}); err != nil {
		t.Fatal(err)
	}
	if c := svc.cleanups[0]; !slices.Equal(c.Removed, []model.Domain{"c.test"}) || !c.All {
		t.Fatalf("cleanup %+v", c)
	}
}

func TestServicesNoCleanupWhenApplyFails(t *testing.T) {
	e := newEnv(t)
	e.mustRun(baseFixture(), pipeline.Target{All: true})
	e.nginx.running = true
	e.nginx.reloadErr = errors.New("reload failed")
	e.nginx.failReloads = 1
	f := baseFixture()
	f.domain("b.test").DocRoot = "/home/alice/b2"
	svc := &fakeServices{Source: f.source(t)}
	if _, err := e.pipeline(svc, svc).Rebuild(context.Background(), pipeline.Target{Domains: []model.Domain{"b.test"}}); err == nil {
		t.Fatal("no error")
	}
	if len(svc.prepared) != 1 || len(svc.cleanups) != 0 {
		t.Fatalf("prepared %v, cleanups %v: the live configuration may still use what Cleanup would remove", svc.prepared, svc.cleanups)
	}
}

// A suspended account's domains need no pool (PHP-8).
func TestServicesSuspendedAccount_PHP8(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	f.Accounts[0].Suspended = true
	svc := &fakeServices{Source: f.source(t)}
	if _, err := e.pipeline(svc, svc).Rebuild(context.Background(), pipeline.Target{Users: []model.User{"alice"}}); err != nil {
		t.Fatal(err)
	}
	if got := names(svc.prepared); !slices.Equal(got, []string{"a.test:alice:nginx:true", "b.test:alice:proxy:true"}) {
		t.Fatalf("prepared %v", got)
	}
	if c := svc.cleanups[0]; c.All || len(c.Live) != 2 || !c.Live[0].Off {
		t.Fatalf("cleanup %+v", c)
	}
}

// A suspended account's domain that fails (here: its extras) still loses
// its pool: a failure must not keep PHP running for it (PHP-8).
func TestServicesSuspendedAndFailed_PHP8(t *testing.T) {
	e := newEnv(t)
	f := baseFixture()
	f.Accounts[0].Suspended = true
	svc := &fakeServices{Source: f.source(t), fail: map[model.Domain]error{"a.test": errors.New("version not set up")}}
	if _, err := e.pipeline(svc, svc).Rebuild(context.Background(), pipeline.Target{Users: []model.User{"alice"}}); err != nil {
		t.Fatal(err)
	}
	c := svc.cleanups[0]
	if got := names(c.Live); !slices.Equal(got, []string{"a.test:alice:nginx:true", "b.test:alice:proxy:true"}) || len(c.Kept) != 0 {
		t.Fatalf("cleanup %+v", c)
	}
}
