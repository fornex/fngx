// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/pipeline/fixture"
)

// fixtureJSON has a main domain with a parked domain, a subdomain, an
// addon domain, a domain without settings and a suspended account.
const fixtureJSON = `{
  "accounts": [
    {"user": "alice", "domains": [
      {"name": "alice.example", "kind": "main", "aliases": ["www.alice.example", "mail.alice.example", "parked.example", "www.parked.example", "mail.parked.example"]},
      {"name": "blog.alice.example", "kind": "sub", "aliases": ["www.blog.alice.example"]},
      {"name": "addon.example", "kind": "addon", "service_name": "addon.alice.example", "aliases": ["www.addon.example", "www.addon.alice.example"]},
      {"name": "new.alice.example", "kind": "sub"}
    ]},
    {"user": "bob", "suspended": true, "domains": [
      {"name": "bob.example", "kind": "main", "aliases": ["www.bob.example"]}
    ]}
  ]
}`

// fakeCore is a Core on a settings directory and a fixture, whose
// "rebuild" applies or fails as told and undoes a failed change as the
// pipeline does.
type fakeCore struct {
	t       *testing.T
	st      *store.Store
	fixture string
	php     []model.PHPVersion
	// lock is the operation lock: a token in the channel is the lock free.
	lock chan struct{}
	// fail makes the rebuild not apply; failChanged only the rebuild of a
	// change that changed something.
	fail, failChanged error
	// beforeChange is how long the pipeline works under the lock before
	// it calls the change function (it reads the domain's owner and
	// settings first).
	beforeChange time.Duration
	// allFail, when set, gives the domains a rebuild of every domain
	// fails, without the rebuild failing as a whole (N-4).
	allFail func() []model.Domain
	// kept, when set, gives the shared templates a rebuild keeps at their
	// live text (decision 95).
	kept func() []pipeline.KeptTemplate
	// targets records every Change target.
	targets []pipeline.Target
}

func newFakeCore(t *testing.T) *fakeCore {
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
	c := &fakeCore{t: t, st: st, fixture: fx, php: []model.PHPVersion{"ea-php82", "ea-php83"}, lock: make(chan struct{}, 1)}
	c.lock <- struct{}{}
	proxy, nginx := model.ModeProxy, model.ModeNginx
	for d, m := range map[model.Domain]*model.Mode{
		"alice.example": &proxy, "blog.alice.example": &nginx, "addon.example": &proxy, "bob.example": &proxy,
	} {
		if err := st.SaveDomain(d, model.Settings{Mode: m}); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func (c *fakeCore) Store() (*store.Store, error) { return c.st, nil }

func (c *fakeCore) Source() (pipeline.Source, func(), error) {
	src, err := fixture.Load(c.fixture)
	if err != nil {
		return nil, nil, err
	}
	return src, func() {}, nil
}

func (c *fakeCore) PHPVersions(context.Context) ([]model.PHPVersion, error) { return c.php, nil }

func (c *fakeCore) Change(ctx context.Context, t pipeline.Target, change pipeline.ChangeFunc) (*pipeline.ChangeResult, error) {
	res := &pipeline.ChangeResult{}
	select {
	case <-c.lock:
	case <-ctx.Done():
		return res, fmt.Errorf("pipeline: lock: %w", ctx.Err())
	}
	defer func() { c.lock <- struct{}{} }()
	c.targets = append(c.targets, t)
	if c.beforeChange > 0 {
		time.Sleep(c.beforeChange)
	}
	undo, err := change(c.st)
	if err != nil {
		return res, err
	}
	res.Changed = undo != nil
	fail := c.fail
	if res.Changed && c.failChanged != nil {
		fail = c.failChanged
	}
	// The rebuild runs with ctx: cancelled, it does not apply and the
	// change is undone, as in the pipeline.
	if ctx.Err() != nil {
		if res.Changed {
			if uerr := undo(c.st); uerr != nil {
				return res, uerr
			}
			res.Reverted = true
		}
		return res, fmt.Errorf("%w: %w", pipeline.ErrNotApplied, ctx.Err())
	}
	res.Rebuild = &pipeline.Report{ID: "op1", Target: fmt.Sprint(t), Applied: fail == nil, Reloaded: fail == nil}
	for _, d := range t.Domains {
		o := pipeline.OutcomeApplied
		if fail != nil {
			o = pipeline.OutcomeFailed
		}
		res.Rebuild.Domains = append(res.Rebuild.Domains, pipeline.DomainResult{Domain: d, Outcome: o, Stage: pipeline.StageNginx, Error: errString(fail)})
	}
	if c.kept != nil {
		res.Rebuild.KeptTemplates = c.kept()
	}
	if t.All && c.allFail != nil {
		for _, d := range c.allFail() {
			res.Rebuild.Domains = append(res.Rebuild.Domains, pipeline.DomainResult{Domain: d, Outcome: pipeline.OutcomeFailed, Stage: pipeline.StageNginx, Error: "unknown directive"})
		}
	}
	if fail != nil {
		if res.Changed {
			if uerr := undo(c.st); uerr != nil {
				return res, errors.Join(fail, uerr)
			}
			res.Reverted = true
		}
		return res, fmt.Errorf("%w: %w", pipeline.ErrNotApplied, fail)
	}
	return res, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
