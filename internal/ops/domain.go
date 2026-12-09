// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"slices"
	"sync/atomic"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
)

// DomainPage returns the groups of the main tab of the domain page (U-2):
// mode, PHP version, cache and the values of requests to Apache.
func DomainPage() []Group {
	return []Group{
		{ID: "general", Fields: append(slices.Clone(generalFields), appTemplateField)},
		{ID: "cache", Fields: slices.Clone(cacheFields)},
		{ID: "tuning", Fields: slices.Clone(tuningFields)},
	}
}

// Tabs of the domain page (customer decision 64).
const (
	TabGeneral  = "general"
	TabFirewall = "firewall"
	TabModules  = "modules"
	TabModSec   = "modsecurity"
)

// DomainTabs are the tabs of the domain page with settings, in order.
var DomainTabs = []string{TabGeneral, TabFirewall, TabModules, TabModSec}

// DomainTab returns the groups of a tab of the domain page; ok is false
// for an unknown tab. The modules tab (U-5) also has the admin's rules
// (ChangeAdminRules).
func DomainTab(tab string) (groups []Group, ok bool) {
	switch tab {
	case TabGeneral:
		return DomainPage(), true
	case TabFirewall:
		return []Group{
			{ID: "fw_limits", Fields: slices.Clone(fwLimitFields)},
			{ID: "fw_filters", Fields: slices.Clone(fwFilterFields)},
		}, true
	case TabModules:
		return []Group{{ID: "site", Fields: slices.Clone(siteFields)}}, true
	case TabModSec:
		return []Group{{ID: "modsec", Fields: slices.Clone(modsecFields)}}, true
	}
	return nil, false
}

// ChangeDomain applies edits to the domain layer of d and rebuilds d (U-2).
// version is the Version of the domain layer the edits were made on. The
// domain must be registered and in the cPanel data
// (pipeline.ErrUnknownDomain otherwise).
//
// It waits at most lockWait for another operation to finish and then
// fails with ErrBusy, having changed nothing; once the lock is taken the
// rebuild is not cut short.
func ChangeDomain(ctx context.Context, c Core, d model.Domain, version string, edits []Edit, lockWait time.Duration) (*pipeline.ChangeResult, error) {
	if err := d.Validate(); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	return changeWithin(ctx, c, lockWait, pipeline.Target{Domains: []model.Domain{d}}, func(st *store.Store) (func(*store.Store) error, error) {
		before, err := st.LoadDomain(d)
		if err != nil {
			return nil, err
		}
		if Version(before) != version {
			return nil, ErrConflict
		}
		after, err := EditSettings(before, edits)
		if err != nil {
			return nil, err
		}
		if before.Mode != nil && after.Mode == nil {
			return nil, &EditError{Fields: map[string]error{string(model.FieldMode): ErrNoMode}}
		}
		if len(before.Diff(after)) == 0 {
			return nil, nil
		}
		if err := st.SaveDomain(d, after); err != nil {
			return nil, err
		}
		return func(st *store.Store) error { return st.SaveDomain(d, before) }, nil
	})
}

// ErrBusy is returned when another operation held the lock for longer than
// a change may wait (A-6).
var ErrBusy = errors.New("another operation is running (a rebuild, a cPanel hook or another change); try again in a moment")

// Lock-wait states of changeWithin.
const (
	waiting int32 = iota
	locked
	timedOut
)

// changeWithin is Core.Change that gives up when the lock is not taken
// within wait. Whichever comes first wins: the change function (the lock
// is taken; the operation then runs to its end) or the timer (the
// operation is cancelled before the change function, so nothing changed).
// The pipeline reads the domain's settings and owner before the change
// function; a cancel there changes nothing either.
func changeWithin(ctx context.Context, c Core, wait time.Duration, t pipeline.Target, change pipeline.ChangeFunc) (*pipeline.ChangeResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var state atomic.Int32
	timer := time.AfterFunc(wait, func() {
		if state.CompareAndSwap(waiting, timedOut) {
			cancel()
		}
	})
	defer timer.Stop()
	res, err := c.Change(ctx, t, func(st *store.Store) (func(*store.Store) error, error) {
		if !state.CompareAndSwap(waiting, locked) {
			return nil, ErrBusy
		}
		return change(st)
	})
	if err != nil && state.Load() == timedOut && !errors.Is(err, ErrBusy) {
		return res, fmt.Errorf("%w: %w", ErrBusy, err)
	}
	return res, err
}

// DomainState is a domain layer and its effective settings, for the domain
// page.
type DomainState struct {
	Domain    model.Domain
	User      model.User
	Layer     model.Settings
	Effective model.Effective
	// Version is the Version of Layer.
	Version string
	// Row is the domain's line of the domain list: kind, parked domains,
	// suspension.
	Row DomainRow
}

// LoadDomain reads the settings of d: its own layer, its account's and the
// server's, and the effective result. A domain without a settings file
// wraps pipeline.ErrUnknownDomain.
func LoadDomain(ctx context.Context, c Core, d model.Domain) (*DomainState, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	st, err := c.Store()
	if err != nil {
		return nil, err
	}
	layer, err := st.LoadDomain(d)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s has no settings file (not registered)", pipeline.ErrUnknownDomain, d)
	}
	if err != nil {
		return nil, err
	}
	srv, err := LoadServer(st)
	if err != nil {
		return nil, err
	}
	src, done, err := c.Source()
	if err != nil {
		return nil, err
	}
	defer done()
	u, err := src.Owner(ctx, d)
	if errors.Is(err, pipeline.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s is not in the cPanel data", pipeline.ErrUnknownDomain, d)
	}
	if err != nil {
		return nil, err
	}
	user, err := st.LoadUser(u)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	eff := model.Resolve(srv, user, layer)
	ds := &DomainState{Domain: d, User: u, Layer: layer, Effective: eff, Version: Version(layer)}
	ds.Row = DomainRow{Name: d, User: u, Registered: true}
	if acct, err := src.Account(ctx, u); err == nil {
		ds.Row.Suspended = acct.Suspended
		for _, cd := range acct.Domains {
			if cd.Name == d {
				ds.Row.Kind, ds.Row.Parked = cd.Kind, parked(cd)
				if cd.Err != nil {
					ds.Row.Problem = cd.Err.Error()
				}
			}
		}
	}
	return ds, nil
}

// LayerEdits turns the form of a user or domain page into edits of its
// layer. A field that is not in the form is left as it is.
func LayerEdits(form url.Values, groups []Group) ([]Edit, map[string]error) {
	var edits []Edit
	errs := map[string]error{}
	for _, g := range groups {
		for _, f := range g.Fields {
			if _, ok := f.Setting(); !ok {
				continue
			}
			v, present, err := f.EncodeForm(form)
			if !present {
				continue
			}
			if err != nil {
				errs[f.Key] = err
				continue
			}
			edits = append(edits, Edit{Key: f.Key, Value: v})
		}
	}
	return edits, errs
}

// ErrNoMode is returned for a domain edit that would remove the mode of a
// domain, which would make it follow later changes of the default mode
// (M-4).
var ErrNoMode = errors.New("a registered domain keeps a mode of its own; choose one")
