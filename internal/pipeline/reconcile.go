// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"

	"github.com/fornex/fngx/internal/model"
)

// Reconcile brings the nginx configuration of the target in line with
// cPanel after accounts or domains changed (A-2): every domain of the
// target's accounts that has no settings file yet is registered with the
// default mode for new domains (M-4), then the target is rebuilt as by
// Rebuild, all under one lock (A-6). Domains in Target.Domains are only
// rebuilt, which removes from nginx one that is no longer a domain in
// cPanel (for example the subdomain an addon domain was parked on, which
// a hook saw as a plain subdomain a moment earlier); registration goes
// through accounts.
//
// A domain that disappeared from cPanel is removed from nginx by a
// rebuild of "all" (see Rebuild); its settings file is kept, so a domain
// created again under the same name gets back its mode and states
// (customer decision on removed domains, docs/hooks.md).
//
// Before registration, domains cPanel renamed together with their
// account's main domain take their data to the new name (NamesFile); a
// move whose new name is not applied is undone after the rebuild (A-5).
//
// Registration happens before the rebuild reads anything, so a domain
// registered here is rendered in the same operation. An account that
// cannot be read registers nothing and is reported by the rebuild. A
// broken user settings layer keeps the account's new domains unregistered
// (the default mode of the user could be wrong); they fail at stage
// "settings" until the layer is fixed.
func (p *Pipeline) Reconcile(ctx context.Context, t Target) (*Report, error) {
	var registered []model.Domain
	var warnings []string
	var rn *renames
	h := &hook{
		before: func(log *slog.Logger) error {
			if err := t.validate(); err != nil {
				return err
			}
			rn, warnings = p.followRenames(ctx, t, log)
			var err error
			var w []string
			registered, w, err = p.register(ctx, t, log)
			warnings = append(warnings, w...)
			if err != nil {
				warnings = append(warnings, rn.finish(nil, err, log)...)
			}
			return err
		},
		after: func(rep *Report, err error, log *slog.Logger) error {
			rep.Registered = registered
			warnings = append(warnings, rn.finish(rep, err, log)...)
			rep.Warnings = append(warnings, rep.Warnings...)
			return err
		},
		renamed: func() map[model.Domain]bool { return rn.renamed },
	}
	return p.run(ctx, t, h)
}

// register gives the unregistered domains of the target's accounts their
// settings (M-4). It runs under the lock.
func (p *Pipeline) register(ctx context.Context, t Target, log *slog.Logger) (registered []model.Domain, warnings []string, err error) {
	if err := t.validate(); err != nil {
		return nil, nil, err
	}
	srv, err := p.cfg.Store.LoadServer()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		srv = model.Server{}
	case err != nil:
		return nil, nil, fmt.Errorf("pipeline: server settings: %w", err)
	}
	users := t.Users
	if t.All {
		if users, err = p.cfg.Source.Users(ctx); err != nil {
			return nil, nil, fmt.Errorf("pipeline: list accounts: %w", err)
		}
	}
	for _, u := range dedup(users) {
		if err := ctx.Err(); err != nil {
			return registered, warnings, err
		}
		acct, err := p.cfg.Source.Account(ctx, u)
		if err != nil {
			// The rebuild reports the account.
			continue
		}
		us, err := p.cfg.Store.LoadUser(u)
		if errors.Is(err, fs.ErrNotExist) {
			us, err = model.Settings{}, nil
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("new domains of %q not registered: user settings: %v", u, err))
			continue
		}
		for _, d := range acct.Domains {
			if d.Name.Validate() != nil {
				continue // the rebuild reports it
			}
			created, err := p.cfg.Store.CreateDomain(d.Name, srv, us)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("domain %q not registered: %v", d.Name, err))
				continue
			}
			if created {
				registered = append(registered, d.Name)
				log.Info("domain registered", "domain", d.Name, "user", u)
			}
		}
	}
	return registered, warnings, nil
}
