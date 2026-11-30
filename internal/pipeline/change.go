// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"

	"github.com/fornex/fngx/internal/model/store"
)

// ChangeFunc makes a change that a rebuild then applies: settings in the
// store, or files outside it that the generator reads (the active OWASP
// CRS release). It returns undo, which reverts exactly this change, or nil
// when nothing changed. It runs under the operation lock (A-6).
type ChangeFunc func(st *store.Store) (undo func(st *store.Store) error, err error)

// ChangeResult is the result of Change.
type ChangeResult struct {
	// Changed: the change function changed something.
	Changed bool `json:"changed"`
	// Reverted: the change was undone because it was not applied.
	Reverted bool `json:"reverted,omitempty"`
	// Rebuild is the report of the rebuild.
	Rebuild *Report `json:"rebuild,omitempty"`
}

// Change runs change and rebuilds t, under one lock (A-6). When the
// rebuild does not apply, the change is undone and the error wraps
// ErrNotApplied; unless the outcome is unknown (Report.RollbackFailed), the
// stored state is then still the live one. For a target with domains,
// every domain must be applied; for "all" or accounts, nginx must have
// accepted the change: a domain that fails for reasons of its own keeps its
// live configuration (N-4) and does not undo a server-wide change.
//
// Every domain of t.Domains must have settings and be in the cPanel data,
// otherwise the error wraps ErrUnknownDomain and nothing is changed: a
// rebuild of such a domain would remove its configuration.
func (p *Pipeline) Change(ctx context.Context, t Target, change ChangeFunc) (*ChangeResult, error) {
	res := &ChangeResult{}
	if err := t.validate(); err != nil {
		return res, err
	}
	var undo func(*store.Store) error
	h := &hook{
		before: func(log *slog.Logger) error {
			for _, d := range t.Domains {
				if _, err := p.cfg.Source.Owner(ctx, d); errors.Is(err, ErrNotFound) {
					return fmt.Errorf("%w: %s is not in the cPanel data", ErrUnknownDomain, d)
				} else if err != nil {
					return fmt.Errorf("pipeline: owner of %s: %w", d, err)
				}
				if _, err := p.cfg.Store.LoadDomain(d); errors.Is(err, fs.ErrNotExist) {
					return fmt.Errorf("%w: %s has no settings file (not registered)", ErrUnknownDomain, d)
				} else if err != nil {
					return fmt.Errorf("pipeline: settings of %s: %w", d, err)
				}
			}
			u, err := change(p.cfg.Store)
			if err != nil {
				return err
			}
			undo, res.Changed = u, u != nil
			log.Info("change", "target", t.String(), "changed", res.Changed)
			return nil
		},
		after: func(rep *Report, err error, log *slog.Logger) error {
			res.Rebuild = rep
			if err == nil {
				err = notApplied(t, rep)
			} else {
				err = fmt.Errorf("%w: %w", ErrNotApplied, err)
			}
			if err != nil && res.Changed && !rep.RollbackFailed {
				if uerr := undo(p.cfg.Store); uerr != nil {
					log.Error("change not reverted", "target", t.String(), "error", uerr.Error())
					return errors.Join(err, fmt.Errorf("pipeline: undo the change: %w", uerr))
				}
				log.Warn("change reverted", "target", t.String())
				res.Reverted = true
			}
			return err
		},
	}
	_, err := p.run(ctx, t, h)
	return res, err
}

// notApplied returns an error wrapping ErrNotApplied when rep does not
// show the change applied (see Change).
func notApplied(t Target, rep *Report) error {
	if rep.RollbackFailed {
		return fmt.Errorf("pipeline: %w: the outcome is unknown", ErrNotApplied)
	}
	if len(t.Domains) > 0 {
		for _, r := range rep.Domains {
			for _, d := range t.Domains {
				if r.Domain == d && r.Outcome != OutcomeApplied {
					return fmt.Errorf("pipeline: %w: %s: %s: %s: %s", ErrNotApplied, d, r.Outcome, r.Stage, r.Error)
				}
			}
		}
	}
	if !rep.Applied && !rep.Nothing {
		return fmt.Errorf("pipeline: %w", ErrNotApplied)
	}
	return nil
}
