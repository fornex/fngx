// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"

	"github.com/fornex/fngx/internal/model"
)

// Domain states (U-14, U-15, U-16, customer decisions 27-29): the billing
// system blocks a domain or limits its requests and lifts either again.
// See docs/domain-state.md.

// ErrUnknownDomain is wrapped by SetState when the domain has no settings
// file or is not in the cPanel data. Nothing was changed.
var ErrUnknownDomain = errors.New("unknown domain")

// ErrNotApplied is wrapped by SetState when the rebuild of the domain did
// not apply. Unless the outcome is unknown (Report.RollbackFailed), the
// settings change was undone, so the stored state is still the live one.
var ErrNotApplied = errors.New("the new configuration of the domain was not applied")

// StateResult is the result of SetState.
type StateResult struct {
	Domain model.Domain `json:"domain"`
	User   model.User   `json:"user,omitempty"`
	Mode   model.Mode   `json:"mode,omitempty"`
	// Blocked and RequestLimited are the stored states after the
	// operation: the new ones, or the old ones when the change was undone.
	// nil when the operation stopped before the settings were read; then
	// nothing was changed.
	Blocked        *bool `json:"blocked,omitempty"`
	RequestLimited *bool `json:"request_limited,omitempty"`
	// Changed: the settings file was changed (false when the state was
	// already as asked; the domain is rebuilt anyway).
	Changed bool `json:"changed"`
	// Reverted: the change was undone because it was not applied.
	Reverted bool `json:"reverted,omitempty"`
	// Warnings: names of a blocked domain that were left open, problems of
	// the rebuild of an unchanged state, and the warnings of the rebuild.
	Warnings []string `json:"warnings,omitempty"`
	// Rebuild is the report of the rebuild of the domain.
	Rebuild *Report `json:"rebuild,omitempty"`
}

// SetState switches one state of a domain on or off and rebuilds the
// domain, under one lock (A-6). f is model.FieldBlocked or
// model.FieldRequestLimited. Only that key of the domain layer changes
// (U-15). Switching on a state that is on succeeds without a change; the
// domain is rebuilt all the same, so a configuration that is out of date
// for any reason is brought in line, and a failure of that rebuild is only
// a warning: the state itself was already in effect.
//
// When the rebuild does not apply a change, the settings change is undone
// and the error wraps ErrNotApplied. The undo rereads the file and resets
// only this state. A domain without settings or
// not in the cPanel data wraps ErrUnknownDomain and nothing is changed: a
// rebuild of such a domain would remove its configuration.
func (p *Pipeline) SetState(ctx context.Context, d model.Domain, f model.Field, on bool) (*StateResult, error) {
	res := &StateResult{Domain: d}
	if err := d.Validate(); err != nil {
		return res, err
	}
	if _, err := (model.Settings{}).SetState(f, on); err != nil {
		return res, err
	}
	var cur, next model.Settings
	h := &hook{
		before: func(log *slog.Logger) error {
			owner, err := p.cfg.Source.Owner(ctx, d)
			if errors.Is(err, ErrNotFound) {
				return fmt.Errorf("%w: %s is not in the cPanel data", ErrUnknownDomain, d)
			}
			if err != nil {
				return fmt.Errorf("pipeline: owner of %s: %w", d, err)
			}
			res.User = owner
			cur, err = p.cfg.Store.LoadDomain(d)
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("%w: %s has no settings file (not registered)", ErrUnknownDomain, d)
			}
			if err != nil {
				return fmt.Errorf("pipeline: settings of %s: %w", d, err)
			}
			next, _ = cur.SetState(f, on)
			res.Changed = len(cur.Diff(next)) > 0
			if res.Changed {
				if err := p.cfg.Store.SaveDomain(d, next); err != nil {
					return fmt.Errorf("pipeline: settings of %s: %w", d, err)
				}
			}
			log.Info("domain state", "domain", d, "user", owner, "state", string(f), "on", on, "changed", res.Changed)
			return nil
		},
		after: func(rep *Report, err error, log *slog.Logger) error {
			res.Rebuild = rep
			stored := next
			for _, r := range rep.Domains {
				if r.Domain == d {
					res.Mode = r.Mode
				}
			}
			if err == nil && !rep.OK() {
				err = fmt.Errorf("pipeline: %w", ErrNotApplied)
				for _, r := range rep.Domains {
					if r.Domain == d && r.Outcome != OutcomeApplied {
						err = fmt.Errorf("pipeline: %w: %s: %s: %s", ErrNotApplied, r.Outcome, r.Stage, r.Error)
					}
				}
			} else if err != nil {
				err = fmt.Errorf("%w: %w", ErrNotApplied, err)
			}
			res.Warnings = append(res.Warnings, rep.Warnings...)
			if err != nil && !res.Changed {
				msg := "the state was already " + onOff(on) + "; the rebuild of the domain failed: " + err.Error()
				res.Warnings = append(res.Warnings, msg)
				log.Warn("warning", "warning", msg)
				err = nil
			}
			if err != nil && res.Changed && !rep.RollbackFailed {
				if undone, rerr := p.undoState(d, f, cur); rerr != nil {
					log.Error("domain state not reverted", "domain", d, "error", rerr.Error())
					err = errors.Join(err, fmt.Errorf("pipeline: undo the settings change of %s: %w", d, rerr))
				} else {
					log.Warn("domain state reverted", "domain", d, "state", string(f))
					res.Reverted = true
					stored = undone
				}
			}
			eff := model.Resolve(model.Server{}, model.Settings{}, stored).State
			res.Blocked, res.RequestLimited = &eff.Blocked, &eff.RequestLimited
			return err
		},
	}
	_, err := p.run(ctx, Target{Domains: []model.Domain{d}}, h)
	return res, err
}

// undoState rereads the domain layer and sets state f back to its value
// in before, leaving anything else that changed meanwhile as it is.
func (p *Pipeline) undoState(d model.Domain, f model.Field, before model.Settings) (model.Settings, error) {
	latest, err := p.cfg.Store.LoadDomain(d)
	if err != nil {
		return latest, err
	}
	was := model.Resolve(model.Server{}, model.Settings{}, before).State
	undone, err := latest.SetState(f, (f == model.FieldBlocked && was.Blocked) || (f == model.FieldRequestLimited && was.RequestLimited))
	if err != nil {
		return latest, err
	}
	return undone, p.cfg.Store.SaveDomain(d, undone)
}

// serviceNames returns the names that answer 444 together with a blocked
// domain besides its own names (U-16): its cPanel service name, unless it
// is the shared technical domain of the account, or a domain or alias that
// keeps its own configuration: a name of another domain of the account,
// or a domain of any account. A name left open is a warning, which
// SetState reports.
func (o *op) serviceNames(u model.User, ud *userData, sd *Domain) []model.Domain {
	if sd.ServiceName == "" {
		return nil
	}
	n, err := model.ParseDomain(string(sd.ServiceName))
	if err != nil {
		o.warn(fmt.Sprintf("domain %q: service name left open: %v", sd.Name, err))
		return nil
	}
	if n == sd.Name || slices.Contains(sd.Aliases, n) || o.srv.DomainState.Values().IsAccountTechName(n, u) {
		return nil
	}
	for _, other := range ud.acct.Domains {
		if other.Name != sd.Name && (other.Name == n || slices.Contains(other.Aliases, n)) {
			o.warn(fmt.Sprintf("domain %q: service name %q left open: it is a name of domain %q, which has to be blocked on its own", sd.Name, n, other.Name))
			return nil
		}
	}
	switch owner, err := o.p.cfg.Source.Owner(o.ctx, n); {
	case err == nil:
		o.warn(fmt.Sprintf("domain %q: service name %q left open: it is a domain of account %q", sd.Name, n, owner))
		return nil
	case !errors.Is(err, ErrNotFound):
		o.warn(fmt.Sprintf("domain %q: service name %q left open: %v", sd.Name, n, err))
		return nil
	}
	return []model.Domain{n}
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func (o *op) warn(msg string) {
	o.warnings = append(o.warnings, msg)
	o.log.Warn("warning", "warning", msg)
}
