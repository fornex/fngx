// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/tmplstore"
)

// TemplateVersion identifies the admin's text of a template (empty when
// there is none), so that a form can tell whether it changed meanwhile.
func TemplateVersion(text string, custom bool) string {
	return Version(struct {
		Text   string
		Custom bool
	}{text, custom})
}

// ErrTemplateFailed is wrapped when domains that applied before a
// template change fail with it; the change is then undone.
var ErrTemplateFailed = errors.New("the template change makes domains fail")

// ChangeTemplate saves (text) or removes (nil) the admin's template name
// and rebuilds every domain (U-4, customer decision 60). The pipeline
// reads the templates again under the lock (pipeline.Config.Reload), so
// the rebuild renders the new text. version is the TemplateVersion the
// change was made on.
//
// A rebuild of every domain keeps a domain that fails on its own (N-4),
// so a template nginx refuses would fail its domains and still count as
// applied. ChangeTemplate therefore rebuilds once before the change to
// learn which domains fail already; when the change makes other domains
// fail, it puts the previous file back with another rebuild and returns
// an error wrapping ErrTemplateFailed and pipeline.ErrNotApplied.
func ChangeTemplate(ctx context.Context, c Core, ts tmplstore.Store, name, version string, text *string) (*pipeline.ChangeResult, error) {
	base, err := c.Change(ctx, pipeline.Target{All: true}, func(*store.Store) (func(*store.Store) error, error) { return nil, nil })
	if err != nil {
		return base, err
	}
	failing := failedDomains(base.Rebuild)
	var restore func(*store.Store) error
	res, err := c.Change(ctx, pipeline.Target{All: true}, func(*store.Store) (func(*store.Store) error, error) {
		before, had, err := ts.Custom(name)
		if err != nil {
			return nil, err
		}
		if TemplateVersion(before, had) != version {
			return nil, ErrConflict
		}
		switch {
		case text == nil && !had, text != nil && had && *text == before:
			return nil, nil
		case text == nil:
			err = ts.Remove(name)
		default:
			if err = ts.Check(name, *text); err == nil {
				err = ts.Save(name, *text)
			}
		}
		if err != nil {
			return nil, err
		}
		restore = func(*store.Store) error {
			if had {
				return ts.Save(name, before)
			}
			return ts.Remove(name)
		}
		return restore, nil
	})
	if err != nil || !res.Changed {
		return res, err
	}
	var broken []string
	failed := failedDomains(res.Rebuild)
	for d := range failed {
		if _, before := failing[d]; !before {
			broken = append(broken, string(d))
		}
	}
	if len(broken) == 0 {
		return res, nil
	}
	slices.Sort(broken)
	first := broken[0] + ": " + failed[model.Domain(broken[0])]
	if len(broken) > 10 {
		broken = append(broken[:10], fmt.Sprintf("and %d more", len(broken)-10))
	}
	back, berr := c.Change(ctx, pipeline.Target{All: true}, func(*store.Store) (func(*store.Store) error, error) {
		return func(*store.Store) error { return nil }, restore(nil)
	})
	res.Reverted = berr == nil
	if back != nil && back.Rebuild != nil && berr == nil {
		res.Rebuild = back.Rebuild
	}
	err = fmt.Errorf("%w: %w: %s (%s)", pipeline.ErrNotApplied, ErrTemplateFailed, strings.Join(broken, ", "), first)
	if berr != nil {
		err = errors.Join(err, fmt.Errorf("putting the previous template back: %w", berr))
	}
	return res, err
}

// failedDomains returns the domains a rebuild did not apply, with the
// stage and error of each.
func failedDomains(rep *pipeline.Report) map[model.Domain]string {
	out := map[model.Domain]string{}
	if rep == nil {
		return out
	}
	for _, d := range rep.Domains {
		if d.Outcome != pipeline.OutcomeApplied && d.Outcome != pipeline.OutcomeRemoved {
			out[d.Domain] = strings.TrimSpace(fmt.Sprintf("%s %s", d.Stage, d.Error))
		}
	}
	return out
}
