// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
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
// template change fail with it, or a shared template cannot be used; the
// change is then undone.
var ErrTemplateFailed = errors.New("the template cannot be used")

// ErrTemplateUnchanged is returned for a queued change that changes
// nothing.
var ErrTemplateUnchanged = errors.New("the template is unchanged")

// RevertTimeout bounds putting a template back after the job that
// changed it was cancelled.
const RevertTimeout = 10 * time.Minute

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
// fail at the render or nginx stage (for a mode template, domains of
// that mode), or the pipeline cannot use a shared template and keeps its
// live text (pipeline.Report.KeptTemplates), it puts the previous file back with another rebuild and
// returns an error wrapping ErrTemplateFailed and pipeline.ErrNotApplied.
// The rebuilds take the lock one after the other: a domain that starts
// failing for another reason in between is counted against the template
// (docs/templates.md).
func ChangeTemplate(ctx context.Context, c Core, ts tmplstore.Store, name, version string, text *string) (*pipeline.ChangeResult, error) {
	// Refuse what the change would refuse before the rebuild that comes
	// first; the change checks again under the lock.
	if noop, err := checkTemplateChange(ts, name, version, text); err != nil || noop {
		return &pipeline.ChangeResult{}, err
	}
	base, err := c.Change(ctx, pipeline.Target{All: true}, func(*store.Store) (func(*store.Store) error, error) { return nil, nil })
	if err != nil {
		return base, err
	}
	failing := failedDomains(base.Rebuild, name)
	var restore func() error
	res, err := c.Change(ctx, pipeline.Target{All: true}, func(*store.Store) (func(*store.Store) error, error) {
		if noop, err := checkTemplateChange(ts, name, version, text); err != nil || noop {
			return nil, err
		}
		before, had, err := ts.Custom(name)
		if err != nil {
			return nil, err
		}
		if text == nil {
			err = ts.Remove(name)
		} else {
			err = ts.Save(name, *text)
		}
		if err != nil {
			return nil, err
		}
		restore = func() error {
			if had {
				return ts.Save(name, before)
			}
			return ts.Remove(name)
		}
		return func(*store.Store) error { return restore() }, nil
	})
	if err != nil || !res.Changed {
		return res, err
	}
	var broken []string
	failed := failedDomains(res.Rebuild, name)
	for d := range failed {
		if _, before := failing[d]; !before {
			broken = append(broken, string(d))
		}
	}
	var why string
	kept := slices.IndexFunc(res.Rebuild.KeptTemplates, func(k pipeline.KeptTemplate) bool { return k.Name == name })
	switch {
	case kept >= 0:
		why = name + ": " + res.Rebuild.KeptTemplates[kept].Error
	case len(broken) == 0:
		return res, nil
	default:
		slices.Sort(broken)
		first := broken[0] + ": " + failed[model.Domain(broken[0])]
		if len(broken) > 10 {
			broken = append(broken[:10], fmt.Sprintf("and %d more", len(broken)-10))
		}
		why = fmt.Sprintf("%s (%s)", strings.Join(broken, ", "), first)
	}
	// The file goes back even when the job is being stopped: a text
	// nginx refuses must not stay.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), RevertTimeout)
	defer cancel()
	saved := TemplateVersion(ptrValue(text), text != nil)
	var meanwhile bool
	back, berr := c.Change(rctx, pipeline.Target{All: true}, func(*store.Store) (func(*store.Store) error, error) {
		// Another change of the template since: leave it.
		cur, has, err := ts.Custom(name)
		if err != nil {
			return nil, err
		}
		if TemplateVersion(cur, has) != saved {
			meanwhile = true
			return nil, nil
		}
		return func(*store.Store) error { return nil }, restore()
	})
	res.Reverted = berr == nil && !meanwhile
	if back != nil && back.Rebuild != nil && res.Reverted {
		res.Rebuild = back.Rebuild
	}
	err = fmt.Errorf("%w: %w: %s", pipeline.ErrNotApplied, ErrTemplateFailed, why)
	switch {
	case berr != nil:
		err = errors.Join(err, fmt.Errorf("putting the previous template back: %w", berr))
	case meanwhile:
		err = errors.Join(err, errors.New("the template was changed again meanwhile; it was not put back"))
	}
	return res, err
}

// checkTemplateChange checks a change of name made on version: noop is
// true when it changes nothing.
func checkTemplateChange(ts tmplstore.Store, name, version string, text *string) (noop bool, err error) {
	if ts.Dir == "" {
		return false, tmplstore.ErrNoDir
	}
	before, had, err := ts.Custom(name)
	if err != nil {
		return false, err
	}
	if TemplateVersion(before, had) != version {
		return false, ErrConflict
	}
	if text == nil {
		return !had, nil
	}
	if had && *text == before {
		return true, nil
	}
	return false, ts.Check(name, *text)
}

func ptrValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// failedDomains returns the domains a rebuild did not apply at the
// stages a template decides (render, nginx -t), with the stage and error
// of each; for a mode template, only the domains in that mode.
func failedDomains(rep *pipeline.Report, name string) map[model.Domain]string {
	out := map[model.Domain]string{}
	if rep == nil {
		return out
	}
	mode := strings.TrimSuffix(name, render.TemplateExt)
	kind, _ := tmplstore.ParseName(name)
	for _, d := range rep.Domains {
		if d.Stage != pipeline.StageRender && d.Stage != pipeline.StageNginx {
			continue
		}
		if kind == tmplstore.KindMode && d.Mode != "" && string(d.Mode) != mode {
			continue
		}
		if d.Outcome != pipeline.OutcomeApplied && d.Outcome != pipeline.OutcomeRemoved {
			out[d.Domain] = strings.TrimSpace(fmt.Sprintf("%s %s", d.Stage, d.Error))
		}
	}
	return out
}
