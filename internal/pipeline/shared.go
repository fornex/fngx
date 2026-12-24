// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/render"
)

// KeptTemplate is a shared template of the admin's (decision 95) that
// could not be used. nginx keeps the text of it that is live, or the
// built-in one when none is.
type KeptTemplate struct {
	Name  string `json:"name"`
	Error string `json:"error"`
}

// applyShared applies ch. A shared template of the admin's that does not
// render, or that nginx refuses, must not stop the change, which may block
// a domain (U-14, U-16): its live text is kept, with a warning. When that
// does not make nginx accept the change either, the templates are not the
// cause, and the first error is returned.
func (o *op) applyShared(r *render.Renderer, ch apply.Change, broken []render.TemplateError, rep *Report) (*apply.Result, error) {
	for _, b := range broken {
		if err := o.keepShared(b.Name); err != nil {
			return nil, err
		}
		rep.KeptTemplates = append(rep.KeptTemplates, KeptTemplate{b.Name, b.Err.Error()})
	}
	var refused []KeptTemplate
	var firstRes *apply.Result
	var firstErr error
	for {
		if len(rep.KeptTemplates)+len(refused) > 0 {
			common, err := r.Common(&o.rsrv)
			if err != nil {
				return nil, err
			}
			ch.Common = common
		}
		res, err := o.p.cfg.Engine.Apply(o.ctx, ch)
		var te *apply.TestError
		if !errors.As(err, &te) || errors.Is(err, apply.ErrTestBudget) {
			if err == nil || errors.Is(err, apply.ErrNoChange) {
				rep.KeptTemplates = append(rep.KeptTemplates, refused...)
			}
			return res, err
		}
		if firstErr == nil {
			firstRes, firstErr = res, err
		}
		suspects, serr := o.suspectShared(r, ch.Common, te.Output)
		if serr != nil {
			return nil, serr
		}
		if len(suspects) == 0 {
			return firstRes, firstErr
		}
		for _, n := range suspects {
			if err := o.keepShared(n); err != nil {
				return nil, err
			}
			refused = append(refused, KeptTemplate{n, strings.TrimSpace(te.Output)})
		}
	}
}

// keepShared makes the generator use the live text of the shared template
// name.
func (o *op) keepShared(name string) error {
	live, err := o.liveFile(render.SharedPath(name))
	if err != nil {
		return err
	}
	if o.rsrv.KeepShared == nil {
		o.rsrv.KeepShared = map[string][]byte{}
	}
	o.rsrv.KeepShared[name] = live
	return nil
}

// suspectShared returns the admin's shared templates that this change
// would make different from the live ones: those nginx names in its
// output, or all of them when it names none.
func (o *op) suspectShared(r *render.Renderer, common []apply.File, output string) ([]string, error) {
	text := make(map[string][]byte, len(common))
	for _, f := range common {
		text[f.Path] = f.Data
	}
	var changed, named []string
	for _, n := range r.SharedTemplates() {
		p := render.SharedPath(n)
		data, used := text[p]
		if _, kept := o.rsrv.KeepShared[n]; kept || !used {
			continue
		}
		live, err := o.liveFile(p)
		if err != nil {
			return nil, err
		}
		if live != nil && bytes.Equal(live, data) {
			continue
		}
		changed = append(changed, n)
		if strings.Contains(output, " "+p+":") {
			named = append(named, n)
		}
	}
	if len(named) > 0 {
		return named, nil
	}
	return changed, nil
}

// liveFile reads a file of the live set; nil when it has none.
func (o *op) liveFile(p string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(o.p.cfg.Engine.LiveConf()), filepath.FromSlash(p)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("live file: %w", err)
	}
	return data, nil
}
