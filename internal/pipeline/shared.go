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
// render, or that nginx refuses in the test or at the reload, must not stop
// the change, which may block a domain (U-14, U-16): its live text is kept,
// with a warning, and when nginx refuses that one too, the built-in one.
// When that does not make nginx accept the change either, the templates are
// not the cause, and the first error is returned.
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
		output, retry := refusal(err)
		if !retry || o.ctx.Err() != nil {
			if err == nil || errors.Is(err, apply.ErrNoChange) {
				rep.KeptTemplates = append(rep.KeptTemplates, refused...)
			}
			return res, err
		}
		if firstErr == nil {
			firstRes, firstErr = res, err
		}
		suspects, serr := o.suspectShared(r, ch.Common, output)
		if serr != nil {
			return nil, serr
		}
		if len(suspects) == 0 {
			if o.dropKept(output) {
				continue
			}
			return firstRes, firstErr
		}
		for _, k := range suspects {
			if err := o.keepShared(k.Name); err != nil {
				return nil, err
			}
			refused = append(refused, k)
		}
	}
}

// refusal returns what nginx said when it refused a set and the previous
// one is live, so that another one can be tried.
func refusal(err error) (output string, ok bool) {
	var te *apply.TestError
	if errors.As(err, &te) && !errors.Is(err, apply.ErrTestBudget) {
		return te.Output, true
	}
	// nginx -t does not open every port the way the running nginx does, so
	// a server block can pass the test and fail the reload.
	var re *apply.ReloadError
	if errors.As(err, &re) && re.RolledBack {
		return strings.TrimSpace(re.Output + "\n" + re.Err.Error()), true
	}
	return "", false
}

// dropKept makes the generator use the built-in text instead of the kept
// live ones: of those nginx names in its output, or of all when it names
// none. It reports whether there was any.
func (o *op) dropKept(output string) bool {
	var kept, named []string
	for n, text := range o.rsrv.KeepShared {
		if text == nil {
			continue
		}
		kept = append(kept, n)
		if blames(output, n) {
			named = append(named, n)
		}
	}
	if len(named) > 0 {
		kept = named
	}
	for _, n := range kept {
		o.rsrv.KeepShared[n] = nil
	}
	return len(kept) > 0
}

// blames reports whether nginx's output names the file of the shared
// template name.
func blames(output, name string) bool {
	return strings.Contains(output, " "+render.SharedPath(name)+":")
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

// keptWarning is the warning about a template that could not be used.
func (o *op) keptWarning(k KeptTemplate) string {
	used := "nginx keeps its last working text"
	if o.rsrv.KeepShared[k.Name] == nil {
		used = "the built-in one is used"
		if strings.HasPrefix(k.Name, render.InsertsDir+"/") {
			used = "it is left out"
		}
	}
	return fmt.Sprintf("template %s cannot be used, %s: %s", k.Name, used, k.Error)
}

// suspectShared returns the admin's shared templates that this change
// would make different from the live ones, with nginx's output as the
// error: those it names, or all of them, removed http-level files
// included, when it names none.
func (o *op) suspectShared(r *render.Renderer, common []apply.File, output string) ([]KeptTemplate, error) {
	text := make(map[string][]byte, len(common))
	for _, f := range common {
		text[f.Path] = f.Data
	}
	output = strings.TrimSpace(output)
	var changed, named []KeptTemplate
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
		changed = append(changed, KeptTemplate{n, output})
		if blames(output, n) {
			named = append(named, KeptTemplate{n, output})
		}
	}
	if len(named) > 0 {
		return named, nil
	}
	entries, err := os.ReadDir(o.livePath(render.InsertsDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("live http-level files: %w", err)
	}
	for _, e := range entries {
		n := render.InsertsDir + "/" + e.Name()
		if _, kept := o.rsrv.KeepShared[n]; kept || text[n] != nil {
			continue
		}
		live, err := o.liveFile(n)
		if err != nil {
			return nil, err
		}
		if live != nil {
			changed = append(changed, KeptTemplate{n, "the file was removed, but nginx refuses the configuration without it: " + output})
		}
	}
	return changed, nil
}

// livePath returns the path of a file of the live set.
func (o *op) livePath(p string) string {
	return filepath.Join(filepath.Dir(o.p.cfg.Engine.LiveConf()), filepath.FromSlash(p))
}

// liveFile reads a common file of the live set; nil when nginx does not
// use one. A change of single domains leaves files on disk that the main
// file no longer includes (apply.Change.Full), so that is what decides.
func (o *op) liveFile(p string) ([]byte, error) {
	mainText, err := os.ReadFile(o.p.cfg.Engine.LiveConf())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("live file: %w", err)
	}
	if !bytes.Contains(mainText, []byte("include "+p+";")) {
		return nil, nil
	}
	data, err := os.ReadFile(o.livePath(p))
	if err != nil {
		return nil, fmt.Errorf("live file: %w", err)
	}
	return data, nil
}
