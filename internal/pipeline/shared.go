// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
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

// RefusedFile is the file in the settings directory with the shared
// templates the running nginx could not reload with, though nginx -t
// accepted them. Such a reload is only noticed when its time is up, so the
// same text is not tried again by every change; Rebuild of every domain
// tries it, and so does a change of the text.
const RefusedFile = ".refused-templates.json"

// refusedText is the entry of RefusedFile for one template.
type refusedText struct {
	SHA256 string `json:"sha256"`
	Error  string `json:"error"`
}

func newRefusedText(text []byte, msg string) refusedText {
	return refusedText{fmt.Sprintf("%x", sha256.Sum256(text)), msg}
}

func (o *op) refusedPath() string { return filepath.Join(o.p.cfg.Store.Root(), RefusedFile) }

func (o *op) loadRefused() map[string]refusedText {
	m := map[string]refusedText{}
	data, err := os.ReadFile(o.refusedPath())
	if err == nil {
		err = json.Unmarshal(data, &m)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// Without it the texts are tried again, and the file is replaced.
		o.log.Warn("record of refused templates unreadable", "error", err.Error())
		return map[string]refusedText{}
	}
	return m
}

// applyShared applies ch. A shared template of the admin's that does not
// render, or that nginx refuses in the test or at the reload, must not stop
// the change, which may block a domain (U-14, U-16): its live text is kept,
// with a warning, and when nginx refuses that one too, the built-in one.
// When that does not make nginx accept the change either, the templates are
// not the cause, and the first error is returned. retry tries the texts of
// RefusedFile again.
func (o *op) applyShared(r *render.Renderer, ch apply.Change, broken []render.TemplateError, rep *Report, retry bool) (*apply.Result, error) {
	for _, b := range broken {
		if err := o.keepShared(b.Name); err != nil {
			return nil, err
		}
		rep.KeptTemplates = append(rep.KeptTemplates, KeptTemplate{b.Name, b.Err.Error()})
	}
	before := o.loadRefused()
	record := map[string]refusedText{}
	if !retry {
		text := byPath(ch.Common)
		for _, n := range r.SharedTemplates() {
			data, used := text[render.SharedPath(n)]
			b, ok := before[n]
			if _, kept := o.rsrv.KeepShared[n]; kept || !used || !ok || b != newRefusedText(data, b.Error) {
				continue
			}
			if err := o.keepShared(n); err != nil {
				return nil, err
			}
			record[n] = b
			rep.KeptTemplates = append(rep.KeptTemplates, KeptTemplate{n, b.Error})
		}
	}
	ctx := o.ctx
	var refused []KeptTemplate
	var firstRes *apply.Result
	var firstErr error
	for {
		if len(rep.KeptTemplates)+len(refused) > 0 {
			common, err := o.commonKept(r)
			if err != nil {
				return nil, err
			}
			ch.Common = common
		}
		res, err := o.p.cfg.Engine.Apply(ctx, ch)
		output, atReload, ok := refusal(err)
		if atReload && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			// Waiting for the reload took the caller's time; the change
			// goes through all the same.
			ctx = context.WithoutCancel(ctx)
		}
		if !ok || ctx.Err() != nil {
			if err == nil || errors.Is(err, apply.ErrNoChange) {
				rep.KeptTemplates = append(rep.KeptTemplates, refused...)
				o.saveRefused(before, record)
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
		text := byPath(ch.Common)
		for _, k := range suspects {
			if data, used := text[render.SharedPath(k.Name)]; used && atReload {
				record[k.Name] = newRefusedText(data, k.Error)
			}
			if err := o.keepShared(k.Name); err != nil {
				return nil, err
			}
			refused = append(refused, k)
		}
	}
}

// saveRefused writes RefusedFile when it changed.
func (o *op) saveRefused(before, record map[string]refusedText) {
	if maps.Equal(before, record) {
		return
	}
	if err := writeRecord(o.refusedPath(), record); err != nil {
		o.warn("record of refused templates: " + err.Error())
	}
}

func byPath(files []apply.File) map[string][]byte {
	m := make(map[string][]byte, len(files))
	for _, f := range files {
		m[f.Path] = f.Data
	}
	return m
}

// commonKept renders the common files with the kept texts. A kept text the
// generator does not take, because the addresses changed since it was live,
// and one that is only the built-in text are marked as built-in, so that
// the warning tells what nginx runs.
func (o *op) commonKept(r *render.Renderer) ([]apply.File, error) {
	common, err := r.Common(&o.rsrv)
	if err != nil {
		return nil, err
	}
	srv := o.rsrv
	srv.KeepShared = make(map[string][]byte, len(o.rsrv.KeepShared))
	for n := range o.rsrv.KeepShared {
		srv.KeepShared[n] = nil
	}
	builtin, err := r.Common(&srv)
	if err != nil {
		return nil, err
	}
	text, builtinText := byPath(common), byPath(builtin)
	for n, keep := range o.rsrv.KeepShared {
		p := render.SharedPath(n)
		if b, ok := builtinText[p]; keep != nil && (!bytes.Equal(text[p], keep) || ok && bytes.Equal(b, keep)) {
			o.rsrv.KeepShared[n] = nil
		}
	}
	return common, nil
}

// refusal returns what nginx said when it refused a set and the previous
// one is live, so that another one can be tried, and whether it was at the
// reload.
func refusal(err error) (output string, atReload, ok bool) {
	var te *apply.TestError
	if errors.As(err, &te) && !errors.Is(err, apply.ErrTestBudget) {
		return te.Output, false, true
	}
	// nginx -t does not open every port the way the running nginx does, so
	// a server block can pass the test and fail the reload.
	var re *apply.ReloadError
	if errors.As(err, &re) && re.RolledBack {
		return strings.TrimSpace(re.Output + "\n" + re.Err.Error()), true, true
	}
	return "", false, false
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
	text := byPath(common)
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
