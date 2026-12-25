// SPDX-License-Identifier: GPL-3.0-or-later

// Package tmplstore keeps the admin's own templates (T-3, U-4) in the
// custom template directory: "<mode>.conf.tmpl" replaces the built-in
// template of a mode, "apps/<name>.conf" replaces or adds an application
// template (docs/templates.md), "default.conf.tmpl" and
// "hostname.conf.tmpl" replace the default servers and the server's own
// name, and "http/<name>.conf" is an http-level file (decision 95). The texts are trusted admin input; Check
// parses them with the generator before they are saved, and the rebuild
// that applies them runs nginx -t (T-9, A-5).
package tmplstore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing/fstest"
	"unicode/utf8"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/render"
)

// MaxSize bounds one template.
const MaxSize = 256 << 10

// Kinds of templates.
const (
	KindMode = "mode"
	KindApp  = "app"
	// KindServer is a server block shared by all domains, KindHTTP an
	// http-level file (decision 95).
	KindServer = "server"
	KindHTTP   = "http"
)

// appsDir is the directory of application templates in the custom
// directory.
const appsDir = "apps"

// Template is one template a page lists.
type Template struct {
	// Name is "<mode>.conf.tmpl", "default.conf.tmpl",
	// "hostname.conf.tmpl", "apps/<name>.conf" or "http/<name>.conf".
	Name string
	Kind string
	// Builtin: the program has a template of this name; Custom: the
	// custom directory has one, which is used instead.
	Builtin, Custom bool
}

// ErrName is wrapped for a name that is not a template's.
var ErrName = errors.New("not a template name")

// ParseName checks a template name from untrusted input (N-6) and returns
// its kind.
func ParseName(name string) (kind string, err error) {
	if mode, ok := strings.CutSuffix(name, render.TemplateExt); ok && !strings.Contains(mode, "/") {
		if _, err := model.ParseMode(mode); err == nil {
			return KindMode, nil
		}
	}
	if name == render.DefaultTemplate || name == render.HostnameTemplate {
		return KindServer, nil
	}
	dir, file := path.Split(name)
	if kind := map[string]string{appsDir + "/": KindApp, render.InsertsDir + "/": KindHTTP}[dir]; kind != "" {
		if n, ok := strings.CutSuffix(file, render.AppExt); ok {
			if tn, err := model.ParseTemplateName(n); err == nil && tn != model.TemplateNone {
				return kind, nil
			}
		}
	}
	return "", fmt.Errorf("%w: %q: want <mode>%s, %s, %s, %s/<name>%s or %s/<name>%s", ErrName, name, render.TemplateExt,
		render.DefaultTemplate, render.HostnameTemplate, appsDir, render.AppExt, render.InsertsDir, render.AppExt)
}

// Builtin returns the built-in text of name; ok is false when the program
// has no template of that name.
func Builtin(name string) (text string, ok bool) {
	if _, err := ParseName(name); err != nil {
		return "", false
	}
	data, err := render.Builtin(name)
	if err != nil {
		return "", false
	}
	return string(data), true
}

// Store is a custom template directory. An empty Dir has no templates and
// refuses changes.
type Store struct {
	Dir string
}

// ErrNoDir is returned for a change while no custom directory is set.
var ErrNoDir = errors.New("no custom template directory is set; run install, which creates one")

func (s Store) file(name string) (string, error) {
	if _, err := ParseName(name); err != nil {
		return "", err
	}
	if s.Dir == "" {
		return "", ErrNoDir
	}
	return filepath.Join(s.Dir, filepath.FromSlash(name)), nil
}

// Custom returns the admin's text of name; ok is false when there is none.
func (s Store) Custom(name string) (text string, ok bool, err error) {
	if _, err := ParseName(name); err != nil {
		return "", false, err
	}
	if s.Dir == "" {
		return "", false, nil
	}
	f, _ := s.file(name)
	fi, err := os.Lstat(f)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > MaxSize {
		return "", false, fmt.Errorf("%s: not a regular file of at most %d bytes", f, MaxSize)
	}
	data, err := os.ReadFile(f) //nolint:gosec // a checked name inside the admin's template directory
	if err != nil {
		return "", false, err
	}
	return string(data), true, nil
}

// List returns the templates of the modes, of the default servers and of
// the server's own name, then the application templates by name, the
// built-in ones and the admin's, then the http-level files.
func (s Store) List() ([]Template, error) {
	var out []Template
	custom, err := s.names()
	if err != nil {
		return nil, err
	}
	for _, m := range []model.Mode{model.ModeProxy, model.ModeHybrid, model.ModeNginx} {
		name := string(m) + render.TemplateExt
		out = append(out, Template{Name: name, Kind: KindMode, Builtin: true, Custom: slices.Contains(custom, name)})
	}
	for _, name := range []string{render.DefaultTemplate, render.HostnameTemplate} {
		out = append(out, Template{Name: name, Kind: KindServer, Builtin: true, Custom: slices.Contains(custom, name)})
	}
	r, err := render.New(render.Config{})
	if err != nil {
		return nil, err
	}
	var apps []string
	for _, n := range r.AppTemplates() {
		apps = append(apps, appsDir+"/"+string(n)+render.AppExt)
	}
	for _, n := range custom {
		if k, _ := ParseName(n); k == KindApp && !slices.Contains(apps, n) {
			apps = append(apps, n)
		}
	}
	slices.Sort(apps)
	for _, n := range apps {
		_, builtin := Builtin(n)
		out = append(out, Template{Name: n, Kind: KindApp, Builtin: builtin, Custom: slices.Contains(custom, n)})
	}
	slices.Sort(custom)
	for _, n := range custom {
		if k, _ := ParseName(n); k == KindHTTP {
			out = append(out, Template{Name: n, Kind: KindHTTP, Custom: true})
		}
	}
	return out, nil
}

// names lists the template files of the custom directory with a valid
// name.
func (s Store) names() ([]string, error) {
	if s.Dir == "" {
		return nil, nil
	}
	var out []string
	for _, dir := range []string{".", appsDir, render.InsertsDir} {
		entries, err := os.ReadDir(filepath.Join(s.Dir, dir))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := path.Join(dir, e.Name())
			if _, err := ParseName(name); err == nil && e.Type().IsRegular() {
				out = append(out, name)
			}
		}
	}
	return out, nil
}

// Check reports whether text may be saved as name: UTF-8 without NUL
// bytes, at most MaxSize, and, with the other files of the directory,
// accepted by the generator (a syntax error in a mode template fails
// every domain of that mode). nginx -t checks the result when it is
// applied.
func (s Store) Check(name, text string) error {
	if _, err := ParseName(name); err != nil {
		return err
	}
	if len(text) > MaxSize {
		return fmt.Errorf("%s: larger than %d bytes", name, MaxSize)
	}
	if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
		return fmt.Errorf("%s: must be UTF-8 text without NUL bytes", name)
	}
	// The generator reads the directory as it is, any file in it, so
	// the check does too: a file there it refuses fails the check, as it
	// would fail the rebuild.
	overlay := fstest.MapFS{}
	if s.Dir != "" {
		dir := os.DirFS(s.Dir)
		err := fs.WalkDir(dir, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) && p == "." {
					return fs.SkipAll
				}
				return err
			}
			if d.IsDir() {
				return nil
			}
			data, err := fs.ReadFile(dir, p)
			if err != nil {
				return err
			}
			overlay[p] = &fstest.MapFile{Data: data}
			return nil
		})
		if err != nil {
			return err
		}
	}
	overlay[name] = &fstest.MapFile{Data: []byte(text)}
	r, err := render.New(render.Config{Custom: overlay})
	if err != nil {
		return err
	}
	return r.SharedError(name)
}

// Save writes text as the admin's template name, replacing the file
// atomically.
func (s Store) Save(name, text string) error {
	f, err := s.file(name)
	if err != nil {
		return err
	}
	if len(text) > MaxSize {
		return fmt.Errorf("%s: larger than %d bytes", name, MaxSize)
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f), ".tmp-*")
	if err != nil {
		return err
	}
	_, err = tmp.WriteString(text)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), f)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// Remove deletes the admin's template name, so the built-in one applies
// again (or, for an application template of the admin's own, the
// template is gone). A missing file is not an error.
func (s Store) Remove(name string) error {
	f, err := s.file(name)
	if err != nil {
		return err
	}
	if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
