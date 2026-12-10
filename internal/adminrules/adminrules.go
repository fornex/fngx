// SPDX-License-Identifier: GPL-3.0-or-later

// Package adminrules keeps the administrator's own rules and inserts of a
// domain (T-6): a rewrite part and an include part, separately for the
// HTTP and the HTTPS server. They are trusted text written by root; the
// generator puts each into its own file and nginx -t checks it before it
// is applied (A-5).
//
// Layout: <root>/<domain>/{http,https}-{rewrite,include}.conf, mode 0600.
package adminrules

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/fornex/fngx/internal/fsmove"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// MaxSize bounds one rules file.
const MaxSize = 256 << 10

// Store is a directory of rules.
type Store struct {
	root string
}

// Open returns the store in root; root is created on the first Save.
func Open(root string) *Store { return &Store{root: root} }

type part struct {
	file string
	get  func(*render.AdminRules) *string
}

var parts = []part{
	{"http-rewrite.conf", func(r *render.AdminRules) *string { return &r.HTTPRewrite }},
	{"http-include.conf", func(r *render.AdminRules) *string { return &r.HTTPInclude }},
	{"https-rewrite.conf", func(r *render.AdminRules) *string { return &r.HTTPSRewrite }},
	{"https-include.conf", func(r *render.AdminRules) *string { return &r.HTTPSInclude }},
}

func (s *Store) dir(d model.Domain) (string, error) {
	if err := d.Validate(); err != nil {
		return "", err
	}
	return filepath.Join(s.root, string(d)), nil
}

// MoveDomain moves the rules of domain from to domain to, when cPanel
// renamed the domain (docs/hooks.md); the rules are the domain's, whoever
// owns it. It returns nil when from has none; rules to has already are
// moved aside to a dot directory, which Load never reads.
func (s *Store) MoveDomain(_ model.User, from, to model.Domain) (*fsmove.Moved, error) {
	src, err := s.dir(from)
	if err != nil {
		return nil, err
	}
	dst, err := s.dir(to)
	if err != nil {
		return nil, err
	}
	return fsmove.Move(src, dst)
}

// Load returns the rules of d; a domain without rules has the zero value.
func (s *Store) Load(d model.Domain) (render.AdminRules, error) {
	var r render.AdminRules
	dir, err := s.dir(d)
	if err != nil {
		return r, err
	}
	for _, p := range parts {
		name := filepath.Join(dir, p.file)
		fi, err := os.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return r, err
		}
		if !fi.Mode().IsRegular() || fi.Size() > MaxSize {
			return r, fmt.Errorf("%s: not a regular file of at most %d bytes", name, MaxSize)
		}
		data, err := os.ReadFile(name) //nolint:gosec // path built from a validated domain name
		if err != nil {
			return r, err
		}
		*p.get(&r) = string(data)
	}
	return r, nil
}

// Save replaces the rules of d. An empty part removes its file, and a
// domain without any rules loses its directory.
func (s *Store) Save(d model.Domain, r render.AdminRules) error {
	dir, err := s.dir(d)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, p := range parts {
		name := filepath.Join(dir, p.file)
		text := *p.get(&r)
		if text == "" {
			if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			continue
		}
		if len(text) > MaxSize {
			return fmt.Errorf("%s: larger than %d bytes", name, MaxSize)
		}
		if err := writeAtomic(name, []byte(text)); err != nil {
			return err
		}
	}
	if (r == render.AdminRules{}) {
		if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func writeAtomic(name string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, name)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// Extras gives the pipeline the admin rules of each domain. Application
// templates, PHP-FPM sockets and client rules come from other parts of the
// plugin that do not exist yet.
type Extras struct {
	Store *Store
}

// AppTemplates implements pipeline.Extras.
func (Extras) AppTemplates(context.Context) (map[model.TemplateName]string, error) {
	return nil, nil
}

// Domain implements pipeline.Extras.
func (e Extras) Domain(_ context.Context, _ model.User, d pipeline.Domain, _ model.Effective) (pipeline.DomainExtras, error) {
	r, err := e.Store.Load(d.Name)
	if err != nil {
		return pipeline.DomainExtras{}, err
	}
	return pipeline.DomainExtras{Admin: r}, nil
}
