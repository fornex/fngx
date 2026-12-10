// SPDX-License-Identifier: GPL-3.0-or-later

// Package clientrules keeps the nginx rules a client wrote for a domain in
// cPanel (T-7). The text is stored as the client wrote it, after it passed
// userrules under the server's limits (customer decision 72); the
// configuration only ever gets the output of userrules.Rules.ConfigText,
// checked again when the domain is built.
//
// Layout: <root>/<account>/<domain>.conf, mode 0600, directories 0700.
// The rules belong to the account that wrote them: a domain that moves to
// another account, or is added again by one, does not take them along.
package clientrules

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/fornex/fngx/internal/fsmove"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/userrules"
)

// MaxSize bounds a stored file: the largest limit an admin can set.
const MaxSize = userrules.CeilingMaxBytes

// Store is a directory of client rules.
type Store struct {
	root string
}

// Open returns the store in root; root is created on the first Save.
func Open(root string) *Store { return &Store{root: root} }

func (s *Store) path(u model.User, d model.Domain) (string, error) {
	if err := u.Validate(); err != nil {
		return "", err
	}
	if err := d.Validate(); err != nil {
		return "", err
	}
	return filepath.Join(s.root, string(u), string(d)+".conf"), nil
}

// MoveDomain moves the rules account u wrote for domain from to domain to,
// when cPanel renamed the domain within the account (its main domain,
// docs/hooks.md). It returns nil when there are none; rules u has for to
// already are moved aside to a dot file, which Load never reads.
func (s *Store) MoveDomain(u model.User, from, to model.Domain) (*fsmove.Moved, error) {
	src, err := s.path(u, from)
	if err != nil {
		return nil, err
	}
	dst, err := s.path(u, to)
	if err != nil {
		return nil, err
	}
	return fsmove.Move(src, dst)
}

// Load returns the rules text account u wrote for d; "" when there is
// none.
func (s *Store) Load(u model.User, d model.Domain) (string, error) {
	name, err := s.path(u, d)
	if err != nil {
		return "", err
	}
	fi, err := os.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() > MaxSize {
		return "", fmt.Errorf("%s: not a regular file of at most %d bytes", name, MaxSize)
	}
	data, err := os.ReadFile(name) //nolint:gosec // path built from a validated account and domain name
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// Save replaces the rules of account u for d; "" removes them, and the
// account's directory once it is empty.
func (s *Store) Save(u model.User, d model.Domain, text string) error {
	name, err := s.path(u, d)
	if err != nil {
		return err
	}
	dir := filepath.Dir(name)
	if text == "" {
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		// Fails while other rules of the account are there.
		_ = os.Remove(dir)
		return nil
	}
	if len(text) > MaxSize {
		return fmt.Errorf("%s: larger than %d bytes", name, MaxSize)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeAtomic(name, []byte(text))
}

// RenameUser moves the rules of account from to account to, when cPanel
// renamed the account: they belong to the account, whatever its name.
// moved is false when from has none. Rules that to has already were left
// by a removed account of that name (cPanel renames only to a free name):
// they are moved aside to a dot directory, ".NAME.replaced-UNIXNANO",
// whose path is returned as aside ("" when there were none).
func (s *Store) RenameUser(from, to model.User) (moved bool, aside string, err error) {
	if err := from.Validate(); err != nil {
		return false, "", err
	}
	if err := to.Validate(); err != nil {
		return false, "", err
	}
	if from == to {
		return false, "", nil
	}
	src, dst := filepath.Join(s.root, string(from)), filepath.Join(s.root, string(to))
	if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
		return false, "", nil
	} else if err != nil {
		return false, "", err
	}
	if _, err := os.Lstat(dst); err == nil {
		aside = filepath.Join(s.root, fmt.Sprintf(".%s.replaced-%d", to, time.Now().UnixNano()))
		if err := os.Rename(dst, aside); err != nil {
			return false, "", err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, "", err
	}
	if err := os.Rename(src, dst); err != nil {
		return false, aside, err
	}
	return true, aside, syncDir(s.root)
}

// syncDir makes the entries of dir durable.
func syncDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // the store's own directory
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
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

// Parse checks stored rules for the configuration under srv: with the
// server's directive list but the largest limits, so that lowering a limit
// does not break rules already accepted (the limits apply when a client
// saves). It does not look at the server's switch.
func Parse(srv model.ServerClientRules, text string) (*userrules.Rules, error) {
	if text == "" {
		return nil, nil
	}
	v, err := userrules.New(userrules.Ceilings(srv.Extra()))
	if err != nil {
		return nil, err
	}
	return v.Validate([]byte(text))
}

// Extras gives the pipeline the client rules of each domain. Server reads
// the server layer; it is called only for a domain with rules.
type Extras struct {
	Store  *Store
	Server func() (model.Server, error)
}

// Domain returns the rules account u wrote for d. Rules are left out,
// with a warning, while the server switches client rules off, when they
// no longer pass (the admin took a directive off the list, or the file
// was edited by hand) and when they have a location block while the
// domain is not in nginx mode (customer decision 26): the domain is built
// without them rather than keeping a configuration that still has them.
// Only a file that cannot be read fails the domain.
func (e Extras) Domain(_ context.Context, u model.User, d pipeline.Domain, eff model.Effective) (*userrules.Rules, string, error) {
	text, err := e.Store.Load(u, d.Name)
	if err != nil || text == "" {
		return nil, "", err
	}
	srv, err := e.Server()
	if err != nil {
		return nil, "", err
	}
	if !srv.ClientRules.Allowed() {
		return nil, "", nil
	}
	r, err := Parse(srv.ClientRules, text)
	if err != nil {
		return nil, fmt.Sprintf("domain %q: the client's rules are left out: %v", d.Name, err), nil
	}
	if eff.Mode.Value != model.ModeNginx {
		if err := r.CheckNoLocation(); err != nil {
			return nil, fmt.Sprintf("domain %q: the client's rules are left out in %s mode: %v", d.Name, eff.Mode.Value, err), nil
		}
	}
	return r, "", nil
}
