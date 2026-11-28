// SPDX-License-Identifier: GPL-3.0-or-later

// Package cache removes the nginx cache entries of one domain (C-8).
//
// The generator (internal/render) gives every domain whose cache is on a
// cache directory of its own, <root>/<domain>, used by that domain's keys
// zone only. Purging a domain removes the contents of that directory and
// nothing else:
//
//   - the domain name is validated (model.Domain: lower-case letters,
//     digits, '-' and '.', no empty label), so it is a single path
//     component and never "..", "." or a path;
//   - the directory is opened relative to the root with os.Root, and its
//     contents are removed through that handle, so neither a symbolic link
//     nor ".." inside it can lead outside it;
//   - the domain directory itself must be a real directory, not a symbolic
//     link; it is kept, because nginx created it for its zone.
//
// nginx keeps the keys of removed entries in its shared memory zone until
// they expire. A request for a removed entry finds no file and is a MISS
// (ngx_http_file_cache_open treats a missing file as "not cached"), so the
// next request fetches a fresh copy. When nginx later expires such a key,
// it logs at level crit that it could not delete the file; nothing else
// happens.
package cache

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/fornex/fngx/internal/model"
)

// DomainDir returns the cache directory of domain d under root.
func DomainDir(root string, d model.Domain) string { return root + "/" + string(d) }

// Result is the outcome of purging one domain.
type Result struct {
	Domain model.Domain `json:"domain"`
	// Files is the number of files (and links) removed.
	Files int `json:"files"`
	// Missing is true when the domain has no cache directory: its cache was
	// never on, or nginx has not started with it yet.
	Missing bool `json:"missing,omitempty"`
}

// Purge removes every entry of domain d's cache under root (C-8). root must
// be a clean absolute path.
func Purge(root string, d model.Domain) (Result, error) {
	res := Result{Domain: d}
	if err := d.Validate(); err != nil {
		return res, err
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return res, fmt.Errorf("cache directory %q: must be a clean absolute path", root)
	}
	parent, err := os.OpenRoot(root)
	if err != nil {
		return res, fmt.Errorf("cache directory: %w", err)
	}
	defer func() { _ = parent.Close() }()
	name := string(d)
	fi, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		res.Missing = true
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("cache of %s: %w", d, err)
	}
	if !fi.IsDir() {
		return res, fmt.Errorf("cache of %s: %s is not a directory", d, DomainDir(root, d))
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return res, fmt.Errorf("cache of %s: %w", d, err)
	}
	defer func() { _ = dir.Close() }()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return res, fmt.Errorf("cache of %s: %w", d, err)
	}
	var errs []error
	for _, e := range entries {
		n := 0
		if !e.IsDir() {
			n = 1
		} else {
			// WalkDir does not follow symbolic links below its root, so
			// only entries in this directory are counted.
			_ = fs.WalkDir(dir.FS(), e.Name(), func(_ string, de fs.DirEntry, err error) error {
				if err == nil && !de.IsDir() {
					n++
				}
				return nil
			})
		}
		if err := dir.RemoveAll(e.Name()); err != nil {
			errs = append(errs, fmt.Errorf("cache of %s: %w", d, err))
			continue
		}
		res.Files += n
	}
	return res, errors.Join(errs...)
}
