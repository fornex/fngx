// SPDX-License-Identifier: GPL-3.0-or-later

// Package fsmove moves a file or directory to a new name and can undo the
// move. Data the new name has already is moved aside to a dot file in the
// same directory, which the plugin's stores never read, and is put back by
// Undo.
package fsmove

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Moved is a move that took place.
type Moved struct {
	Src, Dst string
	// Aside is where the data Dst had before went; "" when it had none.
	Aside string
}

// Move renames src to dst. It returns nil and no error when src does not
// exist, so a move that ran already is harmless. Both must be in the same
// file system. When dst exists it is first renamed to
// ".NAME.replaced-UNIXNANO" in its directory.
func Move(src, dst string) (*Moved, error) {
	if src == dst {
		return nil, nil
	}
	if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	m := &Moved{Src: src, Dst: dst}
	if _, err := os.Lstat(dst); err == nil {
		m.Aside = filepath.Join(filepath.Dir(dst), fmt.Sprintf(".%s.replaced-%d", filepath.Base(dst), time.Now().UnixNano()))
		if err := os.Rename(dst, m.Aside); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := os.Rename(src, dst); err != nil {
		if m.Aside != "" {
			if uerr := os.Rename(m.Aside, dst); uerr != nil {
				return nil, errors.Join(err, fmt.Errorf("put back %s: %w", dst, uerr))
			}
		}
		return nil, err
	}
	return m, syncDirs(src, dst)
}

// Undo moves Dst back to Src and the data set aside back to Dst. A nil
// Moved has nothing to undo.
func (m *Moved) Undo() error {
	if m == nil {
		return nil
	}
	if _, err := os.Lstat(m.Src); err == nil {
		return fmt.Errorf("undo move to %s: %s exists again", m.Dst, m.Src)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(m.Dst, m.Src); err != nil {
		return err
	}
	if m.Aside != "" {
		if err := os.Rename(m.Aside, m.Dst); err != nil {
			return err
		}
	}
	return syncDirs(m.Src, m.Dst)
}

// syncDirs makes the entries of the directories of a and b durable.
func syncDirs(a, b string) error {
	da, db := filepath.Dir(a), filepath.Dir(b)
	err := syncDir(da)
	if db != da {
		err = errors.Join(err, syncDir(db))
	}
	return err
}

func syncDir(dir string) error {
	f, err := os.Open(dir) // #nosec G304 -- a directory of the plugin's own stores
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
