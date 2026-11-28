// SPDX-License-Identifier: GPL-3.0-or-later

package apply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Status is a read-only view of an engine root (U-11 "status").
type Status struct {
	// Live is the live generation, or "" if nothing was applied yet.
	Live string
	// Units are the unit IDs of the live generation, sorted.
	Units []string
	// Generations lists all generation directories, oldest first.
	Generations []string
	// Pending is set when a swap happened and nginx has not confirmed the
	// reload yet; the next operation (or Recover) finishes it.
	Pending bool
}

// ReadStatus reads the state under root without taking the lock and
// without creating or changing anything. The result is a snapshot: an
// operation running at the same time may change it right after.
func ReadStatus(root string) (*Status, error) {
	if root == "" || !filepath.IsAbs(root) {
		return nil, fmt.Errorf("apply: root must be an absolute path, got %q", root)
	}
	root = filepath.Clean(root)
	if _, err := os.Stat(root); err != nil {
		return nil, err
	}
	e := &Engine{
		root:    root,
		gens:    filepath.Join(root, gensName),
		live:    filepath.Join(root, liveName),
		pending: filepath.Join(root, pendingName),
	}
	st := &Status{}
	live, err := e.liveGeneration()
	if err != nil {
		return nil, err
	}
	st.Live = live
	if live != "" {
		m, err := readManifest(filepath.Join(e.gens, live))
		if err != nil {
			return nil, err
		}
		for id := range m.Units {
			st.Units = append(st.Units, id)
		}
		sort.Strings(st.Units)
	}
	gens, err := e.generations()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	st.Generations = gens
	if _, err := os.Lstat(e.pending); err == nil {
		st.Pending = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return st, nil
}

// Status returns ReadStatus for the engine's root.
func (e *Engine) Status() (*Status, error) { return ReadStatus(e.root) }

// Lock takes an exclusive lock on the file at path, waiting until it is
// free or ctx is done. It is the same kind of lock the engine takes on
// Root/.lock, for callers that must run a longer operation one at a time
// around Apply, such as reading settings, rendering and applying (A-6).
// path must not be Root/.lock itself, or Apply would wait for the caller.
func Lock(ctx context.Context, path string) (unlock func() error, err error) {
	l, err := lockFile(ctx, path)
	if err != nil {
		return nil, err
	}
	return l.unlock, nil
}
