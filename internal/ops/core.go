// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
)

// Core is what the operations need from the rest of the program: the
// settings, the cPanel data and the pipeline, set up as the command line
// sets them up (package cli implements it), so a change made in an
// interface is the same operation as the one "fngx rebuild" runs.
type Core interface {
	// Store opens the settings directory.
	Store() (*store.Store, error)
	// Source opens the cPanel data (A-1); done releases it.
	Source() (src pipeline.Source, done func(), err error)
	// Change runs change and rebuilds t under the operation lock, undoing
	// the change when the rebuild does not apply (pipeline.Pipeline.Change,
	// A-5, A-6). It waits for the lock until ctx ends.
	Change(ctx context.Context, t pipeline.Target, change pipeline.ChangeFunc) (*pipeline.ChangeResult, error)
	// PHPVersions lists the PHP versions set up for nginx mode (PHP-2).
	PHPVersions(ctx context.Context) ([]model.PHPVersion, error)
}

// ErrConflict is returned for a change based on settings that someone
// else changed in the meantime.
var ErrConflict = errors.New("the settings were changed by someone else in the meantime; reload the page and try again")

// LoadServer reads the server layer; a missing file is the built-in
// defaults.
func LoadServer(st *store.Store) (model.Server, error) {
	srv, err := st.LoadServer()
	if errors.Is(err, fs.ErrNotExist) {
		return model.Server{}, nil
	}
	return srv, err
}

// Version identifies the content of a layer, so that a form can tell
// whether the layer it was built from is still the current one.
func Version(layer any) string {
	// encoding/json writes struct fields in a fixed order, so equal
	// layers give equal bytes.
	data, err := json.Marshal(layer)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// ChangeServer applies edits to the server layer and rebuilds every domain
// (U-1). version is the Version of the server layer the edits were made
// on; a different current layer fails with ErrConflict. The edits are
// checked again under the lock.
func ChangeServer(ctx context.Context, c Core, version string, edits []Edit) (*pipeline.ChangeResult, error) {
	return c.Change(ctx, pipeline.Target{All: true}, func(st *store.Store) (func(*store.Store) error, error) {
		before, err := LoadServer(st)
		if err != nil {
			return nil, err
		}
		if Version(before) != version {
			return nil, ErrConflict
		}
		after, err := EditServer(before, edits)
		if err != nil {
			return nil, err
		}
		if Version(after) == version {
			return nil, nil
		}
		if err := st.SaveServer(after); err != nil {
			return nil, err
		}
		// A missing file and an empty one mean the same: built-in
		// defaults.
		return func(st *store.Store) error { return st.SaveServer(before) }, nil
	})
}

// CheckServer applies edits to the current server layer without saving
// it, so that a form shows the model's errors at once. changed says
// whether the edits change anything.
func CheckServer(c Core, version string, edits []Edit) (changed bool, err error) {
	st, err := c.Store()
	if err != nil {
		return false, err
	}
	cur, err := LoadServer(st)
	if err != nil {
		return false, err
	}
	if Version(cur) != version {
		return false, ErrConflict
	}
	after, err := EditServer(cur, edits)
	if err != nil {
		return false, err
	}
	return Version(after) != version, nil
}
