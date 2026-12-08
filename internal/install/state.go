// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"
)

// State is what the installer remembers between operations, in
// /var/lib/fngx/install.json.
type State struct {
	Installed bool `json:"installed"`
	Enabled   bool `json:"enabled"`
	// SitesRegistered: the sites that existed at the first installation got
	// proxy mode (M-5). Done once, so later domains are not caught by it.
	SitesRegistered bool `json:"sites_registered,omitempty"`
	// ApacheOriginal are the Tweak Settings values before the plugin first
	// moved Apache; disable and uninstall restore them (I-6, I-7).
	ApacheOriginal *ApachePorts `json:"apache_original,omitempty"`
	// ApacheInternal are the values while nginx is enabled.
	ApacheInternal *ApachePorts `json:"apache_internal,omitempty"`
	// ApacheRestartPending: the mod_remoteip file was written or removed
	// and Apache has not been restarted since. Recorded before the file
	// changes, so a run killed in between still restarts Apache when it
	// is run again (M-6).
	ApacheRestartPending bool `json:"apache_restart_pending,omitempty"`
	// NginxSHA256 is the nginx binary nginx was last started with, so an
	// upgrade knows when to restart it.
	NginxSHA256 string `json:"nginx_sha256,omitempty"`
	// Moved are Cpnginx leftovers moved aside by -clean-cpnginx: original
	// path to the path they were moved to.
	Moved map[string]string `json:"moved,omitempty"`
	// DisabledUnits were disabled by -clean-cpnginx.
	DisabledUnits []string `json:"disabled_units,omitempty"`
	// Dirs are the settings and configuration directories install used,
	// the only ones besides the fixed paths that uninstall removes.
	Dirs []string `json:"dirs,omitempty"`
	// NginxUserCreated: install created the account of nginx's workers
	// (render.NginxUser), which uninstall removes (M-6).
	NginxUserCreated bool `json:"nginx_user_created,omitempty"`
	// Templates is the custom templates directory (T-3) the hook units
	// pass to drain and reconcile.
	Templates string `json:"templates,omitempty"`
	// NoTemplates: install was given "-templates none", so a later
	// install does not set up the default directory again.
	NoTemplates bool      `json:"no_templates,omitempty"`
	Changed     time.Time `json:"changed"`
}

func loadState(sys System, p Paths) (State, bool, error) {
	data, err := sys.ReadFile(p.stateFile())
	if isNotExist(err) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}, false, fmt.Errorf("%s: %w", p.stateFile(), err)
	}
	return s, true, nil
}

func saveState(sys System, p Paths, s State, now time.Time) error {
	s.Changed = now.UTC()
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return sys.WriteFile(p.stateFile(), append(data, '\n'), 0o600)
}

// undoFunc reverses a step.
type undoFunc func(ctx context.Context) error

// txn runs the steps of one operation, journals them and undoes the done
// ones in reverse order when a later step fails.
type txn struct {
	op    string
	log   *slog.Logger
	out   io.Writer
	undos []namedUndo
	// keepState stops the rollback from putting back an older installer
	// state: set when an undo failed (the server is then in between, and
	// the state must keep Apache's original ports) or when a step already
	// wrote the state the server is left in.
	keepState bool
}

type namedUndo struct {
	name string
	fn   undoFunc
	// skip, when set and true at rollback, leaves the undo out.
	skip func() bool
}

// onRollback adds an undo without a step: it runs after the undos of the
// steps that follow, unless skip says it has nothing to do. A step that
// must act once later steps are undone, such as registering again the
// files those undos put back, reserves its place this way.
func (t *txn) onRollback(name string, fn undoFunc, skip func() bool) {
	t.undos = append(t.undos, namedUndo{name: name, fn: fn, skip: skip})
}

// step runs do. A nil undo means the step changed nothing (already in the
// wanted state) and there is nothing to reverse. A step that fails after a
// partial change returns its error together with an undo, which the
// rollback runs first.
func (t *txn) step(ctx context.Context, name string, do func(ctx context.Context) (undoFunc, error)) error {
	fmt.Fprintf(t.out, "==> %s\n", name)
	undo, err := do(ctx)
	if err != nil {
		if undo != nil {
			t.undos = append(t.undos, namedUndo{name: name, fn: undo})
		}
		t.log.Error("step failed", "op", t.op, "step", name, "error", err.Error())
		fmt.Fprintf(t.out, "    failed: %v\n", err)
		return fmt.Errorf("%s: %w", name, err)
	}
	if undo == nil {
		t.log.Info("step unchanged", "op", t.op, "step", name)
		fmt.Fprintf(t.out, "    already done\n")
		return nil
	}
	t.log.Info("step done", "op", t.op, "step", name)
	t.undos = append(t.undos, namedUndo{name: name, fn: undo})
	return nil
}

// rollback undoes the done steps in reverse order. It runs even when ctx
// is canceled, since stopping halfway would leave the server in between.
func (t *txn) rollback(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	var errs []error
	for i := len(t.undos) - 1; i >= 0; i-- {
		u := t.undos[i]
		if u.skip != nil && u.skip() {
			continue
		}
		fmt.Fprintf(t.out, "<== undo: %s\n", u.name)
		if err := u.fn(ctx); err != nil {
			t.keepState = true
			t.log.Error("undo failed", "op", t.op, "step", u.name, "error", err.Error())
			fmt.Fprintf(t.out, "    undo failed: %v\n", err)
			errs = append(errs, fmt.Errorf("undo %s: %w", u.name, err))
			continue
		}
		t.log.Info("undo done", "op", t.op, "step", u.name)
	}
	t.undos = nil
	if len(errs) > 0 {
		return fmt.Errorf("rollback incomplete: %w", errors.Join(errs...))
	}
	return nil
}

// ReadState reads the installer state; ok is false when the plugin was
// never installed (no state file).
func ReadState(sys System, p Paths) (st State, ok bool, err error) {
	return loadState(sys, p)
}
