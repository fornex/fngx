// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"syscall"

	"github.com/fornex/fngx/internal/cpanelui/plugin"
)

// cpanelFiles returns the files of the client's section in cPanel
// (docs/cpanel.md): the admin module and the UAPI module of the root path
// (A-7), the page and its styles in Jupiter, and install.json with the
// icon for install_plugin.
func (in *Installer) cpanelFiles() ([]plugin.File, error) {
	root, err := plugin.Files(plugin.Config{Program: in.p.Program})
	if err != nil {
		return nil, err
	}
	page, err := plugin.PageFiles(plugin.PageConfig{Registration: in.p.CPanelPlugin})
	if err != nil {
		return nil, err
	}
	return append(root, page...), nil
}

// cpanelMarker is the file that records a successful install_plugin.
func (in *Installer) cpanelMarker() string {
	return path.Join(in.p.CPanelPlugin, plugin.RegisteredMarker)
}

// cpanelSteps writes the files of the client's section and registers it
// with install_plugin (U-8, U-10: the item becomes the Feature Manager
// feature "fngx"). install_plugin runs again only when a file changed or
// the last run did not finish.
func (in *Installer) cpanelSteps(ctx context.Context, t *txn) error {
	files, err := in.cpanelFiles()
	if err != nil {
		return err
	}
	changed := false
	for _, f := range files {
		if err := t.step(ctx, "write "+f.Path, func(ctx context.Context) (undoFunc, error) {
			undo, err := in.writeFile(ctx, f.Path, f.Data, fs.FileMode(f.Mode), nil)
			if undo != nil {
				changed = true
			}
			return undo, err
		}); err != nil {
			return err
		}
	}
	return t.step(ctx, "register the cPanel section", func(ctx context.Context) (undoFunc, error) {
		registered := exists(in.sys, in.cpanelMarker())
		if registered && !changed {
			return nil, nil
		}
		if registered {
			// An earlier install registered the section; the item keeps
			// its id, page and icon, so the registration stays on undo.
			if _, err := in.sys.Run(ctx, in.p.InstallPlugin, in.p.CPanelPlugin, "--theme="+plugin.Theme); err != nil {
				return nil, err
			}
			return noUndo, nil
		}
		// The marker goes first: install_plugin may register the item and
		// still fail, and a later uninstall must then unregister it.
		if err := in.sys.WriteFile(in.cpanelMarker(), nil, 0o600); err != nil {
			return nil, err
		}
		undo := func(ctx context.Context) error {
			_, err := in.sys.Run(ctx, in.p.UninstallPlugin, in.p.CPanelPlugin, "--theme="+plugin.Theme)
			if err == nil {
				err = in.sys.Remove(in.cpanelMarker())
			}
			return err
		}
		if _, err := in.sys.Run(ctx, in.p.InstallPlugin, in.p.CPanelPlugin, "--theme="+plugin.Theme); err != nil {
			if uerr := undo(ctx); uerr != nil {
				return nil, errors.Join(err, fmt.Errorf("undo: %w", uerr))
			}
			return nil, err
		}
		return undo, nil
	})
}

// removeCPanel is the uninstall part of the client's section: the
// registration first, so cPanel no longer links to the page, then the
// files.
func (in *Installer) removeCPanel(remove func(string, func(context.Context) (bool, error))) {
	unregistered := true
	remove("unregister the cPanel section", func(ctx context.Context) (bool, error) {
		if !exists(in.sys, in.cpanelMarker()) {
			return false, nil
		}
		if _, err := in.sys.Run(ctx, in.p.UninstallPlugin, in.p.CPanelPlugin, "--theme="+plugin.Theme); err != nil {
			unregistered = false
			return false, err
		}
		return true, in.sys.Remove(in.cpanelMarker())
	})
	remove("remove the files of the cPanel section", func(context.Context) (bool, error) {
		if !unregistered {
			return false, fmt.Errorf("kept the files of the cPanel section: it is still registered")
		}
		files, err := in.cpanelFiles()
		if err != nil {
			return false, err
		}
		changed := false
		for _, f := range files {
			if exists(in.sys, f.Path) {
				if err := in.sys.Remove(f.Path); err != nil {
					return changed, err
				}
				changed = true
			}
		}
		// The directories of the page, the admin module and the
		// registration are the plugin's own; one that holds files of
		// someone else is kept.
		for _, d := range []string{path.Dir(plugin.PagePath(plugin.ScriptName)), path.Dir(plugin.AdminModulePath()), in.p.CPanelPlugin} {
			if exists(in.sys, d) {
				if err := in.sys.Remove(d); errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
					fmt.Fprintf(in.cfg.Out, "    kept %s: it is not empty\n", d)
					continue
				} else if err != nil {
					return changed, err
				}
				changed = true
			}
		}
		return changed, nil
	})
}
