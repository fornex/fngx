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
	root, err := plugin.Files(plugin.Config{Program: in.p.Program, Registered: plugin.DynamicUIPath()})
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
// feature "fngx"). install_plugin runs again only when a file changed, the
// last run did not finish, or cPanel's record of the item is gone (a
// manual uninstall_plugin): the marker alone does not prove the section is
// registered.
func (in *Installer) cpanelSteps(ctx context.Context, t *txn) error {
	files, err := in.cpanelFiles()
	if err != nil {
		return err
	}
	// An upgrade that registers the changed files again and then fails
	// puts the old files back; this registers them again too, so cPanel
	// keeps the item of the version left installed. It runs after the
	// undos of the writes below. It needs the old install.json; without
	// one (removed by hand) the new registration stays.
	hadInstallJSON := exists(in.sys, path.Join(in.p.CPanelPlugin, "install.json"))
	reregistered := false
	t.onRollback("register the cPanel section again", func(ctx context.Context) error {
		_, err := in.sys.Run(ctx, in.p.InstallPlugin, in.p.CPanelPlugin, "--theme="+plugin.Theme)
		return err
	}, func() bool { return !reregistered })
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
		if registered && !changed && exists(in.sys, plugin.DynamicUIPath()) {
			return nil, nil
		}
		if registered {
			// An earlier install registered the section; the item keeps
			// its id, page and icon. On undo the old files are registered
			// again (above).
			reregistered = hadInstallJSON
			if _, err := in.sys.Run(ctx, in.p.InstallPlugin, in.p.CPanelPlugin, "--theme="+plugin.Theme); err != nil {
				return nil, err
			}
			// Without the record the new modules refuse every request,
			// which keeps the section closed; undoing the writes would
			// bring back modules that do not check it.
			if err := in.checkCPanelRecord(); err != nil {
				fmt.Fprintf(in.cfg.Out, "    warning: %v\n", err)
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
		_, err := in.sys.Run(ctx, in.p.InstallPlugin, in.p.CPanelPlugin, "--theme="+plugin.Theme)
		if err == nil {
			err = in.checkCPanelRecord()
		}
		if err != nil {
			if uerr := undo(ctx); uerr != nil {
				return nil, errors.Join(err, fmt.Errorf("undo: %w", uerr))
			}
			return nil, err
		}
		return undo, nil
	})
}

// checkCPanelRecord checks that install_plugin left cPanel's record of the
// item. The admin module refuses every request without it, so a first
// install on a cPanel that keeps it elsewhere fails here rather than
// leave a section closed for every client.
func (in *Installer) checkCPanelRecord() error {
	if !exists(in.sys, plugin.DynamicUIPath()) {
		return fmt.Errorf("install_plugin did not write %s; the cPanel section would refuse every request", plugin.DynamicUIPath())
	}
	return nil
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
