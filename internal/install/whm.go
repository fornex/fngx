// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"syscall"

	"github.com/fornex/fngx/internal/whm"
	"github.com/fornex/fngx/internal/whm/plugin"
)

// whmFiles returns the files of the WHM plugin (docs/whm.md).
func (in *Installer) whmFiles() ([]plugin.File, error) {
	return plugin.Files(plugin.Config{
		Program: in.p.Program, AppConfig: in.p.WHMAppConfig,
		EnvLang: whm.EnvLang, EnvWrap: whm.EnvWrap, TitleHeader: whm.TitleHeader,
	})
}

// whmSteps writes the files of the WHM plugin and registers it with
// cPanel (U-1, U-2). register_appconfig copies the AppConfig file into
// /var/cpanel/apps and reloads cpsrvd itself (observed in cPanel 134).
// Running install again registers again only when a file changed or the
// registration is missing.
func (in *Installer) whmSteps(ctx context.Context, t *txn) error {
	files, err := in.whmFiles()
	if err != nil {
		return err
	}
	// As for the cPanel section: an upgrade that fails after registering
	// changed files registers the old ones again once they are back. That
	// needs the old AppConfig file; without one (removed by hand) the
	// rollback leaves the new registration rather than fail on it.
	hadAppConfig := exists(in.sys, in.p.WHMAppConfig)
	reregistered := false
	t.onRollback("register the WHM plugin again", func(ctx context.Context) error {
		_, err := in.sys.Run(ctx, in.p.RegisterAppConfig, in.p.WHMAppConfig)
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
	return t.step(ctx, "register the WHM plugin", func(ctx context.Context) (undoFunc, error) {
		registered := exists(in.sys, in.p.WHMRegistered)
		if registered && !changed {
			return nil, nil
		}
		reregistered = registered && hadAppConfig
		if _, err := in.sys.Run(ctx, in.p.RegisterAppConfig, in.p.WHMAppConfig); err != nil {
			return nil, err
		}
		if registered {
			// An earlier install registered it, with the same name, CGI
			// and icon; on undo the old files are registered again
			// (above).
			return noUndo, nil
		}
		return func(ctx context.Context) error {
			_, err := in.sys.Run(ctx, in.p.UnregisterAppConfig, plugin.Name)
			return err
		}, nil
	})
}

// removeWHM is the uninstall part of the WHM plugin: the registration
// first, so WHM no longer links to the files, then the files.
func (in *Installer) removeWHM(remove func(string, func(context.Context) (bool, error))) {
	unregistered := true
	remove("unregister the WHM plugin", func(ctx context.Context) (bool, error) {
		if !exists(in.sys, in.p.WHMRegistered) {
			return false, nil
		}
		if _, err := in.sys.Run(ctx, in.p.UnregisterAppConfig, plugin.Name); err != nil {
			unregistered = false
			return false, err
		}
		return true, nil
	})
	remove("remove the files of the WHM plugin", func(context.Context) (bool, error) {
		if !unregistered {
			return false, fmt.Errorf("kept the files of the WHM plugin: it is still registered")
		}
		files, err := in.whmFiles()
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
		// The directories of the CGI and of the template are the plugin's
		// own. One that holds files of someone else is kept.
		for _, d := range []string{path.Dir(plugin.CGIPath()), path.Dir(plugin.TemplatePath())} {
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
