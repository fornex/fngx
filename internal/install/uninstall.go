// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/product"
)

// Uninstall disables the plugin, saves its settings and generated
// configuration in an archive and removes what install created (I-7). It
// returns the path of the archive ("" when there was nothing to save).
//
// Removal is not undone on failure: it starts only after the sites are back
// on Apache. The cPanel hooks go first, so nothing changes the files while
// the archive is written; the rest is removed after the archive. Each
// removal is repeatable, so running uninstall again finishes it. The operation journal and the
// archive stay; so do the build tools that build/nginx installed.
func (in *Installer) Uninstall(ctx context.Context) (string, error) {
	unlock, err := in.lock(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()
	st, found, err := loadState(in.sys, in.p)
	if err != nil {
		return "", err
	}
	if found && st.Installed {
		if err := in.disable(ctx); err != nil {
			return "", fmt.Errorf("disable: %w; nothing was removed", err)
		}
		if st, _, err = loadState(in.sys, in.p); err != nil {
			return "", err
		}
	}
	if err := in.checkApacheBack(ctx, st); err != nil {
		return "", fmt.Errorf("%w; nothing was removed", err)
	}
	// rebuild takes the settings lock; holding it keeps a rebuild from
	// writing into the directories while they are saved and removed.
	// The settings directory install used, not the one on this command line.
	settings := in.p.Settings
	if len(st.Dirs) > 0 {
		settings = st.Dirs[0]
	}
	if settings != "" {
		unlockSettings, err := in.sys.Lock(ctx, path.Join(settings, ".lock"))
		if err != nil {
			return "", fmt.Errorf("settings lock: %w", err)
		}
		defer func() { _ = unlockSettings() }()
	}
	t := in.newTxn("uninstall")
	t.log.Info("operation start", "op", t.op)
	var errs []error
	remove := func(name string, fn func(ctx context.Context) (bool, error)) {
		if err := t.step(ctx, name, func(ctx context.Context) (undoFunc, error) {
			changed, err := fn(ctx)
			if err != nil || !changed {
				return nil, err
			}
			return noUndo, nil
		}); err != nil {
			errs = append(errs, err)
		}
	}
	// The hooks go first: no event is queued and no drain or reconcile
	// runs while the state directory, which holds the queue, is saved and
	// removed.
	in.removeHooks(remove)
	// nginx was stopped by disable above.
	in.removeDomLog(remove)
	in.removeWHM(remove)
	in.removeCPanel(remove)
	archive := ""
	if err := t.step(ctx, "save settings and configuration", func(context.Context) (undoFunc, error) {
		var err error
		archive, err = in.backup(st)
		if err != nil || archive == "" {
			return nil, err
		}
		fmt.Fprintf(in.cfg.Out, "    saved to %s\n", archive)
		return noUndo, nil
	}); err != nil {
		return "", fmt.Errorf("%w; run uninstall again", errors.Join(append(errs, err)...))
	}
	remove("remove nginx from chkservd", func(ctx context.Context) (bool, error) {
		return setMonitor(ctx, in.sys, in.p, monitorRemoved)
	})
	remove("remove "+UnitName, func(ctx context.Context) (bool, error) {
		changed := false
		if u, err := showUnit(ctx, in.sys, UnitName); err == nil && u.Load == "loaded" {
			if _, err := in.sys.Run(ctx, "systemctl", "disable", "--now", "--", UnitName); err != nil {
				return false, err
			}
			changed = true
		}
		if exists(in.sys, in.p.Unit) {
			if err := in.sys.Remove(in.p.Unit); err != nil {
				return changed, err
			}
			changed = true
		}
		if changed {
			if err := in.daemonReload(ctx); err != nil {
				return true, err
			}
		}
		reset, err := in.resetFailed(ctx, UnitName)
		return changed || reset, err
	})
	// disable removed these; this is for a state file that was lost.
	remove("remove the block of csfpost.sh", func(ctx context.Context) (bool, error) {
		undo, err := in.removeCSFPost(ctx)
		return undo != nil, err
	})
	remove("remove the firewall rule for Apache's internal ports", func(ctx context.Context) (bool, error) {
		return true, in.GuardRemove(ctx)
	})
	remove("remove the account of nginx's workers", func(ctx context.Context) (bool, error) {
		return in.removeNginxUser(ctx, st)
	})
	remove("stop the PHP-FPM masters", func(ctx context.Context) (bool, error) {
		return in.removePHPFPM(ctx)
	})
	// disable removed the mod_remoteip file; this is for a state file that
	// was lost. Apache is on its original ports by now (checkApacheBack).
	remove("remove "+in.p.RemoteIP, func(ctx context.Context) (bool, error) {
		if !exists(in.sys, in.p.RemoteIP) {
			return false, nil
		}
		if err := in.sys.Remove(in.p.RemoteIP); err != nil {
			return false, err
		}
		_, err := in.sys.Run(ctx, in.p.RestartHTTPD)
		return true, err
	})
	for _, p := range append([]string{in.p.TmpFiles, in.p.RunDir, in.p.Cache, in.p.Opt, in.p.ModSecLogrotate}, in.ownDirs(st)...) {
		remove("remove "+p, func(context.Context) (bool, error) {
			if !exists(in.sys, p) {
				return false, nil
			}
			return true, in.sys.RemoveAll(p)
		})
	}
	if err := errors.Join(errs...); err != nil {
		t.log.Error("operation failed", "op", t.op, "error", err.Error())
		return archive, fmt.Errorf("%w; run uninstall again to finish", err)
	}
	t.log.Info("operation done", "op", t.op, "backup", archive)
	return archive, nil
}

// backup writes the settings, the generated configuration and the
// installer state (with moved Cpnginx leftovers) into a gzip'ed tar file
// readable by root only.
func (in *Installer) backup(st State) (string, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	n := 0
	for _, dir := range in.ownDirs(st) {
		if !exists(in.sys, dir) {
			continue
		}
		fsys := in.sys.DirFS(dir)
		prefix := strings.TrimPrefix(dir, "/")
		err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if path.Base(name) == ".lock" || strings.HasSuffix(name, ".lock") {
				return nil
			}
			info, err := fs.Lstat(fsys, name)
			if err != nil {
				return err
			}
			link := ""
			if info.Mode()&fs.ModeSymlink != 0 {
				if link, err = fs.ReadLink(fsys, name); err != nil {
					return err
				}
			}
			hdr, err := tar.FileInfoHeader(info, link)
			if err != nil {
				return err
			}
			hdr.Name = path.Join(prefix, name)
			if d.IsDir() {
				hdr.Name += "/"
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				data, err := fs.ReadFile(fsys, name)
				if err != nil {
					return err
				}
				if _, err := tw.Write(data); err != nil {
					return err
				}
			}
			n++
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("backup of %s: %w", dir, err)
		}
	}
	if n == 0 {
		return "", nil
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	name := path.Join(in.p.Backups, product.Name+"-backup-"+in.cfg.Now().UTC().Format("20060102T150405Z")+".tar.gz")
	if err := in.sys.WriteFile(name, buf.Bytes(), 0o600); err != nil {
		return "", err
	}
	return name, nil
}

// ownDirs are the directories with the plugin's settings, configuration
// and state: /etc/fngx, /var/lib/fngx and the settings and configuration
// directories install recorded, when they are elsewhere. Paths given on the
// uninstall command line are not used: a mistyped flag must not name a
// directory to delete.
func (in *Installer) ownDirs(st State) []string {
	dirs := []string{in.p.Etc}
	for _, d := range st.Dirs {
		if checkOwnDir(d) == nil && !within(d, dirs...) {
			dirs = append(dirs, d)
		}
	}
	return append(dirs, in.p.State)
}

// checkOwnDir accepts a directory for the plugin's settings or
// configuration only if one of its path elements is the product name or
// starts with it and a dash (/etc/fngx/settings, /srv/fngx-settings), so
// that neither a system directory such as /etc or /run nor a directory of
// another program (an account's /home/fngxshop) can become one.
func checkOwnDir(d string) error {
	d = path.Clean(d)
	if !path.IsAbs(d) {
		return fmt.Errorf("%s is not an absolute path", d)
	}
	for _, e := range strings.Split(d, "/") {
		if e == product.Name || strings.HasPrefix(e, product.Name+"-") {
			return nil
		}
	}
	return fmt.Errorf("%s: the directory of the plugin's settings or configuration must have %q or %q in its path", d, product.Name, product.Name+"-...")
}

// within reports whether p is one of dirs or inside one of them.
func within(p string, dirs ...string) bool {
	p = path.Clean(p)
	for _, d := range dirs {
		d = path.Clean(d)
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// checkApacheBack refuses to remove the plugin while Apache is not where
// it was before: removing nginx would leave the sites on no port at all.
// Without a recorded original, the cPanel defaults 80 and 443 are
// expected.
func (in *Installer) checkApacheBack(ctx context.Context, st State) error {
	cur, err := getApachePorts(ctx, in.sys, in.p)
	if err != nil {
		return err
	}
	if st.ApacheOriginal != nil {
		if cur != *st.ApacheOriginal {
			return fmt.Errorf("apache is set to %s and %s, not to its original %s and %s; run \"%s disable\" first", cur.HTTP, cur.HTTPS, st.ApacheOriginal.HTTP, st.ApacheOriginal.HTTPS, product.Name)
		}
		return nil
	}
	h, s, err := cur.ports()
	if err != nil {
		return err
	}
	if h != 80 || s != 443 {
		return fmt.Errorf("apache is set to %s and %s and the original ports are not known (no installer state); set them back to 80 and 443 in WHM > Tweak Settings first", cur.HTTP, cur.HTTPS)
	}
	return nil
}

// removePHPFPM stops and disables the plugin's PHP-FPM masters (PHP-2) and
// removes their template unit and logrotate file. The instances are the
// versions set up under PHPRoot and, for a run after /etc/fngx is gone,
// the instances systemd still has enabled. Every instance is tried; the
// unit is removed only when all of them stopped, so that a run of
// uninstall again finds the rest. The configuration goes with /etc/fngx;
// systemd removes the sockets when a master stops (RuntimeDirectory).
func (in *Installer) removePHPFPM(ctx context.Context) (bool, error) {
	confs, err := in.sys.Glob(path.Join(in.p.PHPRoot, "*", "php-fpm.conf"))
	if err != nil {
		return false, err
	}
	wants, err := in.sys.Glob(path.Join(path.Dir(in.p.PHPUnit), "*.wants", strings.TrimSuffix(phpfpm.UnitTemplate, "@.service")+"@*.service"))
	if err != nil {
		return false, err
	}
	units := map[string]bool{}
	for _, c := range confs {
		if v, err := phpfpm.ParseVersion(model.PHPVersion(path.Base(path.Dir(c)))); err == nil {
			units[phpfpm.Unit(v)] = true
		}
	}
	for _, w := range wants {
		inst := strings.TrimSuffix(strings.TrimPrefix(path.Base(w), strings.TrimSuffix(phpfpm.UnitTemplate, ".service")), ".service")
		if v, err := phpfpm.ParseVersion(model.PHPVersion(inst)); err == nil {
			units[phpfpm.Unit(v)] = true
		}
	}
	names := make([]string, 0, len(units))
	for u := range units {
		names = append(names, u)
	}
	sort.Strings(names)
	changed := false
	var errs []error
	for _, u := range names {
		if _, err := in.sys.Run(ctx, "systemctl", "disable", "--now", "--", u); err != nil {
			errs = append(errs, err)
			continue
		}
		changed = true
	}
	if len(errs) > 0 {
		return changed, errors.Join(errs...)
	}
	for _, f := range []string{in.p.PHPUnit, in.p.PHPLogrotate} {
		if exists(in.sys, f) {
			if err := in.sys.Remove(f); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	if changed {
		return true, in.daemonReload(ctx)
	}
	return false, nil
}

// resetFailed clears the "failed" state systemd keeps for a unit after it
// is stopped and even after its file is removed: without it, "systemctl
// --failed" lists the removed units of the plugin until the next boot.
// A unit that is not failed is left alone, so the call is repeatable.
// It is only cosmetic: a unit whose state cannot be read is skipped,
// with a warning, rather than failing the removal.
func (in *Installer) resetFailed(ctx context.Context, names ...string) (bool, error) {
	changed := false
	var errs []error
	for _, name := range names {
		u, err := showUnit(ctx, in.sys, name)
		if err != nil {
			fmt.Fprintf(in.cfg.Out, "    warning: %s: %v\n", name, err)
			continue
		}
		if u.Active != "failed" {
			continue
		}
		if _, err := in.sys.Run(ctx, "systemctl", "reset-failed", "--", name); err != nil {
			errs = append(errs, err)
			continue
		}
		changed = true
	}
	return changed, errors.Join(errs...)
}
