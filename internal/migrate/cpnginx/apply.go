// SPDX-License-Identifier: GPL-3.0-or-later

package cpnginx

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/product"
)

// Apply writes the plan: the server layer, the layer of every mapped
// domain, the users' php.ini lists and the admin rules. The migration is
// the source of truth for the domains it maps: an existing domain layer
// is replaced. A user's php.ini list is merged into the user's layer,
// which keeps its other settings. The caller holds the settings lock.
func Apply(p *Plan, st *store.Store, rules *adminrules.Store) error {
	if err := st.SaveServer(p.Server); err != nil {
		return fmt.Errorf("server settings: %w", err)
	}
	var errs []error
	doms := make([]model.Domain, 0, len(p.Domains))
	for d := range p.Domains {
		doms = append(doms, d)
	}
	slices.Sort(doms)
	for _, d := range doms {
		if err := st.SaveDomain(d, p.Domains[d]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", d, err))
		}
	}
	users := make([]model.User, 0, len(p.UserAdminINI))
	for u := range p.UserAdminINI {
		users = append(users, u)
	}
	slices.Sort(users)
	for _, u := range users {
		if err := saveUserINI(st, u, p.UserAdminINI[u]); err != nil {
			errs = append(errs, fmt.Errorf("user %s: %w", u, err))
		}
	}
	for d, r := range p.Rules {
		if err := rules.Save(d, r); err != nil {
			errs = append(errs, fmt.Errorf("%s rules: %w", d, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("%w (some settings were written; the previous ones are in the backup archive)", err)
	}
	return nil
}

// saveUserINI merges list into the admin php.ini list of u's layer and
// keeps the rest of the layer.
func saveUserINI(st *store.Store, u model.User, list []model.INIEntry) error {
	cur, err := st.LoadUser(u)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var old []model.INIEntry
	if cur.AdminINI != nil {
		old = *cur.AdminINI
	}
	merged := mergeINI(old, list)
	cur.AdminINI = &merged
	return st.SaveUser(u, cur)
}

// maxBackup bounds the plugin's own files copied into the backup.
const maxBackup = 1 << 30

// maxBackupTries bounds the archive names tried within one second.
const maxBackupTries = 100

// Backup writes the Cpnginx files read into d, and the plugin's current
// settings in dirs, into a gzip'ed tar file in dir, readable by root only,
// and returns its path (I-10). The Cpnginx files are the bytes Read
// checked, not opened again. Symbolic links in dirs are not followed.
func Backup(d *Data, dirs []string, dir string, now time.Time) (string, error) {
	// Two runs within one second get the same time: the second archive
	// gets a number, so a repeated run does not fail on the first one's.
	base := filepath.Join(dir, product.Name+"-cpnginx-backup-"+now.UTC().Format("20060102T150405Z"))
	var (
		name string
		f    *os.File
		err  error
	)
	for i := 1; i <= maxBackupTries; i++ {
		name = base + ".tar.gz"
		if i > 1 {
			name = fmt.Sprintf("%s-%d.tar.gz", base, i)
		}
		f, err = os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // name built from the backup directory
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(name)
		}
	}()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	paths := make([]string, 0, len(d.Files))
	for p := range d.Files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		hdr := &tar.Header{Name: path.Clean(p), Mode: 0o600, Size: int64(len(d.Files[p])), ModTime: now, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return "", err
		}
		if _, err := tw.Write(d.Files[p]); err != nil {
			return "", err
		}
	}
	var total int64
	for _, root := range dirs {
		err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) && p == root {
				return nil
			}
			if err != nil {
				return err
			}
			if !e.Type().IsRegular() || filepath.Base(p) == ".lock" {
				return nil
			}
			fi, err := e.Info()
			if err != nil {
				return err
			}
			if total += fi.Size(); total > maxBackup {
				return fmt.Errorf("the plugin's settings are larger than %d bytes", maxBackup)
			}
			return addFile(tw, p, fi)
		})
		if err != nil {
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	ok = true
	return name, nil
}

func addFile(tw *tar.Writer, p string, fi fs.FileInfo) error {
	in, err := os.Open(p) //nolint:gosec // inside the plugin's own directories
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	hdr, err := tar.FileInfoHeader(fi, "")
	if err != nil {
		return err
	}
	hdr.Name = strings.TrimPrefix(filepath.ToSlash(p), "/")
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.CopyN(tw, in, fi.Size())
	return err
}
