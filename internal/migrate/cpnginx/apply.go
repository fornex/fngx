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
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/product"
)

// Apply writes the plan: the server layer, the layer of every mapped
// domain and the admin rules. The migration is the source of truth for
// the domains it maps: an existing domain layer is replaced. The caller
// holds the settings lock.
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
	for d, r := range p.Rules {
		if err := rules.Save(d, r); err != nil {
			errs = append(errs, fmt.Errorf("%s rules: %w", d, err))
		}
	}
	return errors.Join(errs...)
}

// backupPatterns are the Cpnginx data files the backup keeps (I-10). The
// custom templates are the server owner's data, copied as bytes without
// being interpreted.
var backupPatterns = []string{
	dataDir + "/*.json",
	domainsDir + "/*.json",
	"etc/cpnginx/templates/custom/*",
	clientGlob,
	vhostHTTP + "/*.rewrite", vhostHTTP + "/*.include",
	vhostHTTPS + "/*.rewrite", vhostHTTPS + "/*.include",
}

// Backup copies the Cpnginx settings from fsys into a gzip'ed tar file in
// dir, readable by root only, and returns its path. Only regular files are
// copied.
func Backup(fsys fs.FS, dir string, now time.Time) (string, error) {
	name := filepath.Join(dir, product.Name+"-cpnginx-backup-"+now.UTC().Format("20060102T150405Z")+".tar.gz")
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // name built from the backup directory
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
	for _, pat := range backupPatterns {
		files, _ := fs.Glob(fsys, pat)
		for _, p := range files {
			if err := addFile(tw, fsys, p); err != nil {
				return "", err
			}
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

func addFile(tw *tar.Writer, fsys fs.FS, p string) error {
	fi, err := fs.Lstat(fsys, p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	in, err := fsys.Open(p)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	hdr, err := tar.FileInfoHeader(fi, "")
	if err != nil {
		return err
	}
	hdr.Name = path.Clean(p)
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.CopyN(tw, in, fi.Size())
	return err
}
