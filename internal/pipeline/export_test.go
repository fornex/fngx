// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"io/fs"
	"syscall"
	"testing"
)

// PagesOwnedByRoot makes the check of blocked_page see the page and every
// directory above it as root's, and the directories with mode 0755, so
// that a test can use a page in its temporary directory: that directory
// belongs to the test's user and lies under /tmp, which everyone can
// write. File types, links and the page's own mode stay as they are.
func PagesOwnedByRoot(t testing.TB) {
	t.Helper()
	old := lstat
	lstat = func(name string) (fs.FileInfo, error) {
		fi, err := old(name)
		if err != nil {
			return nil, err
		}
		return rootOwned{fi}, nil
	}
	t.Cleanup(func() { lstat = old })
}

type rootOwned struct{ fs.FileInfo }

func (r rootOwned) Mode() fs.FileMode {
	m := r.FileInfo.Mode()
	if m.IsDir() {
		return m&^(fs.ModePerm|fs.ModeSticky) | 0o755
	}
	return m
}

func (rootOwned) Sys() any { return &syscall.Stat_t{} } // uid 0
