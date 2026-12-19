// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unicode/utf8"
)

// maxBlockedPage bounds the page of blocked domains (decision 94): nginx
// sends it with every request to a blocked domain, a flood included.
const maxBlockedPage = 64 << 10

// lstat reads the file information for checkPagePath. Tests replace it
// (export_test.go): their files are not root's.
var lstat = os.Lstat

// checkBlockedPage checks the admin's page of blocked domains, which the
// nginx workers read themselves (N-6, docs/domain-state.md).
func checkBlockedPage(p string) error {
	if err := checkPagePath(p); err != nil {
		return err
	}
	return checkPageText(p)
}

// checkPagePath accepts a regular file that only root can change and
// anyone can read, the page being public: the file and every directory
// above it are owned by root, and none is a symbolic link or writable by
// group or others. A sticky directory such as /tmp is refused too: once
// the file is gone there, anyone can put a link to another account's file
// in its place, and nginx would serve it until the next rebuild. The file
// is readable and the directories searchable by others, since the workers
// run as an unprivileged user.
func checkPagePath(p string) error {
	for name := p; ; name = filepath.Dir(name) {
		fi, err := lstat(name)
		if err != nil {
			return err
		}
		m, file := fi.Mode(), name == p
		switch {
		case file && !m.IsRegular():
			return fmt.Errorf("%s: not a regular file", name)
		case !file && !m.IsDir():
			return fmt.Errorf("%s: not a directory", name)
		case m.Perm()&0o022 != 0:
			return fmt.Errorf("%s: writable by group or others (mode %v)", name, m.Perm())
		case file && m.Perm()&0o004 == 0:
			return fmt.Errorf("%s: not readable by others, so nginx cannot read it (mode %v)", name, m.Perm())
		case !file && m.Perm()&0o001 == 0:
			return fmt.Errorf("%s: not searchable by others, so nginx cannot read the page (mode %v)", name, m.Perm())
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			return fmt.Errorf("%s: owned by uid %d, not by root", name, st.Uid)
		}
		if name == "/" {
			return nil
		}
	}
}

// checkPageText accepts UTF-8 text without NUL of at most maxBlockedPage
// bytes: nginx sends the page as "text/html; charset=utf-8".
func checkPageText(p string) error {
	// O_NOFOLLOW refuses a link put in place of the file after
	// checkPagePath; O_NONBLOCK does not wait on a FIFO put there, which
	// the check of the opened file then refuses.
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the admin's path from the server settings
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", p)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBlockedPage+1))
	if err != nil {
		return err
	}
	if len(data) > maxBlockedPage {
		return fmt.Errorf("%s: larger than %d bytes", p, maxBlockedPage)
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return fmt.Errorf("%s: must be UTF-8 text without NUL bytes", p)
	}
	return nil
}
