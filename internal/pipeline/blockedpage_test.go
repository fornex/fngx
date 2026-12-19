// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type fakeInfo struct {
	mode fs.FileMode
	uid  uint32
}

func (f fakeInfo) Name() string       { return "" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid} }

// TestCheckPagePath: only a world-readable regular file that nobody but
// root can change is accepted as the page of blocked domains (decision 94).
func TestCheckPagePath(t *testing.T) {
	const page = "/srv/fngx/blocked.html"
	dir := fakeInfo{mode: fs.ModeDir | 0o755}
	good := map[string]fakeInfo{"/": dir, "/srv": dir, "/srv/fngx": dir, page: {mode: 0o644}}
	for name, c := range map[string]struct {
		change  map[string]fakeInfo
		wantErr string // empty: accepted
	}{
		"root owns everything": {},
		"least modes":          {change: map[string]fakeInfo{"/srv/fngx": {mode: fs.ModeDir | 0o711}, page: {mode: 0o444}}},
		"sticky directory":     {change: map[string]fakeInfo{"/srv": {mode: fs.ModeDir | fs.ModeSticky | 0o777}}, wantErr: "/srv: writable by group or others"},
		"missing":              {change: map[string]fakeInfo{page: {}}, wantErr: "no such file"},
		"file link":            {change: map[string]fakeInfo{page: {mode: fs.ModeSymlink | 0o777}}, wantErr: "not a regular file"},
		"directory link":       {change: map[string]fakeInfo{"/srv": {mode: fs.ModeSymlink | 0o777}}, wantErr: "/srv: not a directory"},
		"file group-writable":  {change: map[string]fakeInfo{page: {mode: 0o664}}, wantErr: "writable by group or others"},
		"file sticky":          {change: map[string]fakeInfo{page: {mode: fs.ModeSticky | 0o646}}, wantErr: "writable by group or others"},
		"directory writable":   {change: map[string]fakeInfo{"/srv/fngx": {mode: fs.ModeDir | 0o757}}, wantErr: "writable by group or others"},
		"file not readable":    {change: map[string]fakeInfo{page: {mode: 0o640}}, wantErr: "not readable by others"},
		"directory closed":     {change: map[string]fakeInfo{"/srv": {mode: fs.ModeDir | 0o750}}, wantErr: "/srv: not searchable by others"},
		"file of a user":       {change: map[string]fakeInfo{page: {mode: 0o644, uid: 1000}}, wantErr: "owned by uid 1000"},
		"directory of a user":  {change: map[string]fakeInfo{"/srv/fngx": {mode: fs.ModeDir | 0o755, uid: 1000}}, wantErr: "/srv/fngx: owned by uid 1000"},
	} {
		t.Run(name, func(t *testing.T) {
			infos := map[string]fakeInfo{}
			for k, v := range good {
				infos[k] = v
			}
			for k, v := range c.change {
				infos[k] = v
			}
			setLstat(t, func(n string) (fs.FileInfo, error) {
				if fi := infos[n]; fi.mode != 0 {
					return fi, nil
				}
				return nil, &fs.PathError{Op: "lstat", Path: n, Err: syscall.ENOENT}
			})
			err := checkPagePath(page)
			switch {
			case c.wantErr == "" && err != nil:
				t.Errorf("refused: %v", err)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Errorf("got %v, want an error with %q", err, c.wantErr)
			}
		})
	}
}

// TestCheckPageText: the page is UTF-8 without NUL and at most 64 KiB, as
// nginx sends it with charset utf-8 to every blocked request.
func TestCheckPageText(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]struct {
		text string
		ok   bool
	}{
		"html":      {"<!doctype html><title>Заблокирован</title>\n", true},
		"largest":   {strings.Repeat("a", maxBlockedPage), true},
		"too large": {strings.Repeat("a", maxBlockedPage+1), false},
		"not UTF-8": {"<p>\xcf\xf0\xe8\xe2\xe5\xf2</p>", false},
		"NUL":       {"<p>a\x00b</p>", false},
		"empty":     {"", true},
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".html")
		if err := os.WriteFile(p, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkPageText(p); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok %v", name, err, c.ok)
		}
	}
	if err := checkPageText(filepath.Join(dir, "missing.html")); err == nil {
		t.Error("missing file accepted")
	}
	// A FIFO put in place of the file after checkPagePath would read as
	// an empty page.
	fifo := filepath.Join(dir, "fifo.html")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkPageText(fifo); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("FIFO: %v, want not a regular file", err)
	}
}
