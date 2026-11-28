// SPDX-License-Identifier: GPL-3.0-or-later

package cache

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

func write(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// TestPurge_C8: only the named domain's entries go; its directory, other
// domains and anything a link points to stay.
func TestPurge_C8(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, filepath.Join(outside, "keep"))
	write(t, filepath.Join(root, "example.com", "a", "bc", "0123abc"))
	write(t, filepath.Join(root, "example.com", "d", "ef", "4567def"))
	write(t, filepath.Join(root, "example.com", "d", "ef", "89ab"))
	// A domain whose name extends the purged one must not be touched.
	write(t, filepath.Join(root, "example.com.au", "a", "bc", "other"))
	write(t, filepath.Join(root, "www.example.com", "a", "bc", "other"))
	if err := os.Symlink(outside, filepath.Join(root, "example.com", "link")); err != nil {
		t.Fatal(err)
	}

	res, err := Purge(root, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 4 || res.Missing { // three files and the link
		t.Errorf("result %+v", res)
	}
	entries, err := os.ReadDir(filepath.Join(root, "example.com"))
	if err != nil || len(entries) != 0 {
		t.Errorf("domain directory: %v entries, %v", len(entries), err)
	}
	for _, p := range []string{
		filepath.Join(outside, "keep"),
		filepath.Join(root, "example.com.au", "a", "bc", "other"),
		filepath.Join(root, "www.example.com", "a", "bc", "other"),
	} {
		if !exists(p) {
			t.Errorf("%s removed", p)
		}
	}

	// A second purge finds nothing.
	if res, err := Purge(root, "example.com"); err != nil || res.Files != 0 {
		t.Errorf("second purge: %+v %v", res, err)
	}
}

func TestPurgeMissing_C8(t *testing.T) {
	res, err := Purge(t.TempDir(), "never.example")
	if err != nil || !res.Missing || res.Files != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

// TestPurgeRefuses_N6: invalid names, a relative root and a domain
// directory replaced by a link are refused before anything is removed.
func TestPurgeRefuses_N6(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, filepath.Join(outside, "keep"))
	if err := os.Symlink(outside, filepath.Join(root, "linked.example")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "file.example"))
	for _, d := range []model.Domain{"", "..", ".", "../etc", "a/b.com", "EXAMPLE.COM", "example", "*.example.com", "linked.example", "file.example"} {
		if _, err := Purge(root, d); err == nil {
			t.Errorf("%q accepted", d)
		}
	}
	if _, err := Purge("relative/dir", "example.com"); err == nil {
		t.Error("relative root accepted")
	}
	if _, err := Purge(root+"/", "example.com"); err == nil {
		t.Error("unclean root accepted")
	}
	if _, err := Purge(filepath.Join(root, "absent"), "example.com"); err == nil {
		t.Error("missing root accepted")
	}
	if !exists(filepath.Join(outside, "keep")) {
		t.Error("file behind the link removed")
	}
	if _, err := Purge(root, "Example.com"); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("upper case: %v", err)
	}
}
