// SPDX-License-Identifier: GPL-3.0-or-later

package fsmove

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMoveMissingSource(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "b")
	write(t, dst, "kept")
	m, err := Move(filepath.Join(dir, "a"), dst)
	if err != nil || m != nil {
		t.Fatalf("Move = %v, %v; want nil, nil", m, err)
	}
	if got := read(t, dst); got != "kept" {
		t.Fatalf("dst = %q", got)
	}
	if err := m.Undo(); err != nil {
		t.Fatal(err)
	}
}

func TestMoveAsideAndUndo(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	write(t, src, "old")
	write(t, dst, "stale")
	m, err := Move(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if m.Aside == "" || !strings.HasPrefix(filepath.Base(m.Aside), ".b.replaced-") {
		t.Fatalf("aside = %q", m.Aside)
	}
	if read(t, dst) != "old" || read(t, m.Aside) != "stale" {
		t.Fatal("contents after move")
	}
	if _, err := os.Lstat(src); !os.IsNotExist(err) {
		t.Fatalf("src still there: %v", err)
	}
	if err := m.Undo(); err != nil {
		t.Fatal(err)
	}
	if read(t, src) != "old" || read(t, dst) != "stale" {
		t.Fatal("contents after undo")
	}
	if _, err := os.Lstat(m.Aside); !os.IsNotExist(err) {
		t.Fatalf("aside still there: %v", err)
	}
}

func TestMoveDirectory(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(src, "x.conf"), "rules")
	m, err := Move(src, dst)
	if err != nil || m == nil || m.Aside != "" {
		t.Fatalf("Move = %+v, %v", m, err)
	}
	if read(t, filepath.Join(dst, "x.conf")) != "rules" {
		t.Fatal("contents")
	}
	if err := m.Undo(); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(src, "x.conf")) != "rules" {
		t.Fatal("contents after undo")
	}
}

func TestUndoRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	write(t, src, "old")
	m, err := Move(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	write(t, src, "new data under the old name")
	if err := m.Undo(); err == nil {
		t.Fatal("Undo overwrote data written under the old name")
	}
}
