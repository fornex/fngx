// SPDX-License-Identifier: GPL-3.0-or-later

package repocheck

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestFmtSkipsHiddenDirs runs make fmt-check and make fmt with this
// repository's Makefile in a temporary directory that holds the same badly
// formatted Go file in ordinary directories and in a hidden one. Both
// targets work on the same files: fmt fixes the files that fmt-check
// reports, and neither touches hidden directories, where local tools keep
// other checkouts of the repository with their unfinished work. File names
// reach gofmt as they are and are never run as shell code.
func TestFmtSkipsHiddenDirs(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make not found")
	}
	const (
		hidden      = ".worktree/pkg/a.go"
		injected    = "injected"
		unformatted = "package p\n\nvar  x = 1\n"
		formatted   = "package p\n\nvar x = 1\n"
	)
	// A shell that read these names as code would create the file
	// injected.
	plain := []string{
		"pkg/a.go",
		"pkg/testdata/b $(touch " + injected + ").go",
		"pkg/testdata/c';touch " + injected + ";'.go",
	}
	makefile, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), makefile, 0o600); err != nil {
		t.Fatal(err)
	}
	// The Makefile requires exactly one directory in cmd/.
	if err := os.MkdirAll(filepath.Join(dir, "cmd", "fngx"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range append([]string{hidden}, plain...) {
		p := filepath.Join(dir, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(unformatted), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := os.DirFS(dir)
	run := func(cmd *exec.Cmd) (string, error) {
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if _, err := fs.Stat(files, injected); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s ran a command from a file name:\n%s", cmd, out)
		}
		return string(out), err
	}
	content := func(name string) string {
		data, err := fs.ReadFile(files, name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	out, err := run(exec.Command("make", "fmt-check"))
	if err == nil {
		t.Errorf("make fmt-check passed with unformatted files:\n%s", out)
	}
	for _, f := range plain {
		if !strings.Contains(out, f) {
			t.Errorf("make fmt-check does not report %s:\n%s", f, out)
		}
	}
	if strings.Contains(out, ".worktree") {
		t.Errorf("make fmt-check reports a file in .worktree:\n%s", out)
	}

	if out, err := run(exec.Command("make", "fmt")); err != nil {
		t.Fatalf("make fmt: %v\n%s", err, out)
	}
	for _, f := range plain {
		if got := content(f); got != formatted {
			t.Errorf("make fmt left %s as %q, want %q", f, got, formatted)
		}
	}
	if got := content(hidden); got != unformatted {
		t.Errorf("make fmt changed %s to %q", hidden, got)
	}

	if out, err := run(exec.Command("make", "fmt-check")); err != nil {
		t.Errorf("make fmt-check after make fmt: %v\n%s", err, out)
	}
}
