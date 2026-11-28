// SPDX-License-Identifier: GPL-3.0-or-later

package adminrules

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// T-6: rules are stored per domain and scheme and come back unchanged.
func TestSaveLoad(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "rules"))
	r := render.AdminRules{HTTPRewrite: "rewrite ^/a$ /b;\n", HTTPSInclude: "add_header X 1;\n"}
	if err := s.Save("example.com", r); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load("example.com")
	if err != nil || got != r {
		t.Fatalf("got %+v, %v", got, err)
	}
	if fi, err := os.Stat(filepath.Join(s.root, "example.com", "http-rewrite.conf")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode: %v %v", fi, err)
	}
	if ex, err := (Extras{Store: s}).Domain(context.Background(), "u", pipeline.Domain{Name: "example.com"}, model.Effective{}); err != nil || ex.Admin != r {
		t.Errorf("extras: %+v %v", ex, err)
	}
	// Removing every part removes the directory.
	if err := s.Save("example.com", render.AdminRules{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.root, "example.com")); !os.IsNotExist(err) {
		t.Errorf("directory left: %v", err)
	}
	// A domain without rules has none; a bad name is refused (N-6).
	if got, err := s.Load("other.example"); err != nil || got != (render.AdminRules{}) {
		t.Errorf("missing: %+v %v", got, err)
	}
	for _, bad := range []model.Domain{"../etc", "a/b", ""} {
		if err := s.Save(bad, r); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLoadRefusesSymlink(t *testing.T) {
	s := Open(t.TempDir())
	if err := os.MkdirAll(filepath.Join(s.root, "example.com"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(s.root, "example.com", "http-include.conf")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("example.com"); err == nil {
		t.Error("symlink read")
	}
}
