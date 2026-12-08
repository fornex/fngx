// SPDX-License-Identifier: GPL-3.0-or-later

package clientrules

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// T-7: rules are stored per domain as written and come back unchanged;
// "" removes them.
func TestSaveLoad(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "client-rules"))
	text := "# mine\nexpires 1h;\n"
	if err := s.Save("alice", "example.com", text); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load("alice", "example.com"); err != nil || got != text {
		t.Fatalf("got %q, %v", got, err)
	}
	if fi, err := os.Stat(filepath.Join(s.root, "alice", "example.com.conf")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(s.root, "alice")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode: %v %v", fi, err)
	}
	// The rules are the account's: another account with the same domain
	// has none.
	if got, err := s.Load("bob", "example.com"); err != nil || got != "" {
		t.Errorf("bob: %q %v", got, err)
	}
	if err := s.Save("alice", "example.com", ""); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load("alice", "example.com"); err != nil || got != "" {
		t.Errorf("removed: %q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(s.root, "alice")); !os.IsNotExist(err) {
		t.Errorf("empty account directory left: %v", err)
	}
	if err := s.Save("../x", "example.com", text); err == nil {
		t.Error("bad account accepted")
	}
	for _, bad := range []model.Domain{"../etc", "a/b", ""} {
		if err := s.Save("alice", bad, text); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := s.Save("alice", "example.com", strings.Repeat("#", MaxSize+1)); err == nil {
		t.Error("oversized saved")
	}
}

func TestLoadRefusesSymlink(t *testing.T) {
	s := Open(t.TempDir())
	if err := os.MkdirAll(filepath.Join(s.root, "alice"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(s.root, "alice", "example.com.conf")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("alice", "example.com"); err == nil {
		t.Error("symlink read")
	}
}

// Stored rules are checked again for the configuration: with the
// server's list of directives, but not its size limits. Rules that no
// longer pass, have a location outside nginx mode, or are switched off are
// left out with a warning; the domain is built without them.
func TestExtras(t *testing.T) {
	s := Open(t.TempDir())
	srv := model.Server{}
	ex := Extras{Store: s, Server: func() (model.Server, error) { return srv, nil }}
	d := pipeline.Domain{Name: "example.com"}
	var nginx, proxy model.Effective
	nginx.Mode.Value, proxy.Mode.Value = model.ModeNginx, model.ModeProxy
	get := func(u model.User, eff model.Effective) (int, string, error) {
		t.Helper()
		r, warn, err := ex.Domain(context.Background(), u, d, eff)
		if r == nil {
			return 0, warn, err
		}
		return len(r.Directives), warn, err
	}
	if n, w, err := get("alice", nginx); n != 0 || w != "" || err != nil {
		t.Errorf("none: %d %q %v", n, w, err)
	}
	// Over the built-in limit of 100 directives, saved before a limit
	// was lowered: still rendered.
	if err := s.Save("alice", "example.com", strings.Repeat("add_header X-A 1;\n", 150)); err != nil {
		t.Fatal(err)
	}
	if n, w, err := get("alice", nginx); n != 150 || w != "" || err != nil {
		t.Fatalf("big: %d %q %v", n, w, err)
	}
	// Another account that has the domain now does not get them.
	if n, _, _ := get("bob", nginx); n != 0 {
		t.Error("rules of another account rendered")
	}
	// A directive the admin took off the list leaves the rules out.
	srv.ClientRules.ExtraDirectives = &[]string{"charset"}
	if err := s.Save("alice", "example.com", "charset utf-8;\n"); err != nil {
		t.Fatal(err)
	}
	if n, w, err := get("alice", nginx); n != 1 || w != "" || err != nil {
		t.Errorf("extra directive: %d %q %v", n, w, err)
	}
	srv.ClientRules.ExtraDirectives = nil
	if n, w, err := get("alice", nginx); n != 0 || !strings.Contains(w, "left out") || err != nil {
		t.Errorf("directive off the list: %d %q %v", n, w, err)
	}
	// A hand-edited file with a forbidden directive never passes.
	if err := s.Save("alice", "example.com", "root /etc;\n"); err != nil {
		t.Fatal(err)
	}
	if n, w, _ := get("alice", nginx); n != 0 || w == "" {
		t.Errorf("root: %d %q", n, w)
	}
	// A location outside nginx mode is left out (decision 26).
	if err := s.Save("alice", "example.com", "location /x { return 404; }\n"); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := get("alice", nginx); n != 1 {
		t.Error("location in nginx mode left out")
	}
	if n, w, _ := get("alice", proxy); n != 0 || !strings.Contains(w, "proxy mode") {
		t.Errorf("location in proxy mode: %d %q", n, w)
	}
	off := false
	srv.ClientRules.Enabled = &off
	if n, w, err := get("alice", nginx); n != 0 || w != "" || err != nil {
		t.Errorf("off: %d %q %v", n, w, err)
	}
	srv.ClientRules.Enabled = nil
	ex.Server = func() (model.Server, error) { return model.Server{}, errors.New("broken") }
	if _, _, err := get("alice", nginx); err == nil {
		t.Error("server error ignored")
	}
}

// A renamed account's rules move to the new name; rules the new name has
// already are kept, and the old ones stay where they are.
func TestRenameUser(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "client-rules"))
	if moved, aside, err := s.RenameUser("alice", "carol"); moved || aside != "" || err != nil {
		t.Errorf("no rules: %v, %q, %v", moved, aside, err)
	}
	if err := s.Save("alice", "example.com", "expires 1h;\n"); err != nil {
		t.Fatal(err)
	}
	if moved, aside, err := s.RenameUser("alice", "carol"); !moved || aside != "" || err != nil {
		t.Fatalf("rename: %v, %q, %v", moved, aside, err)
	}
	if got, _ := s.Load("carol", "example.com"); got != "expires 1h;\n" {
		t.Errorf("carol: %q", got)
	}
	if got, _ := s.Load("alice", "example.com"); got != "" {
		t.Errorf("alice: %q", got)
	}
	// Rules left by a removed account of the new name are moved aside.
	if err := s.Save("dave", "example.org", "expires 2h;\n"); err != nil {
		t.Fatal(err)
	}
	moved, aside, err := s.RenameUser("carol", "dave")
	if !moved || aside == "" || err != nil {
		t.Fatalf("onto existing rules: %v, %q, %v", moved, aside, err)
	}
	if got, _ := s.Load("dave", "example.com"); got != "expires 1h;\n" {
		t.Errorf("dave: %q", got)
	}
	if got, _ := s.Load("dave", "example.org"); got != "" {
		t.Errorf("the removed account's rules still apply: %q", got)
	}
	if _, err := os.Stat(filepath.Join(aside, "example.org.conf")); err != nil {
		t.Errorf("aside: %v", err)
	}
	if _, _, err := s.RenameUser("dave", "../x"); err == nil {
		t.Error("invalid new name accepted")
	}
}
