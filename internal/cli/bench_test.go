// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// A directory or file named by -dir that the run refuses is left alone:
// a typo such as "-dir /etc" must never remove anything.
func TestBenchKeepsRefusedDir(t *testing.T) {
	used := t.TempDir()
	marker := filepath.Join(used, "keep.txt")
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()
	for _, args := range [][]string{
		{"-dir", used, "-nginx", "/nonexistent/nginx"},
		{"-dir", file},
		{"-dir", empty, "-nginx", "/nonexistent/nginx"},
		{"-dir", empty, "-http-port", "80"},
	} {
		var out, errOut bytes.Buffer
		if code := runBench(args, &out, &errOut); code == ExitOK {
			t.Errorf("%v: exit %d, want an error", args, code)
		}
		for _, p := range []string{marker, file, empty} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("%v: %s was removed: %v\n%s", args, p, err, errOut.String())
			}
		}
	}
}
