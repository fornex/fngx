// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCachePurge_C8(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"example.com/a/bc/1", "example.com/a/bc/2", "other.example/a/bc/3"} {
		path := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	code := Run([]string{"cache", "purge", "-cache-dir", root, "Example.COM", "absent.example"}, &out, &errOut)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	want := "example.com: removed 2 files\nabsent.example: no cache directory, nothing to remove\n"
	if out.String() != want {
		t.Errorf("output %q, want %q", out.String(), want)
	}
	if _, err := os.Stat(filepath.Join(root, "other.example/a/bc/3")); err != nil {
		t.Errorf("other domain purged: %v", err)
	}

	out.Reset()
	if code := Run([]string{"cache", "purge", "-json", "-cache-dir", root, "other.example"}, &out, &errOut); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	var rep purgeReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || len(rep.Results) != 1 || rep.Results[0].Files != 1 || rep.Results[0].Domain != "other.example" {
		t.Errorf("JSON %s: %v", out.String(), err)
	}

	// A domain whose directory is not a directory fails, the others are
	// still purged.
	if err := os.WriteFile(filepath.Join(root, "file.example"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := Run([]string{"cache", "purge", "-cache-dir", root, "file.example", "example.com"}, &out, &errOut); code != ExitError {
		t.Errorf("exit %d, want %d", code, ExitError)
	}
	if !strings.Contains(out.String(), "file.example: failed") || !strings.Contains(out.String(), "example.com: removed 0 files") {
		t.Errorf("output %q", out.String())
	}
}

func TestCachePurgeUsage(t *testing.T) {
	for _, args := range [][]string{
		{"cache"},
		{"cache", "clear", "example.com"},
		{"cache", "purge"},
		{"cache", "purge", "-cache-dir", "relative", "example.com"},
		{"cache", "purge", "../etc"},
		{"cache", "purge", "-bogus", "example.com"},
	} {
		var out, errOut bytes.Buffer
		if code := Run(args, &out, &errOut); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
	}
	var out bytes.Buffer
	if code := Run([]string{"cache", "--help"}, &out, &out); code != ExitOK || !strings.Contains(out.String(), "cache purge") {
		t.Errorf("help: %d %q", code, out.String())
	}
}
