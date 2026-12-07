// SPDX-License-Identifier: GPL-3.0-or-later

package bench

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// nginxBinary returns the nginx to run, or skips the test: the same
// NGINX_TEST_BINARY and NGINX_TEST_REQUIRED as the render live tests.
func nginxBinary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("NGINX_TEST_BINARY")
	if bin == "" {
		if p, err := exec.LookPath("nginx"); err == nil {
			bin = p
		}
	}
	if bin == "" {
		if os.Getenv("NGINX_TEST_REQUIRED") != "" {
			t.Fatal("nginx binary not found and NGINX_TEST_REQUIRED is set")
		}
		t.Skip("no nginx binary")
	}
	return bin
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

// TestRun runs the whole benchmark on a few domains with a real nginx and
// checks that every step ran and that the numbers are there.
func TestRun(t *testing.T) {
	bin := nginxBinary(t)
	opt := Options{
		Dir:        filepath.Join(t.TempDir(), "work"),
		Domains:    10, // rounded up to 12
		Nginx:      bin,
		HTTPPort:   freePort(t),
		HTTPSPort:  freePort(t),
		Repeat:     2,
		RulesEvery: 2,
	}
	if os.Geteuid() == 0 {
		// The test's temporary directory is private to root.
		opt.WorkerUser = "root"
	}
	res, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if res.Domains != 12 || res.Accounts != 3 || res.ConfigBytes == 0 {
		t.Errorf("result = %d domains, %d accounts, %d bytes", res.Domains, res.Accounts, res.ConfigBytes)
	}
	steps := map[string]Step{}
	for _, s := range res.Steps {
		steps[s.Name] = s
	}
	want := []string{
		"cpanel read (all accounts)", "WHM domain list (one page)", "cPanel domain list (one account)",
		"rebuild all (first, nginx stopped)", "nginx start", "rebuild all (nothing changed)",
		"rebuild all (every domain changed)", "change one domain", "nginx -t",
	}
	if runtime.GOOS == "linux" {
		want = append(want, "nginx reload")
	}
	for _, name := range want {
		s, ok := steps[name]
		if !ok || len(s.Runs) == 0 || s.Median().Total <= 0 {
			t.Errorf("step %q: %+v", name, s)
		}
	}
	for _, name := range []string{"rebuild all (first, nginx stopped)", "rebuild all (every domain changed)", "change one domain"} {
		for _, r := range steps[name].Runs {
			if r.Tests == 0 {
				t.Errorf("%s: no nginx -t", name)
			}
		}
	}
	if runtime.GOOS == "linux" {
		for _, name := range []string{"rebuild all (every domain changed)", "change one domain"} {
			for _, r := range steps[name].Runs {
				if r.Reload <= 0 {
					t.Errorf("%s: no reload measured", name)
				}
			}
		}
		if res.Memory.NginxMaster <= 0 || res.Memory.Workers == 0 {
			t.Errorf("memory = %+v", res.Memory)
		}
	}
}

func TestRunRefusesUsedDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(context.Background(), Options{Dir: dir, Domains: 4, Nginx: "nginx", HTTPPort: 18080, HTTPSPort: 18443})
	if err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("Run = %v, want a refusal of the used directory", err)
	}
}
