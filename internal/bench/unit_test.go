// SPDX-License-Identifier: GPL-3.0-or-later

package bench

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMedian(t *testing.T) {
	s := Step{Runs: []Sample{{Total: 3 * time.Second}, {Total: time.Second}, {Total: 2 * time.Second}}}
	if got := s.Median().Total; got != 2*time.Second {
		t.Errorf("median = %s", got)
	}
	if got := (Step{}).Median(); got.Total != 0 {
		t.Errorf("median of nothing = %+v", got)
	}
}

// Renewing certificates rewrites the certificate of every virtual host,
// an addon domain's under its cPanel subdomain's name, and adds none.
func TestRenewCertificatesChangesEveryVhost(t *testing.T) {
	root := t.TempDir()
	tree, err := writeTree(root, 2, "127.0.0.1", 18081, 18444)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "var/cpanel/ssl/apache_tls")
	read := func() map[string][]byte {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string][]byte{}
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(dir, e.Name(), "combined")) //nolint:gosec // test tree
			if err != nil {
				t.Fatal(err)
			}
			m[e.Name()] = data
		}
		return m
	}
	before := read()
	if len(before) != 2*DomainsPerAccount {
		t.Fatalf("%d certificates, want %d", len(before), 2*DomainsPerAccount)
	}
	if err := tree.renewCertificates(); err != nil {
		t.Fatal(err)
	}
	after := read()
	if len(after) != len(before) {
		t.Fatalf("renewal added certificates: %d → %d", len(before), len(after))
	}
	for name, data := range before {
		if bytes.Equal(data, after[name]) {
			t.Errorf("certificate of %s did not change", name)
		}
	}
}
