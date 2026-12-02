// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"slices"
	"testing"
)

// U-7: the access logs of a domain are the "combined" customlog targets
// of its virtual host files; an addon domain uses the subdomain's.
func TestAccessLogs_U7(t *testing.T) {
	s := open(t, "testdata/server")
	ctx := context.Background()
	got, err := s.AccessLogs(ctx, "user1", "example.com")
	want := []string{"/etc/apache2/logs/domlogs/example.com", "/etc/apache2/logs/domlogs/example.com-ssl_log"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("example.com: %v, %v", got, err)
	}
	got, err = s.AccessLogs(ctx, "user1", "example.org")
	if err != nil || !slices.Equal(got, []string{"/etc/apache2/logs/domlogs/addon.example.com"}) {
		t.Errorf("addon: %v, %v", got, err)
	}
	if _, err := s.AccessLogs(ctx, "user1", "other.example"); err == nil {
		t.Error("foreign domain accepted")
	}
	if _, err := s.AccessLogs(ctx, "../etc", "example.com"); err == nil {
		t.Error("bad user accepted")
	}
}
