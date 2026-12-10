// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"slices"
	"testing"
)

// U-7: the access logs of a domain are the "combined" customlog targets
// of its virtual host files, or where splitlogs writes them for a file
// without customlog; an addon domain uses the subdomain's.
func TestAccessLogs_U7(t *testing.T) {
	s := open(t, "testdata/server")
	ctx := context.Background()
	got, err := s.AccessLogs(ctx, "user1", "example.com")
	want := []string{"/etc/apache2/logs/domlogs/example.com", "/etc/apache2/logs/domlogs/example.com-ssl_log"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("example.com: %v, %v", got, err)
	}
	got, err = s.AccessLogs(ctx, "user1", "example.org")
	// The fixture's addon _SSL file has no customlog, as cPanel 134 writes
	// it: the log splitlogs writes for the TLS port.
	if err != nil || !slices.Equal(got, []string{"/etc/apache2/logs/domlogs/addon.example.com", "/etc/apache2/logs/domlogs/addon.example.com-ssl_log"}) {
		t.Errorf("addon: %v, %v", got, err)
	}
	if _, err := s.AccessLogs(ctx, "user1", "other.example"); err == nil {
		t.Error("foreign domain accepted")
	}
	if _, err := s.AccessLogs(ctx, "../etc", "example.com"); err == nil {
		t.Error("bad user accepted")
	}
}

// N-8: Account passes on the access log and the bytes log of each domain's
// virtual host, an addon domain's from the subdomain behind it.
func TestAccountLogTargets(t *testing.T) {
	s := open(t, "testdata/server")
	a, err := s.Account(context.Background(), "user1")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		"example.com": {"/etc/apache2/logs/domlogs/example.com", "/etc/apache2/logs/domlogs/example.com-bytes_log"},
		// The fixture's addon virtual host lists no bytes log.
		"example.org": {"/etc/apache2/logs/domlogs/addon.example.com", ""},
	}
	seen := 0
	for _, d := range a.Domains {
		w, ok := want[string(d.Name)]
		if !ok {
			continue
		}
		seen++
		if d.AccessLog != w[0] || d.BytesLog != w[1] {
			t.Errorf("%s: %q, %q; want %q, %q", d.Name, d.AccessLog, d.BytesLog, w[0], w[1])
		}
	}
	if seen != len(want) {
		t.Errorf("found %d of %d domains", seen, len(want))
	}
}

// N-8: a virtual host file without a customlog list (cPanel 134 writes
// one only for the main domain's HTTP file) gets the files splitlogs
// writes; a list, even one without a bytes log, is taken as it is.
func TestVhostLogTargets(t *testing.T) {
	for _, c := range []struct {
		list          []customLog
		access, bytes string
	}{
		{nil, "/etc/apache2/logs/domlogs/sub.example.com", "/etc/apache2/logs/domlogs/sub.example.com-bytes_log"},
		{[]customLog{}, "/etc/apache2/logs/domlogs/sub.example.com", "/etc/apache2/logs/domlogs/sub.example.com-bytes_log"},
		{[]customLog{{"combined", "/l/a"}}, "/l/a", ""},
		{[]customLog{{"common", "/l/a"}}, "", ""},
	} {
		a, b := vhostLogTargets("sub.example.com", c.list)
		if a != c.access || b != c.bytes {
			t.Errorf("%v: %q, %q; want %q, %q", c.list, a, b, c.access, c.bytes)
		}
	}
}

func TestLogTargets(t *testing.T) {
	for _, c := range []struct {
		list          []customLog
		access, bytes string
	}{
		{nil, "", ""},
		{[]customLog{{"combined", "/l/a"}, {`"%{%s}t %I .\n%{%s}t %O ."`, "/l/a-bytes_log"}}, "/l/a", "/l/a-bytes_log"},
		{[]customLog{{"combined", "l/a"}, {"combined", "/l/../a"}, {"combined", "/l/b"}}, "/l/b", ""},
		{[]customLog{{"common", "/l/a"}}, "", ""},
	} {
		a, b := logTargets(c.list)
		if a != c.access || b != c.bytes {
			t.Errorf("%v: %q, %q; want %q, %q", c.list, a, b, c.access, c.bytes)
		}
	}
}
