// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"context"
	"os"
	"testing"
)

func TestSetChkservLine(t *testing.T) {
	for _, tc := range []struct {
		in, value, want string
		changed         bool
	}{
		{"httpd:1\nlfd:1\n", "1", "httpd:1\nlfd:1\nfngx-nginx:1\n", true},
		{"httpd:1\nfngx-nginx:1\nlfd:1\n", "0", "httpd:1\nfngx-nginx:0\nlfd:1\n", true},
		{"httpd:1\nfngx-nginx:0\n", "0", "httpd:1\nfngx-nginx:0\n", false},
		{"httpd:1\nfngx-nginx:1\nfngx-nginx:1\n", "1", "httpd:1\nfngx-nginx:1\n", true},
		{"httpd:1\nfngx-nginx:1\nlfd:1", "", "httpd:1\nlfd:1\n", true},
		{"httpd:1\n", "", "httpd:1\n", false},
		// A name that only starts with ours is someone else's.
		{"fngx-nginx-old:1\n", "1", "fngx-nginx-old:1\nfngx-nginx:1\n", true},
	} {
		got, changed := setChkservLine([]byte(tc.in), MonitorName, tc.value)
		if string(got) != tc.want || changed != tc.changed {
			t.Errorf("%q %q: got %q %t, want %q %t", tc.in, tc.value, got, changed, tc.want, tc.changed)
		}
	}
}

func TestSetMonitor(t *testing.T) {
	s := newFakeServer(t)
	p := DefaultPaths()
	if changed, err := setMonitor(ctx, s, p, monitorOn); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if currentMonitor(s, p) != monitorOn || s.called("restartsrv_chkservd") != 1 {
		t.Fatalf("monitor %v, restarts %d", currentMonitor(s, p), s.called("restartsrv_chkservd"))
	}
	if changed, err := setMonitor(ctx, s, p, monitorOn); err != nil || changed {
		t.Fatal("second call changed", err)
	}
	if s.called("restartsrv_chkservd") != 1 {
		t.Error("chkservd restarted without a change")
	}
	if _, err := setMonitor(ctx, s, p, monitorRemoved); err != nil {
		t.Fatal(err)
	}
	if s.has("/etc/chkserv.d/fngx-nginx") || currentMonitor(s, p) != monitorRemoved {
		t.Error("not removed")
	}
}

func TestSplitPort(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0:80":     "0.0.0.0:9080",
		"192.0.2.10:80":  "192.0.2.10:9080",
		"[::]:80":        "[::]:9080",
		"80":             "9080",
		"0.0.0.0:0":      "",
		"example.com:80": "",
		"0.0.0.0:http":   "",
	} {
		got, err := withPort(in, 9080)
		if (err != nil) != (want == "") || got != want {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestWHMAPIFailure(t *testing.T) {
	s := newFakeServer(t)
	if err := whmapi(ctx, s, DefaultPaths(), nil, "no_such_function"); err == nil {
		t.Error("no error")
	}
}

// replySystem answers every command with out.
type replySystem struct {
	*fakeServer
	out []byte
}

func (s replySystem) Run(context.Context, string, ...string) ([]byte, error) {
	return s.out, nil
}

func TestWHMAPIFailureReason(t *testing.T) {
	// Observed with an expired licence on cPanel 134: no "metadata", exit 0.
	licence, err := os.ReadFile("testdata/whmapi-expired-licence.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, out, want string }{
		{"metadata reason", `{"metadata":{"result":0,"reason":"Permission denied"}}`,
			"whmapi1 get_tweaksetting failed: Permission denied"},
		{"expired licence", string(licence),
			"whmapi1 get_tweaksetting failed: Cannot Read License File"},
		{"empty output", "",
			"whmapi1 get_tweaksetting: unexpected end of JSON input; no output"},
		{"not JSON", "License expired\n",
			`whmapi1 get_tweaksetting: invalid character 'L' looking for beginning of value; output: "License expired"`},
	} {
		s := replySystem{newFakeServer(t), []byte(c.out)}
		_, err := getTweak(ctx, s, DefaultPaths(), keyApachePort)
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
}
