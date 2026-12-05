// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/userrules"
)

func rulesStore(t *testing.T) *clientrules.Store {
	t.Helper()
	return clientrules.Open(filepath.Join(t.TempDir(), "client-rules"))
}

// changeRules saves text as u for d with the version of the stored rules.
func changeRules(t *testing.T, c *fakeCore, rs *clientrules.Store, u model.User, d model.Domain, text string) error {
	t.Helper()
	cur, _ := rs.Load(u, d)
	_, err := ChangeClientRules(ctx, c, rs, u, d, Version(cur), text, time.Second)
	return err
}

// T-7: the client saves rules for an own domain under the server's
// limits; locations only in nginx mode (decision 26).
func TestChangeClientRules(t *testing.T) {
	c := newFakeCore(t)
	rs := rulesStore(t)
	text := "location /old { return 301 /new; }\n"
	if err := changeRules(t, c, rs, "alice", "blog.alice.example", text); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got, _ := rs.Load("alice", "blog.alice.example"); got != text {
		t.Errorf("stored %q", got)
	}
	st, err := LoadClientRules(ctx, c, rs, "alice", "blog.alice.example")
	if err != nil || st.Text != text || st.Mode != model.ModeNginx || st.Limits.MaxDirectives != 100 || !strings.Contains(strings.Join(st.Directives, " "), "rewrite") {
		t.Errorf("load: %+v %v", st, err)
	}
	// alice.example is in proxy mode: no location.
	var ue *userrules.Error
	if err := changeRules(t, c, rs, "alice", "alice.example", text); !errors.As(err, &ue) || !strings.Contains(err.Error(), "nginx mode") {
		t.Errorf("location in proxy mode: %v", err)
	}
	if err := changeRules(t, c, rs, "alice", "alice.example", "expires 1h;\n"); err != nil {
		t.Errorf("proxy rules: %v", err)
	}
	// Limits of decision 72 and the hard-deny list.
	for _, bad := range []string{
		strings.Repeat("deny all;\n", 101),
		strings.Repeat("# x\n", 5000),
		"root /etc;", "proxy_pass http://127.0.0.1;", "include /etc/passwd;", "set $x 1;",
		"location /a { location /b { location /c { location /d { } } } }",
		strings.Repeat("rewrite ^/a /b;\n", 51),
		"return 200 \"x\\ny\";", "add_header X \"\x00\";",
	} {
		if err := changeRules(t, c, rs, "alice", "blog.alice.example", bad); !errors.As(err, &ue) {
			t.Errorf("%.40q: %v", bad, err)
		}
	}
	if got, _ := rs.Load("alice", "blog.alice.example"); got != text {
		t.Errorf("refused rules stored: %q", got)
	}
	// White space only removes the rules.
	if err := changeRules(t, c, rs, "alice", "alice.example", " \n\t\n"); err != nil {
		t.Errorf("remove: %v", err)
	}
	if got, _ := rs.Load("alice", "alice.example"); got != "" {
		t.Errorf("not removed: %q", got)
	}
	// A stale version is a conflict.
	if _, err := ChangeClientRules(ctx, c, rs, "alice", "blog.alice.example", "stale", "expires 1h;", time.Second); !errors.Is(err, ErrConflict) {
		t.Errorf("stale: %v", err)
	}
}

// A-7: other accounts, a suspended account and a server that switches
// client rules off change nothing; nginx refusing the rules puts the old
// ones back.
func TestChangeClientRulesRefused(t *testing.T) {
	c := newFakeCore(t)
	rs := rulesStore(t)
	for _, tc := range []struct {
		u    model.User
		d    model.Domain
		want error
	}{
		{"alice", "bob.example", ErrNoDomain},
		{"alice", "missing.example", ErrNoDomain},
		{"alice", "../x", ErrNoDomain},
		{"bob", "bob.example", ErrSuspended},
		{"alice", "new.alice.example", ErrNoDomain},
	} {
		if err := changeRules(t, c, rs, tc.u, tc.d, "expires 1h;"); !errors.Is(err, tc.want) {
			t.Errorf("%s %s: %v", tc.u, tc.d, err)
		}
		// A suspended account still sees its rules; the others nothing.
		_, err := LoadClientRules(ctx, c, rs, tc.u, tc.d)
		if errors.Is(tc.want, ErrSuspended) != (err == nil) {
			t.Errorf("%s %s: load %v", tc.u, tc.d, err)
		}
	}
	if got, _ := rs.Load("bob", "bob.example"); got != "" {
		t.Error("bob's rules written")
	}
	setServer(t, c, Edit{Key: "client_rules.enabled", Value: raw("false")})
	if err := changeRules(t, c, rs, "alice", "alice.example", "expires 1h;"); !errors.Is(err, ErrClientRulesOff) {
		t.Errorf("off: %v", err)
	}
	if _, err := LoadClientRules(ctx, c, rs, "alice", "alice.example"); !errors.Is(err, ErrClientRulesOff) {
		t.Errorf("off load: %v", err)
	}
	setServer(t, c, Edit{Key: "client_rules.max_bytes", Value: raw("20")})
	if err := changeRules(t, c, rs, "alice", "alice.example", "add_header X-Long-Header 1;"); err == nil {
		t.Error("admin limit ignored")
	}
	setServer(t, c)
	c.fail = errors.New("nginx: unknown directive")
	if err := changeRules(t, c, rs, "alice", "alice.example", "expires 1h;"); err == nil {
		t.Error("failed rebuild reported as success")
	}
	if got, _ := rs.Load("alice", "alice.example"); got != "" {
		t.Errorf("not put back: %q", got)
	}
}

// Decision 26: a domain whose own rules have a location stays in nginx
// mode until the location is removed.
func TestModeWithClientLocation(t *testing.T) {
	c := newFakeCore(t)
	rs := rulesStore(t)
	if err := changeRules(t, c, rs, "alice", "blog.alice.example", "location /x { return 404; }"); err != nil {
		t.Fatal(err)
	}
	ch := choices
	ch.ClientRules = rs
	before, _ := c.st.LoadDomain("blog.alice.example")
	_, err := ChangeClientDomain(ctx, c, "alice", "blog.alice.example", Version(before), []Edit{{Key: "mode", Value: raw(`"proxy"`)}}, ch, time.Second)
	var ee *EditError
	if !errors.As(err, &ee) || !errors.Is(ee.Fields["mode"], ErrRulesHaveLocation) {
		t.Fatalf("mode change: %v", err)
	}
	if err := changeRules(t, c, rs, "alice", "blog.alice.example", "expires 1h;"); err != nil {
		t.Fatal(err)
	}
	if _, err := ChangeClientDomain(ctx, c, "alice", "blog.alice.example", Version(before), []Edit{{Key: "mode", Value: raw(`"proxy"`)}}, ch, time.Second); err != nil {
		t.Errorf("mode change without location: %v", err)
	}
}
