// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
)

// Decision 74: the client's hosts are the names of the account's own
// domains with settings; another account's names and a domain listed for
// two accounts are left out.
func TestClientHosts(t *testing.T) {
	c := newFakeCore(t)
	hosts, err := ClientHosts(ctx, c, "alice")
	if err != nil {
		t.Fatal(err)
	}
	for h, d := range map[string]model.Domain{
		"alice.example": "alice.example", "www.parked.example": "alice.example", "mail.alice.example": "alice.example",
		"addon.alice.example": "addon.example", "www.blog.alice.example": "blog.alice.example",
	} {
		if hosts[h] != d {
			t.Errorf("%s: %q, want %q", h, hosts[h], d)
		}
	}
	for _, h := range []string{"bob.example", "www.bob.example", "new.alice.example"} {
		if _, ok := hosts[h]; ok {
			t.Errorf("%s listed", h)
		}
	}
	// A parked name bob lists too is nobody's here.
	fx := strings.Replace(fixtureJSON, `"aliases": ["www.bob.example"]`, `"aliases": ["www.bob.example", "parked.example"]`, 1)
	if err := os.WriteFile(c.fixture, []byte(fx), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts, _ = ClientHosts(ctx, c, "alice")
	for _, h := range []string{"parked.example", "www.parked.example", "mail.parked.example"} {
		if _, ok := hosts[h]; ok {
			t.Errorf("shared alias %s listed", h)
		}
	}
	if hosts["www.alice.example"] != "alice.example" {
		t.Error("own names lost")
	}
	fx = strings.Replace(fixtureJSON, `{"name": "bob.example", "kind": "main"`, `{"name": "alice.example", "kind": "addon"}, {"name": "bob.example", "kind": "main"`, 1)
	if err := os.WriteFile(c.fixture, []byte(fx), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts, _ = ClientHosts(ctx, c, "alice")
	if _, ok := hosts["alice.example"]; ok {
		t.Error("domain listed for two accounts")
	}
	if _, err := ClientHosts(ctx, c, "../x"); err == nil {
		t.Error("bad user accepted")
	}
}

// Decision 74: the client removes a rule for an own domain from the log
// only while the server leaves the list to clients; protected rules,
// ranges and other accounts' domains are refused.
func TestClientDisableRule(t *testing.T) {
	c := newFakeCore(t)
	if _, err := ClientDisableRule(ctx, c, "alice", "alice.example", "942100", time.Second); !errors.Is(err, ErrRulesNotClient) {
		t.Errorf("without modsecurity: %v", err)
	}
	setServer(t, c, Edit{Key: "modsecurity.enabled", Value: raw("true")})
	res, err := ClientDisableRule(ctx, c, "alice", "alice.example", "942100", time.Second)
	layer, _ := c.st.LoadDomain("alice.example")
	if err != nil || !res.Changed || layer.ModSecRemovedRules == nil || (*layer.ModSecRemovedRules)[0] != "942100" {
		t.Fatalf("remove: %v %+v", err, layer.ModSecRemovedRules)
	}
	if res, err := ClientDisableRule(ctx, c, "alice", "alice.example", "942100", time.Second); err != nil || res.Changed {
		t.Errorf("again: %v", err)
	}
	for _, id := range []model.RuleID{"949110", "942100-942199", "1000", "x"} {
		if _, err := ClientDisableRule(ctx, c, "alice", "alice.example", id, time.Second); err == nil {
			t.Errorf("rule %s removed", id)
		}
	}
	if _, err := ClientDisableRule(ctx, c, "alice", "bob.example", "942101", time.Second); !errors.Is(err, ErrNoDomain) {
		t.Errorf("bob's domain: %v", err)
	}
	if _, err := ClientDisableRule(ctx, c, "bob", "bob.example", "942101", time.Second); !errors.Is(err, ErrSuspended) {
		t.Errorf("suspended: %v", err)
	}
	for _, level := range []string{`"locked"`, `"admin"`} {
		setServer(t, c, Edit{Key: "modsecurity.enabled", Value: raw("true")}, Edit{Key: "access.modsecurity_disabled_rules", Value: raw(level)})
		if _, err := ClientDisableRule(ctx, c, "alice", "alice.example", "942101", time.Second); !errors.Is(err, ErrRulesNotClient) {
			t.Errorf("%s: %v", level, err)
		}
	}
	if after, _ := c.st.LoadDomain("alice.example"); len(*after.ModSecRemovedRules) != 1 {
		t.Errorf("list: %v", *after.ModSecRemovedRules)
	}
}

// A domain without its own list starts from the inherited one; the
// admin's range and protected rule there are not the client's additions.
func TestClientDisableRuleInherited(t *testing.T) {
	c := newFakeCore(t)
	setServer(t, c, Edit{Key: "modsecurity.enabled", Value: raw("true")})
	user := model.Settings{}
	user.ModSecRemovedRules = &[]model.RuleID{"942100-942199", "949110"}
	if err := c.st.SaveUser("alice", user); err != nil {
		t.Fatal(err)
	}
	if _, err := ClientDisableRule(ctx, c, "alice", "blog.alice.example", "941100", time.Second); err != nil {
		t.Fatalf("remove: %v", err)
	}
	layer, _ := c.st.LoadDomain("blog.alice.example")
	if layer.ModSecRemovedRules == nil || len(*layer.ModSecRemovedRules) != 3 {
		t.Errorf("list: %v", layer.ModSecRemovedRules)
	}
	// The client still cannot add a range or a protected rule itself.
	for _, list := range []string{`["942100-942199","949110","941100","980130"]`, `["942100-942199","949110","941100","920000-920999"]`} {
		if _, err := clientEdit(t, c, "alice", "blog.alice.example", Edit{Key: "modsecurity_disabled_rules", Value: raw(list)}); !errors.Is(err, model.ErrNotPermitted) {
			t.Errorf("%s: %v", list, err)
		}
	}
	// Another field changes while the inherited list stays inherited.
	if _, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "mode", Value: raw(`"nginx"`)}); err != nil {
		t.Errorf("mode: %v", err)
	}
}
