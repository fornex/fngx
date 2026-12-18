// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

// TestStateOnOffRestoresLayer: switching a state on and off again leaves
// the domain layer file byte for byte as it was, and nothing but the
// state key changes in between (U-15).
func TestStateOnOffRestoresLayer(t *testing.T) {
	m, php := ModeHybrid, PHPVersion("ea-php83")
	before := Settings{Mode: &m, PHPVersion: &php, FirewallSettings: FirewallSettings{ReqIP: ptr(true)}}
	orig, err := MarshalSettings(before)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []Field{FieldBlocked, FieldRequestLimited} {
		on, err := before.SetState(f, true)
		if err != nil {
			t.Fatal(err)
		}
		if d := before.Diff(on); !slices.Equal(d, []Field{f}) {
			t.Errorf("%s on: changed %v", f, d)
		}
		data, err := MarshalSettings(on)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseSettings(data)
		if err != nil {
			t.Fatal(err)
		}
		if len(back.Diff(on)) != 0 {
			t.Errorf("%s: round trip changed %v", f, back.Diff(on))
		}
		eff := Resolve(Server{}, Settings{}, back)
		if got := eff.State; got.Blocked != (f == FieldBlocked) || got.RequestLimited != (f == FieldRequestLimited) {
			t.Errorf("%s: effective %v", f, got)
		}
		if eff.Mode.Value != ModeHybrid || eff.PHPVersion.Value != php || !eff.Firewall.ReqIP.Value {
			t.Errorf("%s: other settings changed: %+v", f, eff)
		}
		again, _ := on.SetState(f, true)
		if len(on.Diff(again)) != 0 {
			t.Errorf("%s: second on changed %v", f, on.Diff(again))
		}
		off, _ := on.SetState(f, false)
		data, err = MarshalSettings(off)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, orig) {
			t.Errorf("%s off: file\n%s\nwant\n%s", f, data, orig)
		}
	}
	if _, err := before.SetState(FieldMode, true); !errors.Is(err, ErrInvalid) {
		t.Errorf("SetState(mode) = %v, want ErrInvalid", err)
	}
}

// TestStateOnlyInDomainLayer: the states are the admin's and belong to a
// domain (U-15): the client may not change them, the server may not set a
// default or open them, and a user layer may not carry them.
func TestStateOnlyInDomainLayer(t *testing.T) {
	m := ModeProxy
	cur := Settings{Mode: &m}
	for _, f := range []Field{FieldBlocked, FieldRequestLimited} {
		if a := (Server{}).AccessFor(f); a != AccessAdmin {
			t.Errorf("%s: access %s, want admin", f, a)
		}
		on, _ := cur.SetState(f, true)
		if err := CheckClientChange(Server{}, cur, on); !errors.Is(err, ErrNotPermitted) {
			t.Errorf("client sets %s: %v, want ErrNotPermitted", f, err)
		}
		if err := CheckClientChange(Server{}, on, cur); !errors.Is(err, ErrNotPermitted) {
			t.Errorf("client removes %s: %v, want ErrNotPermitted", f, err)
		}
		for _, a := range []Access{AccessClient, AccessAdmin, AccessLocked} {
			srv := Server{Access: map[Field]Access{f: a}}
			if err := srv.Validate(); !errors.Is(err, ErrInvalid) {
				t.Errorf("access %s=%s: %v, want ErrInvalid", f, a, err)
			}
		}
		if err := (Server{Defaults: on}).Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("server default %s: %v, want ErrInvalid", f, err)
		}
		if err := on.CheckUserLayer(); !errors.Is(err, ErrInvalid) {
			t.Errorf("user layer %s: %v, want ErrInvalid", f, err)
		}
		// A user layer value would be ignored anyway.
		if eff := Resolve(Server{}, on, Settings{}).State; eff.Blocked || eff.RequestLimited {
			t.Errorf("user layer %s resolved to %v", f, eff)
		}
	}
	if err := cur.CheckUserLayer(); err != nil {
		t.Errorf("user layer without states: %v", err)
	}
	if _, err := ParseServer([]byte(`{"version":1,"defaults":{"blocked":true}}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("server file with a default state: %v", err)
	}
}

// TestServerDomainState: the built-in profile is the customer's
// limit.conf (decision 29), and every value can be changed within the
// limits nginx accepts.
func TestServerDomainState(t *testing.T) {
	v := ServerDomainState{}.Values()
	want := StateValues{LimitIPRate: "5r/s", LimitIPBurst: 1, LimitHostRate: "10r/s", LimitHostBurst: 10, LimitStatus: 445, LimitZoneSizeMB: 10}
	if v.LimitIPRate != want.LimitIPRate || v.LimitIPBurst != want.LimitIPBurst || v.LimitHostRate != want.LimitHostRate ||
		v.LimitHostBurst != want.LimitHostBurst || v.LimitStatus != want.LimitStatus || v.LimitZoneSizeMB != want.LimitZoneSizeMB ||
		len(v.AccountTechSuffixes) != 0 {
		t.Errorf("built-in values %+v, want %+v", v, want)
	}
	set := ServerDomainState{
		LimitIPRate: ptr(Rate("30r/m")), LimitIPBurst: ptr(2), LimitHostRate: ptr(Rate("100r/s")),
		LimitHostBurst: ptr(50), LimitStatus: ptr(429), LimitZoneSizeMB: ptr(1),
		AccountTechSuffixes: []Domain{"host01.example.net"},
		BlockedPage:         "/usr/local/share/fngx/blocked.html",
	}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	v = set.Values()
	if v.LimitIPRate != "30r/m" || v.LimitIPBurst != 2 || v.LimitHostRate != "100r/s" || v.LimitHostBurst != 50 ||
		v.LimitStatus != 429 || v.LimitZoneSizeMB != 1 || !slices.Equal(v.AccountTechSuffixes, set.AccountTechSuffixes) {
		t.Errorf("values %+v", v)
	}
	for name, bad := range map[string]ServerDomainState{
		"rate":       {LimitIPRate: ptr(Rate("5/s"))},
		"burst 0":    {LimitIPBurst: ptr(0)}, // nginx: invalid burst value
		"host burst": {LimitHostBurst: ptr(0)},
		"status 399": {LimitStatus: ptr(399)},
		"status 600": {LimitStatus: ptr(600)},
		"zone 0":     {LimitZoneSizeMB: ptr(0)},
		"suffix":     {AccountTechSuffixes: []Domain{"Host01.Example.NET"}},
		"suffix dup": {AccountTechSuffixes: []Domain{"a.example", "a.example"}},
		"page":       {BlockedPage: "blocked.html"}, // relative
	} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if _, err := ParseServer([]byte(`{"version":1,"domain_state":{"limit_status":445,"account_tech_suffixes":["host01.example.net"],"blocked_page":"/srv/blocked.html"}}`)); err != nil {
		t.Errorf("server file: %v", err)
	}
}

// TestIsAccountTechName: "<user>.<suffix>" is the account's shared
// technical domain (U-16); deeper names, such as the service names of
// sites under it, and the technical domains of other accounts are not.
func TestIsAccountTechName(t *testing.T) {
	v := ServerDomainState{AccountTechSuffixes: []Domain{"host01.example.net", "host01.example.org"}}.Values()
	for n, want := range map[Domain]bool{
		"alice.host01.example.net":      true,
		"alice.host01.example.org":      true,
		"bob.host01.example.net":        false, // another account
		"site.alice.host01.example.net": false,
		"host01.example.net":            false,
		"alice.host02.example.net":      false,
		"alicehost01.example.net":       false,
		"alice.example.net":             false,
	} {
		if got := v.IsAccountTechName(n, "alice"); got != want {
			t.Errorf("IsAccountTechName(%s, alice) = %v, want %v", n, got, want)
		}
	}
	if (StateValues{}).IsAccountTechName("alice.host01.example.net", "alice") {
		t.Error("no suffixes: name treated as technical")
	}
}
