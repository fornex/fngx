// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"
)

func fullModSec() ModSecSettings {
	e := ModSecDetectionOnly
	return ModSecSettings{ModSec: ptr(true), ModSecEngine: &e, ModSecRemovedRules: &[]RuleID{"942100"}}
}

func TestRuleID_S4(t *testing.T) {
	for _, ok := range []string{"1", "942100", "942100-942199", "999999999", "1-2"} {
		if err := RuleID(ok).Validate(); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "0", "042100", "942100-", "-942100", "942199-942100", "942100-942100",
		"1000000000", "94 2100", "942100,942101", "942100\nSecRuleEngine Off", "id:1", "1-2-3", "１",
	} {
		if err := RuleID(bad).Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: want ErrInvalid, got %v", bad, err)
		}
	}
	a, b, err := RuleID("920100-920199").Range()
	if err != nil || a != 920100 || b != 920199 {
		t.Errorf("Range: %d %d %v", a, b, err)
	}
}

func TestModSecValidate(t *testing.T) {
	bad := []Settings{
		{ModSecSettings: ModSecSettings{ModSecEngine: ptr(ModSecEngine("Off"))}},
		{ModSecSettings: ModSecSettings{ModSecRemovedRules: &[]RuleID{"1", "1"}}},
		{ModSecSettings: ModSecSettings{ModSecRemovedRules: &[]RuleID{"x"}}},
	}
	for _, s := range bad {
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: want ErrInvalid, got %v", s.ModSecSettings, err)
		}
	}
	many := make([]RuleID, maxRemovedRules+1)
	for i := range many {
		many[i] = RuleID(strconv.Itoa(100000 + i))
	}
	if err := (ServerModSecurity{RemovedRules: &many}).Validate(); err == nil {
		t.Error("more than the limit of removed rules accepted")
	}
	for _, s := range []ServerModSecurity{
		{ParanoiaLevel: ptr(0)}, {ParanoiaLevel: ptr(5)}, {InboundThreshold: ptr(0)}, {OutboundThreshold: ptr(MaxAnomalyScore + 1)},
		{RemovedRules: &[]RuleID{"01"}},
	} {
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: want ErrInvalid, got %v", s, err)
		}
	}
	if err := (Server{ModSecurity: ServerModSecurity{ParanoiaLevel: ptr(9)}}).Validate(); err == nil {
		t.Error("Server.Validate does not check the ModSecurity settings")
	}
}

// TestResolveModSec_S2 covers S-2, S-3 and decisions 41 and 42.
func TestResolveModSec_S2(t *testing.T) {
	on := Server{ModSecurity: ServerModSecurity{Enabled: ptr(true)}}
	tests := []struct {
		name         string
		srv          Server
		user, domain Settings
		want         ModSecEffective
	}{
		{
			name: "off after installation (S-3)",
			want: ModSecEffective{On: Resolved[bool]{false, LayerBuiltin}, Engine: Resolved[ModSecEngine]{ModSecOn, LayerBuiltin}, RemovedRules: Resolved[[]RuleID]{nil, LayerBuiltin}},
		},
		{
			name:   "domain switch without the server switch stays off (decision 42)",
			domain: Settings{ModSecSettings: ModSecSettings{ModSec: ptr(true)}},
			want:   ModSecEffective{On: Resolved[bool]{false, LayerServer}, Engine: Resolved[ModSecEngine]{ModSecOn, LayerBuiltin}, RemovedRules: Resolved[[]RuleID]{nil, LayerBuiltin}},
		},
		{
			name:   "server allows, domain switches on, blocking by default (decision 41)",
			srv:    on,
			domain: Settings{ModSecSettings: ModSecSettings{ModSec: ptr(true), ModSecRemovedRules: &[]RuleID{"942100"}}},
			want:   ModSecEffective{On: Resolved[bool]{true, LayerDomain}, Engine: Resolved[ModSecEngine]{ModSecOn, LayerBuiltin}, RemovedRules: Resolved[[]RuleID]{[]RuleID{"942100"}, LayerDomain}},
		},
		{
			name: "server default on for domains without a choice (decision 42)",
			srv: Server{
				Defaults:    Settings{ModSecSettings: ModSecSettings{ModSec: ptr(true), ModSecEngine: ptr(ModSecDetectionOnly)}},
				ModSecurity: ServerModSecurity{Enabled: ptr(true)},
			},
			want: ModSecEffective{On: Resolved[bool]{true, LayerServer}, Engine: Resolved[ModSecEngine]{ModSecDetectionOnly, LayerServer}, RemovedRules: Resolved[[]RuleID]{nil, LayerBuiltin}},
		},
		{
			name:   "domain switches the server default off",
			srv:    Server{Defaults: Settings{ModSecSettings: ModSecSettings{ModSec: ptr(true)}}, ModSecurity: ServerModSecurity{Enabled: ptr(true)}},
			user:   Settings{ModSecSettings: ModSecSettings{ModSecEngine: ptr(ModSecDetectionOnly)}},
			domain: Settings{ModSecSettings: ModSecSettings{ModSec: ptr(false)}},
			want:   ModSecEffective{On: Resolved[bool]{false, LayerDomain}, Engine: Resolved[ModSecEngine]{ModSecDetectionOnly, LayerUser}, RemovedRules: Resolved[[]RuleID]{nil, LayerBuiltin}},
		},
		{
			name: "locked switch ignores the domain (U-1)",
			srv: Server{
				Access:      map[Field]Access{FieldModSecurity: AccessLocked, FieldModSecRemoveRule: AccessLocked},
				ModSecurity: ServerModSecurity{Enabled: ptr(true)},
			},
			domain: Settings{ModSecSettings: ModSecSettings{ModSec: ptr(true), ModSecRemovedRules: &[]RuleID{"1"}}},
			want:   ModSecEffective{On: Resolved[bool]{false, LayerBuiltin}, Engine: Resolved[ModSecEngine]{ModSecOn, LayerBuiltin}, RemovedRules: Resolved[[]RuleID]{nil, LayerBuiltin}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Resolve(tt.srv, tt.user, tt.domain).ModSecurity
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got  %+v\nwant %+v", got, tt.want)
			}
			if err := got.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestModSecClientChange covers S-2, U-9 and decision 43: the client
// switches ModSecurity and removes rules of own domains, but cannot switch
// it on while the server does not allow it, and the engine is the admin's.
func TestModSecClientChange(t *testing.T) {
	off := Server{}
	on := Server{ModSecurity: ServerModSecurity{Enabled: ptr(true)}}
	before := Settings{Mode: ptr(ModeNginx)}
	with := func(m ModSecSettings) Settings { s := before; s.ModSecSettings = m; return s }

	if err := CheckClientChange(on, before, with(ModSecSettings{ModSec: ptr(true), ModSecRemovedRules: &[]RuleID{"942100", "920350"}})); err != nil {
		t.Errorf("client switch and rule removal refused: %v", err)
	}
	// Decision 43: single rules only, none that switch the rule set off.
	for _, id := range []RuleID{"920100-920199", "1-999999999", "949110", "959100", "980170", "900990", "901001", "10003", "1"} {
		if err := CheckClientChange(on, before, with(ModSecSettings{ModSecRemovedRules: &[]RuleID{id}})); !errors.Is(err, ErrNotPermitted) {
			t.Errorf("client removes %s: want ErrNotPermitted, got %v", id, err)
		}
		if ClientMayRemove(id) == nil {
			t.Errorf("ClientMayRemove(%s) = nil", id)
		}
	}
	// A range the admin stored stays when the client adds a rule.
	adminSet := with(ModSecSettings{ModSecRemovedRules: &[]RuleID{"920100-920199"}})
	if err := CheckClientChange(on, adminSet, with(ModSecSettings{ModSecRemovedRules: &[]RuleID{"920100-920199", "942100"}})); err != nil {
		t.Errorf("client adds a rule next to the admin's range: %v", err)
	}
	if err := CheckClientChange(on, adminSet, before); err != nil {
		t.Errorf("client clears the list: %v", err)
	}
	if err := CheckClientChange(off, before, with(ModSecSettings{ModSec: ptr(true)})); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("switch on without the server switch: want ErrNotPermitted, got %v", err)
	}
	if err := CheckClientChange(off, with(ModSecSettings{ModSec: ptr(true)}), with(ModSecSettings{ModSec: ptr(false)})); err != nil {
		t.Errorf("switching off refused: %v", err)
	}
	if err := CheckClientChange(on, before, with(ModSecSettings{ModSecEngine: ptr(ModSecDetectionOnly)})); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("client engine change: want ErrNotPermitted, got %v", err)
	}
	if err := CheckClientChange(on, before, with(ModSecSettings{ModSecRemovedRules: &[]RuleID{"1; SecRuleEngine Off"}})); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid rule ID: want ErrInvalid, got %v", err)
	}
	admin := on
	admin.Access = map[Field]Access{FieldModSecRemoveRule: AccessAdmin}
	if err := CheckClientChange(admin, before, with(ModSecSettings{ModSecRemovedRules: &[]RuleID{"942100"}})); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("rule removal with admin access: want ErrNotPermitted, got %v", err)
	}
}

func TestModSecValuesAndRemoved(t *testing.T) {
	v := ServerModSecurity{}.Values()
	if v.Enabled || v.ParanoiaLevel != 1 || v.InboundThreshold != 5 || v.OutboundThreshold != 4 || !v.AuditLog || v.RemovedRules != nil {
		t.Errorf("built-in values: %+v", v)
	}
	got := ModSecRemoved([]RuleID{"942100", "920100-920199"}, []RuleID{"942100", "920100", "1"})
	want := []RuleID{"1", "920100", "920100-920199", "942100"}
	if !slices.Equal(got, want) {
		t.Errorf("ModSecRemoved = %v, want %v", got, want)
	}
}

func TestModSecJSON(t *testing.T) {
	in := `{"defaults":{"modsecurity":true,"modsecurity_engine":"detection_only","modsecurity_disabled_rules":["942100"]},` +
		`"modsecurity":{"enabled":true,"disabled_rules":["920350"],"paranoia_level":2,"audit_log":false}}`
	var srv Server
	if err := json.Unmarshal([]byte(in), &srv); err != nil {
		t.Fatal(err)
	}
	if err := srv.Validate(); err != nil {
		t.Fatal(err)
	}
	if !srv.ModSecurity.Allowed() || *srv.Defaults.ModSecEngine != ModSecDetectionOnly || (*srv.ModSecurity.RemovedRules)[0] != "920350" {
		t.Errorf("decoded %+v", srv)
	}
}
