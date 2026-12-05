// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ModSecurity 3 with the OWASP Core Rule Set (S-1 to S-4, U-9, decisions
// 41 to 44 of the requirements). docs/modsecurity.md describes the settings
// and how they become nginx and ModSecurity configuration.
//
// The server allows ModSecurity at all ([ServerModSecurity.Enabled]); while
// it does not, ModSecurity is off for every domain whatever the domain says,
// and nginx does not even load the module. After installation it is off
// (S-3). A domain switches it on and off with "modsecurity", whose server
// default decides for domains without a choice of their own (decision 42).
// The client may switch it for own domains (S-2, U-9) and remove rules by
// their ID for own domains (S-4, decision 43); the engine mode, blocking or
// detection only, is the admin's (decision 41).

// ModSecurity fields. Each equals the JSON key in settings files.
const (
	FieldModSecurity      Field = "modsecurity"                // S-2, U-9
	FieldModSecEngine     Field = "modsecurity_engine"         // decision 41
	FieldModSecRemoveRule Field = "modsecurity_disabled_rules" // S-4
)

func modsecFields() []Field {
	return []Field{FieldModSecurity, FieldModSecEngine, FieldModSecRemoveRule}
}

// modsecAccess is the built-in access level of the ModSecurity fields:
// the switch and the disabled rules are the client's (S-2, U-9, decision
// 43), the engine mode is the admin's (decision 41). ok is false for other
// fields.
func modsecAccess(f Field) (a Access, ok bool) {
	switch f {
	case FieldModSecurity, FieldModSecRemoveRule:
		return AccessClient, true
	case FieldModSecEngine:
		return AccessAdmin, true
	}
	return "", false
}

// ModSecEngine is what ModSecurity does with a request that the rules
// find malicious ("SecRuleEngine",
// https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v3.x)#secruleengine).
type ModSecEngine string

// Engine modes.
const (
	// ModSecOn blocks such requests (SecRuleEngine On).
	ModSecOn ModSecEngine = "on"
	// ModSecDetectionOnly logs them and lets them through (SecRuleEngine
	// DetectionOnly).
	ModSecDetectionOnly ModSecEngine = "detection_only"
)

// Validate reports whether e is a known mode.
func (e ModSecEngine) Validate() error {
	switch e {
	case ModSecOn, ModSecDetectionOnly:
		return nil
	}
	return invalid("modsecurity engine", string(e), "must be on or detection_only")
}

// RuleID names ModSecurity rules to remove (S-4): one rule ID ("942100")
// or an inclusive range ("942100-942199"), the two forms
// SecRuleRemoveById accepts. IDs are 1 to 9 decimal digits without leading
// zeros; the rules of the OWASP CRS have six digits.
type RuleID string

const maxRuleIDDigits = 9

func parseRuleNum(s string) (int, bool) {
	if s == "" || len(s) > maxRuleIDDigits || s[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// Range returns the first and last ID of r.
func (r RuleID) Range() (first, last int, err error) {
	lo, hi, isRange := strings.Cut(string(r), "-")
	a, ok := parseRuleNum(lo)
	b := a
	if ok && isRange {
		var okHi bool
		b, okHi = parseRuleNum(hi)
		ok = okHi && a < b
	}
	if !ok {
		return 0, 0, invalid("rule id", string(r), `must be a rule ID such as "942100" or a range such as "942100-942199"`)
	}
	return a, b, nil
}

// Validate checks the form.
func (r RuleID) Validate() error {
	_, _, err := r.Range()
	return err
}

// maxRemovedRules bounds a list of removed rules.
const maxRemovedRules = 200

// ModSecSettings is the ModSecurity part of one settings layer. Like the
// rest of [Settings], a nil field is inherited.
type ModSecSettings struct {
	// ModSec switches ModSecurity on for the domain; it takes effect only
	// while the server allows ModSecurity (decision 42).
	ModSec *bool `json:"modsecurity,omitempty"`
	// ModSecEngine is blocking or detection only (decision 41).
	ModSecEngine *ModSecEngine `json:"modsecurity_engine,omitempty"`
	// ModSecRemovedRules are the rules removed for the domain (S-4), on top
	// of the server's list ([ServerModSecurity.RemovedRules]). A list on a
	// lower layer replaces the one above, like every other value.
	ModSecRemovedRules *[]RuleID `json:"modsecurity_disabled_rules,omitempty"`
}

func (s ModSecSettings) validate() error {
	var errs []error
	if s.ModSecEngine != nil {
		errs = append(errs, s.ModSecEngine.Validate())
	}
	if s.ModSecRemovedRules != nil {
		errs = append(errs, checkList(string(FieldModSecRemoveRule), *s.ModSecRemovedRules, maxRemovedRules))
	}
	return errors.Join(errs...)
}

func (s ModSecSettings) diff(o ModSecSettings) []Field {
	var out []Field
	if !eqPtr(s.ModSec, o.ModSec) {
		out = append(out, FieldModSecurity)
	}
	if !eqPtr(s.ModSecEngine, o.ModSecEngine) {
		out = append(out, FieldModSecEngine)
	}
	if !eqList(s.ModSecRemovedRules, o.ModSecRemovedRules) {
		out = append(out, FieldModSecRemoveRule)
	}
	return out
}

// Built-in ModSecurity values: off after installation (S-3), blocking once
// switched on (decision 41), no rules removed.
const (
	BuiltinModSecurity  = false
	BuiltinModSecEngine = ModSecOn
)

// ModSecEffective is the resolved ModSecurity configuration of a domain.
type ModSecEffective struct {
	// On is whether ModSecurity inspects the domain's requests: the
	// domain's choice, and off whatever it says while the server does not
	// allow ModSecurity (decision 42); the result then comes from the
	// server layer.
	On     Resolved[bool]
	Engine Resolved[ModSecEngine]
	// RemovedRules are the domain's own removed rules (S-4). The server's
	// list applies to every domain on top of these.
	RemovedRules Resolved[[]RuleID]
}

func resolveModSec(srv Server, u, d ModSecSettings) ModSecEffective {
	s := srv.Defaults.ModSecSettings
	a := srv.AccessFor
	e := ModSecEffective{
		On:     pick(a(FieldModSecurity), BuiltinModSecurity, s.ModSec, u.ModSec, d.ModSec),
		Engine: pick(a(FieldModSecEngine), BuiltinModSecEngine, s.ModSecEngine, u.ModSecEngine, d.ModSecEngine),
	}
	rr := pick(a(FieldModSecRemoveRule), nil, s.ModSecRemovedRules, u.ModSecRemovedRules, d.ModSecRemovedRules)
	e.RemovedRules = Resolved[[]RuleID]{Value: rr.Value, From: rr.From}
	if e.On.Value && !srv.ModSecurity.Allowed() {
		e.On = Resolved[bool]{false, LayerServer}
	}
	return e
}

// Validate checks resolved values, for consumers that receive an
// Effective from elsewhere. The zero Engine is accepted as "on".
func (e ModSecEffective) Validate() error {
	var errs []error
	if e.Engine.Value != "" {
		errs = append(errs, e.Engine.Value.Validate())
	}
	errs = append(errs, checkList(string(FieldModSecRemoveRule), e.RemovedRules.Value, maxRemovedRules))
	return errors.Join(errs...)
}

// clientMayChangeModSec refuses to let the client switch ModSecurity on
// while the server does not allow it (decision 42), as for the cache;
// switching it off or removing the value is always allowed. A rule the
// client removes must pass ClientMayRemove (decision 43); entries already
// in the stored layer, which the admin may have written, are kept.
func clientMayChangeModSec(srv Server, f Field, before, after Settings, inherited []RuleID) bool {
	switch f {
	case FieldModSecurity:
		return after.ModSec == nil || !*after.ModSec || srv.ModSecurity.Allowed()
	case FieldModSecRemoveRule:
		if after.ModSecRemovedRules == nil {
			return true
		}
		had := inherited
		if before.ModSecRemovedRules != nil {
			had = *before.ModSecRemovedRules
		}
		for _, id := range *after.ModSecRemovedRules {
			if !slices.Contains(had, id) && ClientMayRemove(id) != nil {
				return false
			}
		}
	}
	return true
}

// Rules the client may not remove (decision 43: "only by rule numbers"):
// below 100000 are the server's local rules, the generator's own among
// them; the CRS setup and initialization (900000-901999) and the anomaly
// evaluation and blocking rules (949000-949999, 959000-959999,
// 980000-980999) would switch the whole rule set off for the domain
// (https://coreruleset.org/docs/5-development/5-4-rule_ids/).
var clientProtected = [][2]int{{1, 99999}, {900000, 901999}, {949000, 949999}, {959000, 959999}, {980000, 980999}}

// ClientMayRemove reports why the client may not remove rule id, or nil:
// the client removes single rules, not ranges, and none of the protected
// rules (decision 43).
func ClientMayRemove(id RuleID) error {
	first, last, err := id.Range()
	if err != nil {
		return err
	}
	if first != last {
		return invalid("rule id", string(id), "the client removes single rules, not ranges")
	}
	for _, p := range clientProtected {
		if first >= p[0] && first <= p[1] {
			return invalid("rule id", string(id), fmt.Sprintf("rules %d to %d cannot be removed by the client", p[0], p[1]))
		}
	}
	return nil
}

// Anomaly scoring limits of the OWASP CRS. A request (or response) whose
// score reaches the threshold is blocked; CRS adds 5 for a critical rule.
const (
	MinParanoiaLevel = 1
	MaxParanoiaLevel = 4
	MaxAnomalyScore  = 10000
)

// ServerModSecurity holds the ModSecurity settings that exist only on the
// server. A nil field takes the built-in value (see
// [ServerModSecurity.Values]).
type ServerModSecurity struct {
	// Enabled allows ModSecurity on this server (S-2, decision 42). Off
	// after installation (S-3).
	Enabled *bool `json:"enabled,omitempty"`
	// RemovedRules are removed for every domain (decision 43).
	RemovedRules *[]RuleID `json:"disabled_rules,omitempty"`
	// ParanoiaLevel is the CRS paranoia level, 1 to 4: higher levels add
	// rules that catch more attacks and more legitimate requests.
	ParanoiaLevel *int `json:"paranoia_level,omitempty"`
	// InboundThreshold and OutboundThreshold are the CRS anomaly score
	// thresholds of requests and responses.
	InboundThreshold  *int `json:"inbound_threshold,omitempty"`
	OutboundThreshold *int `json:"outbound_threshold,omitempty"`
	// AuditLog writes the requests that triggered a rule to the audit log
	// (decision 44).
	AuditLog *bool `json:"audit_log,omitempty"`
}

// Allowed reports whether the server allows ModSecurity.
func (m ServerModSecurity) Allowed() bool { return m.Enabled != nil && *m.Enabled }

// Validate checks every value that is set.
func (m ServerModSecurity) Validate() error {
	errs := []error{
		checkInt("paranoia_level", m.ParanoiaLevel, MinParanoiaLevel, MaxParanoiaLevel),
		checkInt("inbound_threshold", m.InboundThreshold, 1, MaxAnomalyScore),
		checkInt("outbound_threshold", m.OutboundThreshold, 1, MaxAnomalyScore),
	}
	if m.RemovedRules != nil {
		errs = append(errs, checkList("disabled_rules", *m.RemovedRules, maxRemovedRules))
	}
	return errors.Join(errs...)
}

// Built-in server ModSecurity values (developer's proposal): the CRS
// defaults, paranoia level 1 and thresholds 5 and 4
// (https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/), and
// the audit log of decision 44.
const (
	BuiltinParanoiaLevel     = 1
	BuiltinInboundThreshold  = 5
	BuiltinOutboundThreshold = 4
	BuiltinModSecAuditLog    = true
)

// ModSecValues is a ServerModSecurity with built-in values filled in.
type ModSecValues struct {
	Enabled                             bool
	RemovedRules                        []RuleID
	ParanoiaLevel                       int
	InboundThreshold, OutboundThreshold int
	AuditLog                            bool
}

// Values returns the settings with built-in values filled in.
func (m ServerModSecurity) Values() ModSecValues {
	v := ModSecValues{
		Enabled:           m.Allowed(),
		ParanoiaLevel:     BuiltinParanoiaLevel,
		InboundThreshold:  BuiltinInboundThreshold,
		OutboundThreshold: BuiltinOutboundThreshold,
		AuditLog:          BuiltinModSecAuditLog,
	}
	if m.RemovedRules != nil {
		v.RemovedRules = slices.Clone(*m.RemovedRules)
	}
	if m.ParanoiaLevel != nil {
		v.ParanoiaLevel = *m.ParanoiaLevel
	}
	if m.InboundThreshold != nil {
		v.InboundThreshold = *m.InboundThreshold
	}
	if m.OutboundThreshold != nil {
		v.OutboundThreshold = *m.OutboundThreshold
	}
	if m.AuditLog != nil {
		v.AuditLog = *m.AuditLog
	}
	return v
}

// ModSecRemoved returns the rules removed for a domain: the server's list
// and the domain's, without duplicates, sorted by their first ID.
func ModSecRemoved(server, domain []RuleID) []RuleID {
	out := append(slices.Clone(server), domain...)
	slices.SortFunc(out, func(a, b RuleID) int {
		a1, a2, _ := a.Range()
		b1, b2, _ := b.Range()
		if a1 != b1 {
			return a1 - b1
		}
		return a2 - b2
	})
	return slices.Compact(out)
}
