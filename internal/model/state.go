// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"fmt"
	"strings"
)

// Domain states (U-14, U-15, U-16, customer decisions 27-29). A domain can
// be blocked and request-limited on top of its mode. Both are set by the
// admin or by the billing system, never by the client, and only in the
// domain layer: switching a state on or off changes no other setting.
// docs/domain-state.md describes the commands and the generated
// configuration.

// State fields. Each equals the JSON key in domain layer files.
const (
	// FieldBlocked: every name of the domain answers 444 (U-16, decision 28),
	// or 403 with the page of ServerDomainState.BlockedPage (decision 94).
	FieldBlocked Field = "blocked"
	// FieldRequestLimited: requests are limited as in the request limit
	// profile of the server (decision 29).
	FieldRequestLimited Field = "request_limited"
)

func stateFields() []Field { return []Field{FieldBlocked, FieldRequestLimited} }

func isStateField(f Field) bool { return f == FieldBlocked || f == FieldRequestLimited }

// DomainState is the state part of a settings layer. It is valid only in
// the domain layer; see [Settings.CheckUserLayer] and [Server.Validate].
// Switching a state off removes the key (nil), so that the file is again
// what it was before the state was switched on (U-15).
type DomainState struct {
	Blocked        *bool `json:"blocked,omitempty"`
	RequestLimited *bool `json:"request_limited,omitempty"`
}

func (s DomainState) isSet() bool { return s.Blocked != nil || s.RequestLimited != nil }

func (s DomainState) diffState(o DomainState) []Field {
	var out []Field
	if !eqPtr(s.Blocked, o.Blocked) {
		out = append(out, FieldBlocked)
	}
	if !eqPtr(s.RequestLimited, o.RequestLimited) {
		out = append(out, FieldRequestLimited)
	}
	return out
}

// errStateLayer is returned for a state outside the domain layer.
var errStateLayer = fmt.Errorf("%w: blocked and request_limited may only be set for a domain", ErrInvalid)

// CheckUserLayer reports an error if s, read as a user layer, sets a
// field that is valid only for a domain.
func (s Settings) CheckUserLayer() error {
	if s.isSet() {
		return errStateLayer
	}
	return nil
}

// StateEffective is the resolved state of a domain. It comes from the
// domain layer only.
type StateEffective struct {
	Blocked        bool
	RequestLimited bool
}

func resolveState(d DomainState) StateEffective {
	return StateEffective{
		Blocked:        d.Blocked != nil && *d.Blocked,
		RequestLimited: d.RequestLimited != nil && *d.RequestLimited,
	}
}

// SetState returns s with one state switched on or off. Off removes the
// key. f must be FieldBlocked or FieldRequestLimited.
func (s Settings) SetState(f Field, on bool) (Settings, error) {
	var v *bool
	if on {
		t := true
		v = &t
	}
	switch f {
	case FieldBlocked:
		s.Blocked = v
	case FieldRequestLimited:
		s.RequestLimited = v
	default:
		return s, invalid("state", string(f), "must be blocked or request_limited")
	}
	return s, nil
}

// Limits of the request limit profile.
const (
	// MinLimitStatus and MaxLimitStatus bound limit_req_status
	// (https://nginx.org/en/docs/http/ngx_http_limit_req_module.html#limit_req_status).
	MinLimitStatus = 400
	MaxLimitStatus = 599
	// maxTechSuffixes bounds the list of account technical domain suffixes.
	maxTechSuffixes = 100
)

// Built-in request limit profile: the current limit.conf of the customer
// (decision 29): per visitor address 5r/s, burst 1, nodelay; per domain
// ($server_name) 10r/s, burst 10, delayed; status 445.
const (
	BuiltinLimitIPRate     Rate = "5r/s"
	BuiltinLimitIPBurst         = 1
	BuiltinLimitHostRate   Rate = "10r/s"
	BuiltinLimitHostBurst       = 10
	BuiltinLimitStatus          = 445
	BuiltinLimitZoneSizeMB      = 10
)

// ServerDomainState holds the server settings of the domain states. A nil
// field takes the built-in value (see [ServerDomainState.Values]).
type ServerDomainState struct {
	// LimitIPRate and LimitIPBurst are the per-address request limit. The
	// key is the visitor address alone, as in the customer's profile, so
	// an address shares one counter across all limited domains.
	LimitIPRate  *Rate `json:"limit_ip_rate,omitempty"`
	LimitIPBurst *int  `json:"limit_ip_burst,omitempty"`
	// LimitHostRate and LimitHostBurst are the request limit of a domain as
	// a whole.
	LimitHostRate  *Rate `json:"limit_host_rate,omitempty"`
	LimitHostBurst *int  `json:"limit_host_burst,omitempty"`
	// LimitStatus is the response status of a limited request.
	LimitStatus *int `json:"limit_status,omitempty"`
	// LimitZoneSizeMB is the size of each limit zone, in megabytes.
	LimitZoneSizeMB *int `json:"limit_zone_size_mb,omitempty"`
	// AccountTechSuffixes are the parent domains of the shared technical
	// domains of accounts, for example "host01.example.net" for the
	// account alice's "alice.host01.example.net". A cPanel service name that
	// is the account's own technical domain is never blocked (U-16). Empty
	// by default: the names are the hoster's own.
	AccountTechSuffixes []Domain `json:"account_tech_suffixes,omitempty"`
	// BlockedPage is the absolute path of an HTML file. When set, a
	// blocked domain answers 403 with this page instead of 444 (decision
	// 94). nginx reads the file itself; docs/domain-state.md says which
	// files the rebuild accepts.
	BlockedPage string `json:"blocked_page,omitempty"`
}

// Validate checks every value that is set.
func (s ServerDomainState) Validate() error {
	var errs []error
	for _, r := range []*Rate{s.LimitIPRate, s.LimitHostRate} {
		if r != nil {
			errs = append(errs, r.Validate())
		}
	}
	if s.BlockedPage != "" {
		if err := CheckPath(s.BlockedPage); err != nil {
			errs = append(errs, fmt.Errorf("%w: blocked_page: %w", ErrInvalid, err))
		}
	}
	errs = append(errs,
		// nginx refuses "burst=0" (nginx -t: invalid burst value).
		checkInt("limit_ip_burst", s.LimitIPBurst, 1, MaxBurst),
		checkInt("limit_host_burst", s.LimitHostBurst, 1, MaxBurst),
		checkInt("limit_status", s.LimitStatus, MinLimitStatus, MaxLimitStatus),
		checkInt("limit_zone_size_mb", s.LimitZoneSizeMB, 1, maxZoneMB),
		checkList("account_tech_suffixes", s.AccountTechSuffixes, maxTechSuffixes),
	)
	return errors.Join(errs...)
}

// StateValues is a ServerDomainState with built-in values filled in.
type StateValues struct {
	LimitIPRate, LimitHostRate                Rate
	LimitIPBurst, LimitHostBurst, LimitStatus int
	LimitZoneSizeMB                           int
	AccountTechSuffixes                       []Domain
}

// Values returns the settings with built-in values filled in.
func (s ServerDomainState) Values() StateValues {
	v := StateValues{
		LimitIPRate: BuiltinLimitIPRate, LimitIPBurst: BuiltinLimitIPBurst,
		LimitHostRate: BuiltinLimitHostRate, LimitHostBurst: BuiltinLimitHostBurst,
		LimitStatus: BuiltinLimitStatus, LimitZoneSizeMB: BuiltinLimitZoneSizeMB,
		AccountTechSuffixes: append([]Domain(nil), s.AccountTechSuffixes...),
	}
	if s.LimitIPRate != nil {
		v.LimitIPRate = *s.LimitIPRate
	}
	if s.LimitHostRate != nil {
		v.LimitHostRate = *s.LimitHostRate
	}
	for _, p := range []struct {
		dst *int
		src *int
	}{
		{&v.LimitIPBurst, s.LimitIPBurst}, {&v.LimitHostBurst, s.LimitHostBurst},
		{&v.LimitStatus, s.LimitStatus}, {&v.LimitZoneSizeMB, s.LimitZoneSizeMB},
	} {
		if p.src != nil {
			*p.dst = *p.src
		}
	}
	return v
}

// IsAccountTechName reports whether n is the shared technical domain of
// account u: "<u>.<suffix>" for one of the suffixes (U-16). Such a name is
// not blocked together with a domain whose cPanel service name it is. The
// technical domain of another account is not exempt: leaving a name open
// is the unsafe direction.
func (v StateValues) IsAccountTechName(n Domain, u User) bool {
	for _, sfx := range v.AccountTechSuffixes {
		if label, ok := strings.CutSuffix(string(n), "."+string(sfx)); ok && label == string(u) {
			return true
		}
	}
	return false
}

// checkServerState refuses a state in the server defaults and an access
// level for a state field: the states belong to single domains and are
// never open to the client.
func checkServerState(s Server) error {
	var errs []error
	if s.Defaults.isSet() {
		errs = append(errs, errStateLayer)
	}
	for f := range s.Access {
		if isStateField(f) {
			errs = append(errs, invalid("access", string(f), "the access level of a domain state cannot be changed"))
		}
	}
	return errors.Join(errs...)
}

// String returns "on" or "off".
func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// String describes the state for logs, for example "blocked=on request_limited=off".
func (e StateEffective) String() string {
	return string(FieldBlocked) + "=" + onOff(e.Blocked) + " " + string(FieldRequestLimited) + "=" + onOff(e.RequestLimited)
}
