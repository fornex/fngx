// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"slices"

	"github.com/fornex/fngx/internal/userrules"
)

// ServerClientRules holds the server's settings of the clients' own nginx
// rules (T-7, customer decision 72). A nil field takes the built-in value.
type ServerClientRules struct {
	// Enabled lets clients write rules for their domains; off hides the
	// cPanel page and leaves the stored rules out of the configuration.
	Enabled *bool `json:"enabled,omitempty"`
	// MaxBytes, MaxDirectives, MaxDepth and MaxRegexes bound the rules of
	// one domain when the client saves them.
	MaxBytes      *int `json:"max_bytes,omitempty"`
	MaxDirectives *int `json:"max_directives,omitempty"`
	MaxDepth      *int `json:"max_depth,omitempty"`
	MaxRegexes    *int `json:"max_regexes,omitempty"`
	// ExtraDirectives are simple directives the admin adds to the
	// built-in list; names on the hard-deny list cannot be added (T-8).
	ExtraDirectives *[]string `json:"extra_directives,omitempty"`
}

// Built-in client rule limits (customer decision 72).
const (
	BuiltinClientRulesEnabled  = true
	BuiltinClientRulesBytes    = 16 << 10
	BuiltinClientRulesDirs     = 100
	BuiltinClientRulesDepth    = 3
	BuiltinClientRulesRegexes  = 50
	maxClientRulesExtraEntries = 200
)

// Allowed reports whether clients may write rules.
func (c ServerClientRules) Allowed() bool {
	if c.Enabled == nil {
		return BuiltinClientRulesEnabled
	}
	return *c.Enabled
}

// Extra returns the admin's extra directives.
func (c ServerClientRules) Extra() []string {
	if c.ExtraDirectives == nil {
		return nil
	}
	return slices.Clone(*c.ExtraDirectives)
}

// Config returns the validator configuration of a client's save.
func (c ServerClientRules) Config() userrules.Config {
	get := func(p *int, def int) int {
		if p == nil {
			return def
		}
		return *p
	}
	return userrules.Config{
		ExtraDirectives: c.Extra(),
		MaxBytes:        get(c.MaxBytes, BuiltinClientRulesBytes),
		MaxDirectives:   get(c.MaxDirectives, BuiltinClientRulesDirs),
		MaxDepth:        get(c.MaxDepth, BuiltinClientRulesDepth),
		MaxRegexes:      get(c.MaxRegexes, BuiltinClientRulesRegexes),
	}
}

// Validate checks every value that is set.
func (c ServerClientRules) Validate() error {
	errs := []error{
		checkInt("client_rules.max_bytes", c.MaxBytes, 1, userrules.CeilingMaxBytes),
		checkInt("client_rules.max_directives", c.MaxDirectives, 1, userrules.CeilingMaxDirectives),
		checkInt("client_rules.max_depth", c.MaxDepth, 1, userrules.CeilingMaxDepth),
		checkInt("client_rules.max_regexes", c.MaxRegexes, 1, userrules.CeilingMaxRegexes),
	}
	if c.ExtraDirectives != nil {
		if len(*c.ExtraDirectives) > maxClientRulesExtraEntries {
			errs = append(errs, invalid("client_rules.extra_directives", "", "too many entries"))
		}
		if _, err := userrules.New(userrules.Config{ExtraDirectives: *c.ExtraDirectives}); err != nil {
			errs = append(errs, invalid("client_rules.extra_directives", "", err.Error()))
		}
	}
	return errors.Join(errs...)
}
