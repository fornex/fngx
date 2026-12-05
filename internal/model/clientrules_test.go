// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"strings"
	"testing"
)

// Customer decision 72: built-in limits, bounds of the admin's values and
// no hard-denied directive on the list.
func TestServerClientRules(t *testing.T) {
	var c ServerClientRules
	cfg := c.Config()
	if !c.Allowed() || cfg.MaxBytes != 16<<10 || cfg.MaxDirectives != 100 || cfg.MaxDepth != 3 || cfg.MaxRegexes != 50 {
		t.Errorf("built-in: %+v", cfg)
	}
	n := func(v int) *int { return &v }
	for _, bad := range []ServerClientRules{
		{MaxBytes: n(0)}, {MaxBytes: n(2 << 20)}, {MaxDirectives: n(-1)}, {MaxDepth: n(9)}, {MaxRegexes: n(1001)},
		{ExtraDirectives: &[]string{"proxy_pass"}}, {ExtraDirectives: &[]string{"root"}}, {ExtraDirectives: &[]string{"Bad Name"}},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	ok := ServerClientRules{MaxBytes: n(1024), ExtraDirectives: &[]string{"charset"}}
	if err := ok.Validate(); err != nil || ok.Config().MaxBytes != 1024 || ok.Config().ExtraDirectives[0] != "charset" {
		t.Errorf("valid: %v", err)
	}
	if _, err := ParseServer([]byte(`{"version":1,"client_rules":{"extra_directives":["fastcgi_param"]}}`)); err == nil || !strings.Contains(err.Error(), "fastcgi_param") {
		t.Error("server file with a hard-denied directive accepted")
	}
}
