// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"slices"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// Every server-only field of the WHM pages shows its built-in value,
// except those whose unset value is nginx's default or nothing.
func TestServerBuiltinCoversFields(t *testing.T) {
	noValue := []string{
		"client_rules.extra_directives", "firewall.client_header_timeout", "firewall.client_body_timeout",
		"firewall.send_timeout", "firewall.keepalive_timeout", "firewall.keepalive_requests",
		"firewall.bad_user_agents", "firewall.good_user_agents", "firewall.referer_spam", "modsecurity.disabled_rules",
	}
	for _, groups := range [][]Group{ServerPage(), FirewallPage(), ModSecPage()} {
		for _, g := range groups {
			for _, f := range g.Fields {
				if _, ok := f.Setting(); ok {
					continue
				}
				_, ok := ServerBuiltin(f.Key)
				if want := !slices.Contains(noValue, f.Key); ok != want {
					t.Errorf("ServerBuiltin(%q) ok = %v, want %v", f.Key, ok, want)
				}
			}
		}
	}
}

func TestServerBuiltinValues(t *testing.T) {
	for key, want := range map[string]string{
		"cache.zone_mb":                 "1",
		"cache.proxy":                   Off,
		"tls.protocols":                 "TLSv1.2, TLSv1.3",
		"firewall.req_ip_rate":          string(model.BuiltinFwReqIPRate),
		"client_rules.max_bytes":        "16384",
		"modsecurity.inbound_threshold": "5",
	} {
		v, ok := ServerBuiltin(key)
		if got := Format(v); !ok || got != want {
			t.Errorf("ServerBuiltin(%q) = %q, %v; want %q", key, got, ok, want)
		}
	}
	if _, ok := ServerBuiltin("mode"); ok {
		t.Error("a per-domain setting has a server built-in")
	}
}
