// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"net/netip"
	"testing"
)

// TestApacheListensFamily: an unspecified Listen address covers only its
// own family. cPanel's Apache has IPv4-mapped addresses disabled, so
// "Listen [::]:port" alone takes no IPv4 connections (observed on the
// test server, docs/testing/server-checks-2.md, M-6).
func TestApacheListensFamily(t *testing.T) {
	ap := netip.MustParseAddrPort
	v4 := ap("192.0.2.10:9080")
	v6 := ap("[2001:db8::10]:9080")
	cases := []struct {
		name   string
		listen []netip.AddrPort
		v4, v6 bool
	}{
		{"unknown: everywhere", nil, true, true},
		{"IPv6 wildcard only", []netip.AddrPort{ap("[::]:9080")}, false, true},
		{"IPv4 wildcard only", []netip.AddrPort{ap("0.0.0.0:9080")}, true, false},
		{"both wildcards (cPanel default)", []netip.AddrPort{ap("0.0.0.0:9080"), ap("[::]:9080")}, true, true},
		{"reserved addresses: listed IPv4 and IPv6 wildcard", []netip.AddrPort{ap("127.0.0.1:9080"), ap("198.51.100.1:9080"), ap("[::]:9080")}, false, true},
		{"the address itself", []netip.AddrPort{ap("192.0.2.10:9080")}, true, false},
		{"other port", []netip.AddrPort{ap("0.0.0.0:9443"), ap("[::]:9443")}, false, false},
	}
	for _, c := range cases {
		a := &Apache{Listen: c.listen}
		if got := a.listens(v4); got != c.v4 {
			t.Errorf("%s: listens(%s) = %v, want %v", c.name, v4, got, c.v4)
		}
		if got := a.listens(v6); got != c.v6 {
			t.Errorf("%s: listens(%s) = %v, want %v", c.name, v6, got, c.v6)
		}
	}
}
