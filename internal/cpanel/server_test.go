// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"net/netip"
	"slices"
	"testing"
)

func TestListenAddrs(t *testing.T) { // A-1: does Apache listen on a vhost's address
	ap := netip.MustParseAddrPort
	for name, c := range map[string]struct {
		conf string
		want []netip.AddrPort
	}{
		// Tweak Settings apache_port=0.0.0.0:9080 (observed).
		"any": {"Listen 0.0.0.0:9080\nListen [::]:9080\n<IfModule ssl_module>\n    Listen 0.0.0.0:9443\n</IfModule>\n",
			[]netip.AddrPort{ap("0.0.0.0:9080"), ap("[::]:9080"), ap("0.0.0.0:9443")}},
		// apache_port=<address>:9080 (observed).
		"address": {"Listen 192.0.2.10:9080\nListen 127.0.0.1:9080\nListen [::]:9080\n",
			[]netip.AddrPort{ap("192.0.2.10:9080"), ap("127.0.0.1:9080"), ap("[::]:9080")}},
		"bare port":   {"listen \"80\" http\n", []netip.AddrPort{ap("0.0.0.0:80"), ap("[::]:80")}},
		"mapped":      {"Listen [::ffff:192.0.2.10]:80\n", []netip.AddrPort{ap("192.0.2.10:80")}},
		"comment":     {"# Listen 192.0.2.99:80\nListen 0.0.0.0:80\n", []netip.AddrPort{ap("0.0.0.0:80")}},
		"none":        {"ServerName x\n", nil},
		"host name":   {"Listen 0.0.0.0:80\nListen example.com:80\n", nil},
		"port 0":      {"Listen 0.0.0.0:0\n", nil},
		"zone":        {"Listen [fe80::1%eth0]:80\n", nil},
		"bad port":    {"Listen 99999\n", nil},
		"missing arg": {"Listen\nListen 0.0.0.0:80\n", []netip.AddrPort{ap("0.0.0.0:80")}},
	} {
		if got := listenAddrs([]byte(c.conf)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
