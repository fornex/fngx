// SPDX-License-Identifier: GPL-3.0-or-later

package nginxtest

import (
	"net"
	"strconv"
	"testing"
)

// TestFreePort checks that the ports are outside the kernel's range of
// ephemeral ports, can be bound for TCP and UDP and are never repeated.
func TestFreePort(t *testing.T) {
	lo, hi := ephemeralRange(t)
	seen := map[int]bool{}
	for range 50 {
		p := FreePort(t)
		if p >= lo && p <= hi {
			t.Errorf("port %d is in the ephemeral range %d-%d", p, lo, hi)
		}
		if seen[p] {
			t.Errorf("port %d returned twice", p)
		}
		seen[p] = true
		addr := ":" + strconv.Itoa(p)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = l.Close()
		c, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
}

// TestPick checks the choice outside a range, at either end, and the
// choice of any port when the range covers them all.
func TestPick(t *testing.T) {
	for _, c := range []struct{ lo, hi, r, want int }{
		{32768, 60999, 0, 1024},
		{32768, 60999, 31743, 32767},
		{32768, 60999, 31744, 61000},
		{32768, 60999, 36279, 65535},
		{32768, 60999, 36280, 1024},
		{10000, 65535, 8975, 9999},
		{10000, 65535, 8976, 1024},
		{1024, 50000, 0, 50001},
		{1024, 65535, 0, 1024},
		{1024, 65535, 64511, 65535},
		{1024, 65535, 64512, 1024},
	} {
		if got := pick(c.lo, c.hi, c.r); got != c.want {
			t.Errorf("pick(%d, %d, %d) = %d, want %d", c.lo, c.hi, c.r, got, c.want)
		}
	}
}
