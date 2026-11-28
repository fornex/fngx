// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"strings"
	"testing"
)

func TestCSFListHas(t *testing.T) {
	list := "20,21,80,443,2077, 2078 ,49152:65534"
	for port, want := range map[uint16]bool{80: true, 2078: true, 49152: true, 60000: true, 65534: true, 9080: false, 65535: false, 22: false} {
		if got := csfListHas(list, port); got != want {
			t.Errorf("port %d: %t", port, got)
		}
	}
}

func firewallMsgs(f Findings, l Level) string {
	var b strings.Builder
	for _, x := range f {
		if x.Level == l {
			b.WriteString(x.Msg + "\n")
		}
	}
	return b.String()
}

// U-17, decision 30: the installer warns when Apache's ports are open.
func TestCheckFirewall(t *testing.T) {
	p := DefaultPaths()
	t.Run("csf closed", func(t *testing.T) {
		s := newFakeServer(t)
		f := checkFirewall(ctx, s, p, 9080, 9443)
		if w := firewallMsgs(f, LevelWarning); w != "" {
			t.Errorf("warnings:\n%s", w)
		}
	})
	t.Run("csf open", func(t *testing.T) {
		s := newFakeServer(t)
		s.write(p.CSFConf, "TESTING = \"1\"\nTCP_IN = \"80,443,9000:9100\"\nIPV6 = \"1\"\nTCP6_IN = \"80,443,9443\"\n")
		w := firewallMsgs(checkFirewall(ctx, s, p, 9080, 9443), LevelWarning)
		for _, want := range []string{"testing mode", "9080 is open in CSF TCP_IN", "9443 is open in CSF TCP6_IN"} {
			if !strings.Contains(w, want) {
				t.Errorf("no %q in:\n%s", want, w)
			}
		}
		if strings.Contains(w, "9443 is open in CSF TCP_IN") {
			t.Errorf("9443 reported in TCP_IN:\n%s", w)
		}
	})
	t.Run("accept all rule", func(t *testing.T) {
		// The test server: TCP_IN closed, but "-A ALLOWIN -j ACCEPT".
		s := newFakeServer(t)
		s.iptables = "-P INPUT DROP\n-N ALLOWIN\n-A ALLOWIN -j ACCEPT\n-A ALLOWIN -s 192.0.2.1/32 ! -i lo -p tcp -j ACCEPT\n"
		w := firewallMsgs(checkFirewall(ctx, s, p, 9080, 9443), LevelWarning)
		if !strings.Contains(w, `iptables rule "-A ALLOWIN -j ACCEPT" accepts connections`) || strings.Contains(w, "192.0.2.1") {
			t.Errorf("warnings:\n%s", w)
		}
	})
	t.Run("no firewall", func(t *testing.T) {
		s := newFakeServer(t)
		s.units["csf.service"].active = false
		w := firewallMsgs(checkFirewall(ctx, s, p, 9080, 9443), LevelWarning)
		if !strings.Contains(w, "no active firewall found") {
			t.Errorf("warnings:\n%s", w)
		}
	})
	t.Run("firewalld", func(t *testing.T) {
		s := newFakeServer(t)
		s.units["csf.service"].active = false
		s.units["firewalld.service"] = &fakeUnit{loaded: true, active: true}
		f := checkFirewall(ctx, s, p, 9080, 9443)
		if w := firewallMsgs(f, LevelWarning); w != "" {
			t.Errorf("warnings:\n%s", w)
		}
		if !strings.Contains(firewallMsgs(f, LevelInfo), "firewalld is active") {
			t.Errorf("findings: %+v", f)
		}
	})
}

func TestOpenRules(t *testing.T) {
	rules := `-P INPUT DROP
-A INPUT -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -i eth0 -j ACCEPT
-A INPUT ! -i lo -p tcp -m tcp --dport 9080 -j ACCEPT
-A INPUT ! -i lo -p tcp -m multiport --dports 20,21,9000:9500 -j ACCEPT
-A INPUT -s 192.0.2.1/32 -p tcp -m tcp --dport 9080 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p udp -j ACCEPT
-A OTHER -j ACCEPT
-A ALLOWIN -p tcp -j DROP
`
	got := openRules([]byte(rules), []uint16{9080, 9443})
	want := []string{
		"-A INPUT -j ACCEPT",
		"-A INPUT -i eth0 -j ACCEPT",
		"-A INPUT ! -i lo -p tcp -m tcp --dport 9080 -j ACCEPT",
		"-A INPUT ! -i lo -p tcp -m multiport --dports 20,21,9000:9500 -j ACCEPT",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestUFWRanges(t *testing.T) {
	s := newFakeServer(t)
	s.units["csf.service"].active = false
	s.ufw = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n9000:9100/tcp              ALLOW       Anywhere\n9443/udp                   ALLOW       Anywhere\n9000:9100/tcp (v6)         ALLOW       Anywhere (v6)\n"
	w := firewallMsgs(checkFirewall(ctx, s, DefaultPaths(), 9080, 9443), LevelWarning)
	if strings.Count(w, "9080 is open in ufw") != 1 || strings.Contains(w, "9443") {
		t.Errorf("warnings:\n%s", w)
	}
}
