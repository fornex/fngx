// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/render"
)

func callIndex(s *fakeServer, prefix string) int {
	return slices.IndexFunc(s.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

// M-6: enable creates the workers' account before the rebuild, gives it the
// cache, and after nginx runs with it lets only nginx and root connect to
// Apache's internal ports, kept after "csf -r" by a block in csfpost.sh.
func TestEnableGuard(t *testing.T) {
	r := newRig(t)
	r.srv.write(DefaultPaths().Cache+"/proxy_temp/1/00/0000000001", "")
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	s, p := r.srv, DefaultPaths()
	if !s.users[render.NginxUser] || !r.state(t).NginxUserCreated {
		t.Errorf("account not created: users %v, state %+v", s.users, r.state(t))
	}
	if !slices.Contains(s.chowned, p.Cache) {
		t.Errorf("chowned %v, want %s", s.chowned, p.Cache)
	}
	if !s.guardOn("iptables", "9080,9443") {
		t.Errorf("iptables guard = %+v", s.guard["iptables"])
	}
	if g := s.guard["iptables"]; g != nil && !slices.Equal(g.chain, []string{
		"-m owner --uid-owner 0 -j RETURN",
		"-m owner --uid-owner " + render.NginxUser + " -j RETURN",
		"-p tcp -j REJECT --reject-with tcp-reset",
	}) {
		t.Errorf("chain = %q", g.chain)
	}
	if want := "-p tcp --syn -m addrtype --dst-type LOCAL -m multiport --dports 9080,9443 -j FNGX-APACHE"; s.guard["iptables"].output[0] != want {
		t.Errorf("jump = %q, want %q", s.guard["iptables"].output[0], want)
	}
	if s.guard["ip6tables"] != nil {
		t.Error("ip6tables used without IPv6 in the kernel")
	}
	want := "#!/bin/sh\n" + guardBegin + "\n/usr/local/sbin/fngx guard apply || true\n" + guardEnd + "\n"
	if got := s.read(p.CSFPost); got != want {
		t.Errorf("csfpost.sh = %q, want %q", got, want)
	}
	if !strings.Contains(s.read(p.Unit), "ExecStartPre=-/usr/local/sbin/fngx guard apply\n") {
		t.Errorf("unit does not apply the rule:\n%s", s.read(p.Unit))
	}
	// Order: account, rebuild, chown, nginx, rule.
	user, start, rule, chown := callIndex(s, "useradd"), callIndex(s, "systemctl enable --now -- "+UnitName), callIndex(s, "iptables -w -I OUTPUT"), callIndex(s, "chown")
	if user < 0 || user >= s.rebuildAt[0] || chown < s.rebuildAt[0] || start < chown || rule < start {
		t.Errorf("useradd %d, rebuild %d, chown %d, start %d, rule %d", user, s.rebuildAt[0], chown, start, rule)
	}
	if f, _, err := r.installer(t).Check(ctx); err != nil || slices.ContainsFunc(f, func(x Finding) bool { return x.Code == "apache-guard" }) {
		t.Errorf("check: %v %+v", err, f)
	}

	// A second run leaves one rule, and nothing else to do.
	before := len(s.calls)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if !s.guardOn("iptables", "9080,9443") || s.read(p.CSFPost) != want {
		t.Errorf("after a second install: %+v %q", s.guard["iptables"], s.read(p.CSFPost))
	}
	for _, c := range s.calls[before:] {
		if strings.HasPrefix(c, "useradd") || strings.HasPrefix(c, "iptables -w -I") {
			t.Errorf("second install ran %q", c)
		}
	}

	// disable removes the rule and the file the plugin created.
	if err := r.installer(t).Disable(ctx); err != nil {
		t.Fatal(err)
	}
	if g := s.guard["iptables"]; g.exists || len(g.output) > 0 {
		t.Errorf("rule left after disable: %+v", g)
	}
	if s.has(p.CSFPost) {
		t.Errorf("csfpost.sh left: %q", s.read(p.CSFPost))
	}
	if !s.users[render.NginxUser] {
		t.Error("disable removed the account")
	}
	// uninstall removes the account it created.
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if s.users[render.NginxUser] {
		t.Error("account left after uninstall")
	}
}

// M-6: the block goes into the csfpost.sh CSF runs, keeping the
// administrator's lines, and disable takes out only the block. An account
// that existed before stays on uninstall.
func TestGuardCSFPostOfAdmin(t *testing.T) {
	r := newRig(t)
	s, p := r.srv, DefaultPaths()
	admin := "#!/bin/bash\n/usr/sbin/iptables -A INPUT -s 192.0.2.99 -j ACCEPT"
	s.write(p.CSFPostEtc, admin)
	s.users[render.NginxUser] = true
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	if s.has(p.CSFPost) {
		t.Errorf("created %s, which would shadow %s", p.CSFPost, p.CSFPostEtc)
	}
	if got, want := s.read(p.CSFPostEtc), admin+"\n"+guardBegin+"\n/usr/local/sbin/fngx guard apply || true\n"+guardEnd+"\n"; got != want {
		t.Errorf("csfpost.sh = %q, want %q", got, want)
	}
	if r.state(t).NginxUserCreated || callIndex(s, "useradd") >= 0 {
		t.Error("existing account created again")
	}
	if err := r.installer(t).Disable(ctx); err != nil {
		t.Fatal(err)
	}
	if got := s.read(p.CSFPostEtc); got != admin+"\n" {
		t.Errorf("csfpost.sh after disable = %q", got)
	}
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if !s.users[render.NginxUser] || callIndex(s, "userdel") >= 0 {
		t.Error("uninstall removed an account it did not create")
	}
}

// M-6: with IPv6 the rule goes into ip6tables as well; without CSF there
// is no csfpost.sh.
func TestGuardIPv6NoCSF(t *testing.T) {
	r := newRig(t)
	s, p := r.srv, DefaultPaths()
	s.write(p.IfInet6, "00000000000000000000000000000001 01 80 10 80       lo\n")
	s.write(p.IP6Tables, "")
	if err := s.Remove(p.CSFConf); err != nil {
		t.Fatal(err)
	}
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	if !s.guardOn("iptables", "9080,9443") || !s.guardOn("ip6tables", "9080,9443") {
		t.Errorf("guard = %+v %+v", s.guard["iptables"], s.guard["ip6tables"])
	}
	if s.has(p.CSFPost) || s.has(p.CSFPostEtc) {
		t.Error("csfpost.sh written without CSF")
	}
}

// M-6: a rule that cannot be set fails enable, which is undone: no rule,
// no csfpost.sh, the sites back on Apache.
func TestGuardFailureRollsBack(t *testing.T) {
	r := newRig(t)
	s, p := r.srv, DefaultPaths()
	s.fail["iptables -w -I OUTPUT"] = -1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	if g := s.guard["iptables"]; g.exists || len(g.output) > 0 {
		t.Errorf("rule left: %+v", g)
	}
	if s.has(p.CSFPost) {
		t.Error("csfpost.sh written")
	}
	assertApache(t, s, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
}

// M-6: "guard apply" refuses while the live nginx still runs as nobody,
// replaces a rule for other ports, and removes the rule when the state
// has no internal ports.
func TestGuardApply(t *testing.T) {
	r := newRig(t)
	s, p := r.srv, DefaultPaths()
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	// A rule for the ports of an earlier enable, and a duplicate.
	g := s.guard["iptables"]
	g.output = append(g.output, strings.Replace(g.output[0], "9080,9443", "8080,8443", 1), g.output[0])
	if err := r.installer(t).GuardApply(ctx); err != nil {
		t.Fatal(err)
	}
	if !s.guardOn("iptables", "9080,9443") || strings.Contains(strings.Join(g.output, "\n"), "8080,8443") {
		t.Errorf("after apply: %+v", g)
	}
	// Ports of a later enable replace the rule.
	if err := r.installer(t).applyGuard(ctx, []uint16{8080, 8443}); err != nil || !s.guardOn("iptables", "8080,8443") {
		t.Errorf("other ports: %v %+v", err, g)
	}
	// "csf -r" flushed everything: apply puts it back.
	s.guard["iptables"] = &fakeIPT{}
	if err := r.installer(t).GuardApply(ctx); err != nil || !s.guardOn("iptables", "9080,9443") {
		t.Errorf("after a flush: %v %+v", err, s.guard["iptables"])
	}
	f, _, err := r.installer(t).Check(ctx)
	if err != nil || slices.ContainsFunc(f, func(x Finding) bool { return x.Code == "apache-guard" }) {
		t.Errorf("check with the rule: %v %+v", err, f)
	}
	// Missing rule: the check warns.
	s.guard["iptables"] = &fakeIPT{}
	f, _, err = r.installer(t).Check(ctx)
	if err != nil || !slices.ContainsFunc(f, func(x Finding) bool { return x.Code == "apache-guard" && x.Level == LevelWarning }) {
		t.Errorf("check without the rule: %v %+v", err, f)
	}
	// A live configuration with "user nobody": the rule would cut nginx off.
	s.write(p.Config+"/live/nginx.conf", "user nobody;\n")
	if err := r.installer(t).GuardApply(ctx); !errors.Is(err, errGuardUser) {
		t.Errorf("apply with nobody: %v", err)
	}
	if g := s.guard["iptables"]; g.exists {
		t.Errorf("rule set for nobody: %+v", g)
	}
	// No internal ports in the state: apply removes the rule.
	s.write(p.Config+"/live/nginx.conf", "user "+render.NginxUser+" nobody;\n")
	if err := r.installer(t).GuardApply(ctx); err != nil {
		t.Fatal(err)
	}
	st := r.state(t)
	st.ApacheInternal = nil
	if err := saveState(s, p, st, r.cfg.Now()); err != nil {
		t.Fatal(err)
	}
	if err := r.installer(t).GuardApply(ctx); err != nil {
		t.Fatal(err)
	}
	if g := s.guard["iptables"]; g.exists || len(g.output) > 0 {
		t.Errorf("rule left without ports: %+v", g)
	}
}

func TestWithoutBlock(t *testing.T) {
	in := "#!/bin/sh\na\n" + guardBegin + "\nx\n" + guardEnd + "\nb\n"
	if got := withoutBlock(in); got != "#!/bin/sh\na\nb\n" {
		t.Errorf("got %q", got)
	}
	if got := withoutBlock("no block\n"); got != "no block\n" {
		t.Errorf("got %q", got)
	}
}
