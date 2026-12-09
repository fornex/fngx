// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"path"
	"strings"
	"testing"
)

// N-8: install writes and starts the relay; the rebuild sees it.
func TestInstallStartsDomLogRelay(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	s, p := r.srv, DefaultPaths()
	for _, name := range []string{DomLogSocketName, DomLogServiceName} {
		if u := s.units[name]; u == nil || !u.active || !u.enabled {
			t.Errorf("%s = %+v", name, u)
		}
	}
	sock := s.read(path.Join(p.SystemdDir, DomLogSocketName))
	for _, want := range []string{"ListenDatagram=" + p.DomLogSocket + "\n", "SocketMode=0660\n", "PassCredentials=yes\n"} {
		if !strings.Contains(sock, want) {
			t.Errorf("socket unit lacks %q:\n%s", want, sock)
		}
	}
	if svc := s.read(path.Join(p.SystemdDir, DomLogServiceName)); !strings.Contains(svc, "ExecStart="+p.Program+" domlog\n") {
		t.Errorf("service unit:\n%s", svc)
	}
	if !DomLogInstalled(s, p.SystemdDir) {
		t.Error("DomLogInstalled = false")
	}
}

// N-8: an upgraded program restarts the relay, so it runs the new code;
// an unchanged one is left alone (TestInstallTwiceChangesNothing).
func TestInstallUpgradeRestartsDomLogRelay(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	s, p := r.srv, DefaultPaths()
	s.write(p.Program, "program v2")
	before := s.called("systemctl restart -- " + DomLogServiceName)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, r.out)
	}
	if s.called("systemctl restart -- "+DomLogServiceName) != before+1 {
		t.Error("relay not restarted after an upgrade")
	}
	if u := s.units[DomLogServiceName]; u.runs != "program v2" {
		t.Errorf("relay runs %q", u.runs)
	}
}

// N-8: uninstall stops and removes the relay.
func TestUninstallRemovesDomLogRelay(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, r.out)
	}
	s, p := r.srv, DefaultPaths()
	for _, name := range []string{DomLogSocketName, DomLogServiceName} {
		if s.has(path.Join(p.SystemdDir, name)) {
			t.Errorf("%s left behind", name)
		}
		if u := s.units[name]; u != nil && (u.active || u.enabled) {
			t.Errorf("%s = %+v", name, u)
		}
	}
	if DomLogInstalled(s, p.SystemdDir) {
		t.Error("DomLogInstalled = true")
	}
}

// Review N-8: a failed upgrade leaves a relay that ran before running,
// since nginx may still send to it.
func TestFailedUpgradeKeepsDomLogRelay(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	s, p := r.srv, DefaultPaths()
	s.write(p.Program, "program v2")
	s.write(p.Nginx, "nginx binary v2")
	s.fail["nginx -t -q"] = 1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("upgrade succeeded")
	}
	for _, name := range []string{DomLogSocketName, DomLogServiceName} {
		if u := s.units[name]; u == nil || !u.active || !u.enabled {
			t.Errorf("%s = %+v", name, u)
		}
	}
}

// Review N-8: a failed first install stops the relay it started.
func TestFailedInstallStopsDomLogRelay(t *testing.T) {
	r := newRig(t)
	s := r.srv
	s.fail["iptables -w -I OUTPUT"] = -1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	for _, name := range []string{DomLogSocketName, DomLogServiceName} {
		if u := s.units[name]; u != nil && (u.active || u.enabled) {
			t.Errorf("%s = %+v", name, u)
		}
	}
}
