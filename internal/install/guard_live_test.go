// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"

	"github.com/fornex/fngx/internal/render"
)

// TestGuardLive puts the rule into the real iptables and ip6tables and
// connects to a local port as root, as nginx's account and as "nobody"
// (M-6). It changes the firewall of the machine, so it runs only with
// FNGX_GUARD_LIVE set, as root (CI does this on its throwaway runner).
func TestGuardLive(t *testing.T) {
	if os.Getenv("FNGX_GUARD_LIVE") == "" {
		t.Skip("set FNGX_GUARD_LIVE=1 and run as root; it changes the firewall")
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Fatal("needs Linux and root")
	}
	if _, err := user.Lookup(render.NginxUser); err != nil {
		// The test's own account: the group "nobody" of cPanel servers
		// does not exist everywhere (Ubuntu has "nogroup").
		if out, err := exec.Command("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", render.NginxUser).CombinedOutput(); err != nil { //nolint:gosec // fixed test command
			t.Fatalf("useradd: %v: %s", err, out)
		}
		t.Cleanup(func() { _ = exec.Command("userdel", render.NginxUser).Run() }) //nolint:gosec // fixed test command
	}

	ln4, port := listen(t, "tcp4", "0.0.0.0:0")
	defer func() { _ = ln4.Close() }()
	ipv6 := true
	ln6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		t.Logf("no IPv6 loopback, only IPv4 is checked: %v", err)
		ipv6 = false
	} else {
		defer func() { _ = ln6.Close() }()
	}

	dir := t.TempDir()
	p := DefaultPaths()
	p.Config = filepath.Join(dir, "config")
	p.State = filepath.Join(dir, "state")
	in := &Installer{cfg: Config{}, sys: Host{}, p: p}
	if err := in.sys.WriteFile(filepath.Join(p.Config, "live", "nginx.conf"), []byte("user "+render.NginxUser+" nobody;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := in.GuardRemove(ctx); err != nil {
			t.Errorf("remove: %v", err)
		}
	})
	if err := in.applyGuard(ctx, []uint16{uint16(port), 1}); err != nil { //nolint:gosec // port from the kernel
		t.Fatal(err)
	}
	// Twice: the second run replaces nothing and adds no duplicate.
	if err := in.applyGuard(ctx, []uint16{uint16(port), 1}); err != nil { //nolint:gosec // port from the kernel
		t.Fatal(err)
	}
	tools, err := in.guardTools()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools {
		out, err := exec.Command(tool, "-w", "-S", "OUTPUT").Output() //nolint:gosec // fixed test command
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s -S OUTPUT:\n%s", tool, out)
	}

	// The loopback addresses and an address of a network interface, like
	// the server address Apache listens on.
	addrs := []string{"127.0.0.1"}
	if a := interfaceAddr(); a != "" {
		addrs = append(addrs, a)
	} else {
		t.Log("no non-loopback IPv4 address; only loopback is checked")
	}
	if ipv6 {
		addrs = append(addrs, "::1")
	}
	for _, a := range addrs {
		for _, c := range []struct {
			who  string
			want bool
		}{{"root", true}, {render.NginxUser, true}, {"nobody", false}} {
			if got := dialAs(t, c.who, a, port); got != c.want {
				t.Errorf("%s to [%s]:%d: connected %t, want %t", c.who, a, port, got, c.want)
			}
		}
	}
	if !in.guardPresent(ctx, []uint16{uint16(port), 1}) { //nolint:gosec // port from the kernel
		t.Error("guardPresent = false with the rule in place")
	}

	if err := in.GuardRemove(ctx); err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if !dialAs(t, "nobody", a, port) {
			t.Errorf("nobody to [%s]:%d refused after the rule was removed", a, port)
		}
	}
}

func listen(t *testing.T, network, addr string) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln, ln.Addr().(*net.TCPAddr).Port
}

// dialAs connects to addr:port from a shell running as the account.
func dialAs(t *testing.T, account, addr string, port int) bool {
	t.Helper()
	u, err := user.Lookup(account)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	cmd := exec.Command("bash", "-c", fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", addr, port)) //nolint:gosec // fixed test command
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	return cmd.Run() == nil
}

// interfaceAddr returns an IPv4 address of this machine that is not a
// loopback one, or "".
func interfaceAddr() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	return ""
}
