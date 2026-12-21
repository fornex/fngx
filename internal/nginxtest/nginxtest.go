// SPDX-License-Identifier: GPL-3.0-or-later

// Package nginxtest has helpers for the tests that run a real nginx: ports
// for its servers and starting it.
package nginxtest

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The ports FreePort chooses from: the unprivileged ones.
const (
	minPort = 1024
	maxPort = 65535
)

var (
	usedMu sync.Mutex
	used   = map[int]bool{}
)

// FreePort returns a port that was free a moment ago for TCP and UDP on
// every address. nginx binds it later, after rendering and "nginx -t",
// seconds under load. A port the kernel chose for a listener on port 0
// would be in its range of ephemeral ports, which it gives meanwhile to UDP
// sockets and to listeners on port 0 of other test processes, and nginx
// then fails to bind it. So the port is taken from outside that range, at
// random, so that test processes running at the same time rarely choose the
// same one. FreePort never returns a port it returned before in this
// process: two roles on one port make a test fail.
func FreePort(t testing.TB) int {
	t.Helper()
	lo, hi := ephemeralRange(t)
	if lo <= minPort && hi >= maxPort {
		t.Logf("the ephemeral ports %d-%d cover every port: nginx may fail to bind a port the kernel gives to another socket", lo, hi)
	}
	usedMu.Lock()
	defer usedMu.Unlock()
	for range 1000 {
		r, err := rand.Int(rand.Reader, big.NewInt(1<<62))
		if err != nil {
			t.Fatal(err)
		}
		p := pick(lo, hi, int(r.Int64()))
		if !used[p] && free(p) {
			used[p] = true
			return p
		}
	}
	t.Fatal("no free port")
	return 0
}

// ephemeralRange returns the range of ports the kernel chooses from for
// port 0: ip_local_port_range on Linux, elsewhere the IANA range
// 49152-65535, macOS's default.
func ephemeralRange(t testing.TB) (lo, hi int) {
	t.Helper()
	if runtime.GOOS != "linux" {
		return 49152, maxPort
	}
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Sscan(string(data), &lo, &hi); err != nil {
		t.Fatalf("ip_local_port_range %q: %v", data, err)
	}
	return lo, hi
}

// pick maps r, a random number not below 0, to a port outside lo-hi, or
// to any port if lo-hi covers them all.
func pick(lo, hi, r int) int {
	below, above := max(lo-minPort, 0), max(maxPort-hi, 0)
	if below+above == 0 {
		return minPort + r%(maxPort-minPort+1)
	}
	k := r % (below + above)
	if k < below {
		return minPort + k
	}
	return hi + 1 + k - below
}

// free reports whether port p can be bound for TCP and UDP on every
// address: nginx listens on the https port for both (HTTP/3).
func free(p int) bool {
	addr := ":" + strconv.Itoa(p)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = l.Close()
	c, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// Start starts cmd, an nginx in the foreground ("daemon off"), and waits
// until it is ready: until pidFile names it, which nginx writes only after
// it has bound every listening socket. A port that accepts connections is
// no sign: while nginx retries a busy port for about 2.5 seconds, the
// ports it has bound already accept, and then it exits. Start returns an
// error if nginx exits first or is not ready within 10 seconds. nginx is
// stopped when the test ends; if the test failed, its output and the error
// log errLog are logged.
func Start(t testing.TB, cmd *exec.Cmd, errLog, pidFile string) error {
	t.Helper()
	out := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = out, out
	// Workers outlive a killed master and keep its output open: stop
	// waiting for them.
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	// out may be read only after Wait has returned: until then the copy
	// from nginx's pipe writes to it.
	exited := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
		if t.Failed() {
			log, _ := os.ReadFile(errLog) //nolint:gosec // test file
			t.Logf("nginx output:\n%s\nerror log:\n%s", out, log)
		}
	})
	pid := strconv.Itoa(cmd.Process.Pid)
	deadline := time.After(10 * time.Second)
	for {
		select {
		case <-exited:
			return fmt.Errorf("nginx exited before it was ready: %w", waitErr)
		case <-deadline:
			return errors.New("nginx did not write its PID file within 10 seconds")
		case <-time.After(50 * time.Millisecond):
		}
		if data, err := os.ReadFile(pidFile); err == nil && strings.TrimSpace(string(data)) == pid { //nolint:gosec // test file
			return nil
		}
	}
}
