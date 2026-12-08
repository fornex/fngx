// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// restarts counts the Apache restarts the installer ran itself.
func restarts(s *fakeServer) int {
	n := 0
	for _, c := range s.calls {
		if strings.HasPrefix(c, "restartsrv_httpd") {
			n++
		}
	}
	return n
}

// cPanel queues its own Apache restart on a Tweak Settings change of the
// ports. enable and disable wait for it instead of restarting Apache at
// the same time: the two restarts raced on a server with 400 domains and
// left ports 80 and 443 without a web server for two minutes.
func TestQueuedApacheRestartIsNotDoubled(t *testing.T) {
	r := newRig(t)
	r.srv.tweakQueues = true
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
	if n := restarts(r.srv); n != 0 {
		t.Errorf("enable restarted Apache %d times besides cPanel's queue; calls:\n%s", n, strings.Join(r.srv.calls, "\n"))
	}
	if r.srv.queueRestarts != 1 || !r.srv.remoteIPAtRestart[len(r.srv.remoteIPAtRestart)-1] {
		t.Errorf("queue restarts = %d, mod_remoteip file at restarts = %v", r.srv.queueRestarts, r.srv.remoteIPAtRestart)
	}
	if !r.srv.units[UnitName].active {
		t.Error("nginx is not running")
	}

	if err := r.installer(t).Disable(ctx); err != nil {
		t.Fatalf("disable: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
	if n := restarts(r.srv); n != 0 {
		t.Errorf("disable restarted Apache %d times besides cPanel's queue", n)
	}
	if r.srv.queueRestarts != 2 || r.srv.remoteIPAtRestart[len(r.srv.remoteIPAtRestart)-1] {
		t.Errorf("queue restarts = %d, mod_remoteip file at restarts = %v", r.srv.queueRestarts, r.srv.remoteIPAtRestart)
	}
}

// A rebuild cPanel queued after its restart does not hold enable up.
func TestQueuedRebuildAfterRestart(t *testing.T) {
	r := newRig(t)
	r.srv.tweakQueues, r.srv.queueTrailing = true, true
	slept := 0
	r.cfg.Sleep = func(context.Context, time.Duration) error { slept++; return nil }
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
	if n := restarts(r.srv); n != 0 || slept > 5 {
		t.Errorf("restarts = %d, slept %d s", n, slept)
	}
}

// The wait has an end: a queue that never runs the task, or that finishes
// without moving Apache, ends in a restart of ours.
func TestQueuedApacheRestartFallback(t *testing.T) {
	for _, tc := range []struct {
		name          string
		stuck, noMove bool
		sleeps        int
	}{
		{name: "stuck", stuck: true, sleeps: apacheQueueWaitTries},
		// After the queue is done, only the grace for Apache's ports.
		{name: "no move", noMove: true, sleeps: apacheWaitTries},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.srv.tweakQueues = true
			r.srv.queueStuck, r.srv.queueNoMove = tc.stuck, tc.noMove
			slept := 0
			r.cfg.Sleep = func(context.Context, time.Duration) error { slept++; return nil }
			if _, err := r.installer(t).Install(ctx); err != nil {
				t.Fatalf("install: %v\n%s", err, r.out)
			}
			assertApache(t, r.srv, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
			if n := restarts(r.srv); n != 1 {
				t.Errorf("restarts = %d, want 1", n)
			}
			if tc.noMove && r.srv.racedRestarts != 0 {
				t.Errorf("restarted Apache while cPanel's task was queued")
			}
			if slept < tc.sleeps || slept > tc.sleeps+5 {
				t.Errorf("slept %d s, want %d to %d", slept, tc.sleeps, tc.sleeps+5)
			}
		})
	}
}

// A rollback after the move gives Apache its ports back through the same
// wait.
func TestQueuedApacheRestartRollback(t *testing.T) {
	r := newRig(t)
	r.srv.tweakQueues = true
	r.srv.units[UnitName] = &fakeUnit{startFails: true}
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
	// The undo of the mod_remoteip file restarts Apache once more, after
	// cPanel's task: never at the same time.
	if r.srv.racedRestarts != 0 || r.srv.queueRestarts != 2 {
		t.Errorf("restarts during a queued task = %d, queue restarts = %d", r.srv.racedRestarts, r.srv.queueRestarts)
	}
}

// The way back to Apache when a new nginx does not start (restoreApache)
// waits for cPanel's restart as well.
func TestQueuedApacheRestartUpgradeFallback(t *testing.T) {
	r := newRig(t)
	r.srv.tweakQueues = true
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.srv.write(DefaultPaths().Nginx, "nginx binary v2")
	r.srv.units[UnitName].startFails = true
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("upgrade succeeded")
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
	if r.srv.racedRestarts != 0 || r.srv.queueRestarts != 2 {
		t.Errorf("restarts during a queued task = %d, queue restarts = %d", r.srv.racedRestarts, r.srv.queueRestarts)
	}
}

// A move that failed halfway is undone, and the rollback waits for the
// restart cPanel queued meanwhile before it returns.
func TestPartialMoveWaitsForQueue(t *testing.T) {
	r := newRig(t)
	r.srv.tweakQueues = true
	r.srv.fail["whmapi1 --output=json set_tweaksetting key="+keyApacheSSLPort] = 1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	if r.srv.queueTicks != 0 || r.srv.racedRestarts != 0 {
		t.Errorf("queue ticks left = %d, restarts during a queued task = %d", r.srv.queueTicks, r.srv.racedRestarts)
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
}

// Cancelling during the wait stops it; the rollback still runs.
func TestQueuedApacheRestartCancel(t *testing.T) {
	r := newRig(t)
	r.srv.tweakQueues, r.srv.queueStuck = true, true
	c, cancel := context.WithCancel(ctx)
	r.cfg.Sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		return ctx.Err()
	}
	_, err := r.installer(t).Install(c)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if r.srv.tweaks[keyApachePort] != "0.0.0.0:80" {
		t.Errorf("tweak settings not rolled back: %v", r.srv.tweaks)
	}
}

// Without a readable queue the installer restarts Apache itself, as it
// did before.
func TestUnreadableQueueRestartsApache(t *testing.T) {
	r := newRig(t)
	r.srv.write(DefaultPaths().ServersQueue, "not json")
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
	if n := restarts(r.srv); n != 1 {
		t.Errorf("restarts = %d, want 1", n)
	}
}

func TestParseApacheTasks(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		want       apacheTasks
		err        bool
	}{
		{name: "empty", data: fakeQueue()},
		{name: "deferred restart", data: fakeQueue(`{"_command":"apache_restart","_args":["--force"]}`), want: apacheTasks{restart: true}},
		{name: "deferred rebuild", data: fakeQueue(`{"_command":"build_apache_conf"}`), want: apacheTasks{rebuild: true}},
		{name: "other tasks", data: fakeQueue(`{"_command":"userdata_update"}`, `{"_command":"reloaddovecot"}`)},
		{name: "running", data: `["TaskQueue","3",{"waiting_queue":[],"processing_queue":[{"_command":"apache_restart"}],"deferral_queue":[]}]`, want: apacheTasks{restart: true}},
		{name: "waiting", data: `["TaskQueue","3",{"waiting_queue":[{"_command":"build_apache_conf"}],"processing_queue":[{"_command":"apache_restart"}],"deferral_queue":[]}]`, want: apacheTasks{restart: true, rebuild: true}},
		{name: "not json", data: "{", err: true},
		{name: "other kind", data: `["Other","3",{"waiting_queue":[],"processing_queue":[],"deferral_queue":[]}]`, err: true},
		{name: "missing queue", data: `["TaskQueue","3",{"waiting_queue":[],"processing_queue":[]}]`, err: true},
		{name: "short", data: `["TaskQueue"]`, err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseApacheTasks([]byte(tc.data))
			if (err != nil) != tc.err || got != tc.want {
				t.Errorf("got %+v, %v; want %+v, error %t", got, err, tc.want, tc.err)
			}
		})
	}
}
