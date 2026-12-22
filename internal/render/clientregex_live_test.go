// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
)

// TestClientRegexLimitLive sends a crafted URI to a client regex that the
// validator accepts but that backtracks polynomially (Q-6). Without the
// match limit of userrules.Rules.ConfigText nginx spends about 0.13 s of a
// worker on such a request before PCRE2 gives up (measured with nginx
// 1.29); with it, a few milliseconds. The workers serve every site of the
// server, so the time per request is what an attacker multiplies.
func TestClientRegexLimitLive(t *testing.T) {
	te := newTestEnv(t)
	r := newRenderer(t)
	s := te.baseServer()
	d := te.domain("regex.example", model.ModeNginx)
	d.Client = parseClientRules(t, `location ~ "^/.*a.*a.*a.*a.*a.*a.*a.*a.*a.*a.*a.*b$" { return 403; }
rewrite ^/old/(.*)$ /new/$1 permanent;
location ~* \.TXT$ { return 418; }
`)
	te.prepare(t, &d)
	res, err := r.All(&s, []Domain{d})
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)
	h := httpClient("127.0.0.1")
	url := func(p string) string { return fmt.Sprintf("http://regex.example:%d%s", te.httpPort, p) }

	// The limit leaves the rules working: captures keep their numbers,
	// case-insensitive locations still match.
	if resp := get(t, h, url("/old/x")); resp.status != 301 || !strings.HasSuffix(resp.location, "/new/x") {
		t.Errorf("rewrite with a capture: got %d %q", resp.status, resp.location)
	}
	expect(t, h, url("/a/b.txt"), 418, "")
	expect(t, h, url("/"+strings.Repeat("a", 11)+"b"), 403, "")

	// 8000 characters: the request line still fits nginx's default
	// 8 KB header buffer.
	crafted := url("/" + strings.Repeat("a", 8000))
	if resp := get(t, h, crafted); resp.status != 500 {
		t.Errorf("crafted URI: got %d, want 500 (the match limit fails the match)", resp.status)
	}
	log, _ := os.ReadFile(filepath.Join(te.work, "logs", "error.log"))
	if !strings.Contains(string(log), "pcre2_match() failed: -47") && !strings.Contains(string(log), "pcre_exec() failed: -8") {
		t.Errorf("no match limit error in the error log:\n%s", log)
	}

	// PCRE2's own limit fails the match the same way, only later, so the
	// time tells the two apart. On Linux it is the CPU time of the
	// workers: the time until the answer also counts the waits for a CPU,
	// which reach a hundred milliseconds and more when other processes
	// keep the CPUs busy. Other systems have no /proc and keep that time.
	var used time.Duration
	measure := "the time until the answer"
	if runtime.GOOS == "linux" {
		measure = "the workers' CPU time"
		before := workerCPU(t, te)
		get(t, h, crafted)
		used = workerCPU(t, te) - before
	} else {
		start := time.Now()
		get(t, h, crafted)
		used = time.Since(start)
	}
	if used > 50*time.Millisecond {
		t.Errorf("crafted URI took %s (%s), want well under 50ms: the match limit is not in effect", used, measure)
	}
}

// workerCPU returns the CPU time the worker processes of te's nginx have
// used: the children of the master in the PID file, with their time on a
// CPU in nanoseconds from /proc/PID/schedstat.
func workerCPU(t *testing.T, te *testEnv) time.Duration {
	t.Helper()
	b, err := os.ReadFile(te.exec.PIDFile)
	if err != nil {
		t.Fatal(err)
	}
	master := strings.TrimSpace(string(b))
	procs, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var total time.Duration
	workers := 0
	for _, p := range procs {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", p.Name(), "stat"))
		if err != nil {
			continue // ended meanwhile: other tests run processes too
		}
		// The parent is the second field after the name, which is in
		// parentheses and may contain spaces.
		f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(f) < 2 || f[1] != master {
			continue
		}
		sched, err := os.ReadFile(filepath.Join("/proc", p.Name(), "schedstat"))
		if err != nil {
			t.Fatal(err)
		}
		var ns int64
		if _, err := fmt.Sscan(string(sched), &ns); err != nil {
			t.Fatalf("%s/schedstat: %v", p.Name(), err)
		}
		total += time.Duration(ns)
		workers++
	}
	// A kernel without scheduler statistics shows zeros.
	if workers == 0 || total == 0 {
		t.Fatalf("no CPU time of nginx %s's workers in /proc (%d found)", master, workers)
	}
	return total
}
