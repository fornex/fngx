// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// domainJSON is the documented JSON output of "domain" (docs/domain-state.md).
type domainJSON struct {
	OK             bool            `json:"ok"`
	Error          string          `json:"error"`
	Domain         string          `json:"domain"`
	User           string          `json:"user"`
	Mode           string          `json:"mode"`
	Blocked        *bool           `json:"blocked"`
	RequestLimited *bool           `json:"request_limited"`
	Changed        bool            `json:"changed"`
	Reverted       bool            `json:"reverted"`
	Rebuild        json.RawMessage `json:"rebuild"`
}

func (e *cliEnv) domain(t *testing.T, args ...string) (int, domainJSON) {
	t.Helper()
	// Options after the arguments, as the billing system may send them.
	args = append(args, "-json", "-source", filepath.Join(e.dir, "source.json"))
	code, out, errOut := e.run("domain", args...)
	var res domainJSON
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("domain %v: exit %d, output is not JSON: %v\n%s%s", args, code, err, out, errOut)
	}
	return code, res
}

func wantDomainJSON(t *testing.T, what string, res domainJSON, blocked, limited, changed bool) {
	t.Helper()
	if !res.OK || res.Blocked == nil || res.RequestLimited == nil || *res.Blocked != blocked ||
		*res.RequestLimited != limited || res.Changed != changed {
		t.Errorf("%s: %+v, want ok blocked=%v request_limited=%v changed=%v", what, res, blocked, limited, changed)
	}
}

// TestDomainCommand runs the billing commands end to end (U-14, decision
// 27): block, limit, state, their JSON output and exit codes.
func TestDomainCommand(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", `, "service_name": "b.a.test"`, 1))
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild all: %d\n%s%s", code, out, errOut)
	}
	settings := filepath.Join(e.dir, "settings", "domains", "b.test")
	before, err := os.ReadFile(settings) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(e.dir, "root", "live", "vhosts", "b.test.conf")

	code, res := e.domain(t, "block", "on", "b.test")
	if code != ExitOK || res.User != "alice" || res.Mode != "proxy" || len(res.Rebuild) == 0 {
		t.Fatalf("block on: %d %+v", code, res)
	}
	wantDomainJSON(t, "block on", res, true, false, true)
	if data, _ := os.ReadFile(live); !strings.Contains(string(data), "server_name b.test b.a.test;") || !strings.Contains(string(data), "return 444;") { //nolint:gosec // test file
		t.Errorf("blocked vhost:\n%s", data)
	}
	code, res = e.domain(t, "block", "on", "B.TEST")
	if code != ExitOK {
		t.Fatalf("block on again: %d %+v", code, res)
	}
	wantDomainJSON(t, "block on again", res, true, false, false)

	code, res = e.domain(t, "limit", "on", "b.test")
	if code != ExitOK {
		t.Fatalf("limit on: %d %+v", code, res)
	}
	wantDomainJSON(t, "limit on", res, true, true, true)
	code, res = e.domain(t, "state", "b.test")
	if code != ExitOK || len(res.Rebuild) != 0 {
		t.Fatalf("state: %d %+v", code, res)
	}
	wantDomainJSON(t, "state", res, true, true, false)

	// Text output.
	code, out, _ := e.run("domain", append(e.args, "state", "b.test")...)
	if code != ExitOK || out != "b.test: blocked on, request_limited on\n" {
		t.Errorf("state text: %d %q", code, out)
	}

	for _, args := range [][]string{{"block", "off", "b.test"}, {"limit", "off", "b.test"}} {
		if code, res := e.domain(t, args...); code != ExitOK || !res.OK {
			t.Fatalf("%v: %d %+v", args, code, res)
		}
	}
	after, err := os.ReadFile(settings) //nolint:gosec // test file
	if err != nil || string(after) != string(before) {
		t.Errorf("settings after off:\n%s\nwant\n%s", after, before)
	}
	code, res = e.domain(t, "state", "b.test")
	if code != ExitOK {
		t.Fatal(code)
	}
	wantDomainJSON(t, "state after off", res, false, false, false)
}

func TestDomainCommandErrors(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild all: %d\n%s%s", code, out, errOut)
	}

	// Unknown domain: exit 3, nothing created.
	for _, args := range [][]string{{"block", "on", "x.test"}, {"limit", "off", "x.test"}, {"state", "x.test"}} {
		code, res := e.domain(t, args...)
		if code != ExitUnknownDomain || res.OK || res.Error == "" || res.Blocked != nil {
			t.Errorf("%v: %d %+v", args, code, res)
		}
	}
	if _, err := os.Stat(filepath.Join(e.dir, "settings", "domains", "x.test")); err == nil {
		t.Error("settings file created for an unknown domain")
	}

	// Not applied: the limit on a domain whose rules nginx refuses is undone.
	if err := os.WriteFile(filepath.Join(e.dir, "source.json"),
		[]byte(strings.Replace(cliFixture, "%s", `, "admin": {"http_include": "BROKEN;"}`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, res := e.domain(t, "limit", "on", "b.test")
	if code != ExitError || res.OK || !res.Reverted || res.RequestLimited == nil || *res.RequestLimited || !strings.Contains(res.Error, "not applied") {
		t.Errorf("limit on, not applied: %d %+v", code, res)
	}
	code, out, errOut := e.run("domain", append(e.args, "-source", filepath.Join(e.dir, "source.json"), "limit", "on", "b.test")...)
	if code != ExitError || !strings.Contains(errOut, "the change was undone") || !strings.Contains(out, "request_limited off") {
		t.Errorf("text, not applied: %d\n%s%s", code, out, errOut)
	}

	// Usage errors: exit 2, no JSON.
	for _, args := range [][]string{
		{}, {"block"}, {"block", "on"}, {"block", "yes", "b.test"}, {"block", "on", "b.test", "c.test"},
		{"state"}, {"unblock", "b.test"}, {"block", "on", "bad_name"}, {"-nope", "state", "b.test"},
	} {
		code, out, _ := e.run("domain", append(e.args, args...)...)
		if code != ExitUsage || out != "" {
			t.Errorf("%v: %d %q", args, code, out)
		}
	}
	if code, _, errOut := e.run("domain", append(e.args, "block", "on", "b.test")...); code != ExitUsage || !strings.Contains(errOut, "-source") {
		t.Errorf("without -source: %d %s", code, errOut)
	}
}
