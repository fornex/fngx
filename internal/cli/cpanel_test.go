// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/cpanelui"
	"github.com/fornex/fngx/internal/model"
)

// runServe runs "cpanel serve" with the request req on standard input.
func (e *cliEnv) runServe(t *testing.T, req string, extra ...string) (int, string, string) {
	t.Helper()
	old := cpanelStdin
	cpanelStdin = strings.NewReader(req)
	defer func() { cpanelStdin = old }()
	args := append([]string{"cpanel", "serve"}, e.args...)
	args = append(args, "-secret", filepath.Join(e.dir, "secret"), "-locale", filepath.Join(e.dir, "locale"), "-slots", filepath.Join(e.dir, "slots"))
	var out, errOut bytes.Buffer
	code := Run(append(args, extra...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func serveRequest(t *testing.T, r cpanelui.Request) string {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(data) + "\n"
}

// TestCPanelServe runs one request of the cPanel plugin end to end (U-8,
// A-7) and checks the refusals of the command itself.
func TestCPanelServe(t *testing.T) {
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	old := geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = old }()
	src := filepath.Join(e.dir, "source.json")
	req := serveRequest(t, cpanelui.Request{Method: "GET", Session: "/cpsess123", Lang: "en"})

	code, out, errOut := e.runServe(t, req, "-source", src, "-user", "alice")
	if code != ExitOK {
		t.Fatalf("serve: %d\n%s%s", code, out, errOut)
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("output not base64: %q", out)
	}
	var resp cpanelui.Response
	if err := json.Unmarshal(data, &resp); err != nil || resp.Status != 200 || !strings.Contains(resp.Body, "b.test") {
		t.Fatalf("response: %+v, %v", resp, err)
	}

	// A malformed request is answered, not failed.
	if code, out, _ := e.runServe(t, "garbage", "-source", src, "-user", "alice"); code != ExitOK || out == "" {
		t.Errorf("bad request: %d %q", code, out)
	}

	for name, args := range map[string][]string{
		"no user":      {"-source", src},
		"bad user":     {"-source", src, "-user", "../alice"},
		"option user":  {"-source", src, "-user", "-x"},
		"extra args":   {"-source", src, "-user", "alice", "bob"},
		"no subcomand": nil,
	} {
		var code int
		if args == nil {
			code, _, _ = e.run("cpanel")
		} else {
			code, _, _ = e.runServe(t, req, args...)
		}
		if code != ExitUsage {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if code, _, _ := e.run("cpanel", "list"); code != ExitUsage {
		t.Errorf("unknown subcommand: %d", code)
	}

	// Without root and without a fixture the command refuses: only the
	// admin module, as root, may name the account.
	geteuid = func() int { return 1000 }
	if code, out, errOut := e.runServe(t, req, "-source", src, "-user", "alice"); code != ExitError || out != "" || !strings.Contains(errOut, "must run as root") {
		t.Errorf("not root: %d %q %q", code, out, errOut)
	}
}

// Requests beyond the account's and the server's places get "busy" and
// run nothing; a place is free again when its holder ends.
func TestCPanelSlots(t *testing.T) {
	s := cpanelSlots{dir: filepath.Join(t.TempDir(), "slots")}
	var held []func()
	for range cpanelSlotsAccount {
		release, ok := s.acquire("alice")
		if !ok {
			t.Fatal("place refused")
		}
		held = append(held, release)
	}
	if _, ok := s.acquire("alice"); ok {
		t.Error("account over its places")
	}
	for i := range cpanelSlotsServer - cpanelSlotsAccount {
		release, ok := s.acquire(model.User(fmt.Sprintf("user%d", i)))
		if !ok {
			t.Fatal("place refused")
		}
		held = append(held, release)
	}
	if _, ok := s.acquire("carol"); ok {
		t.Error("server over its places")
	}
	held[0]()
	if release, ok := s.acquire("alice"); !ok {
		t.Error("released place not free")
	} else {
		release()
	}
}

// T-4: the client chooses among the built-in application templates and
// the admin's.
func TestCPanelAppTemplates(t *testing.T) {
	list, err := appTemplates("")
	if err != nil || len(list) == 0 {
		t.Fatalf("built-in: %v, %v", list, err)
	}
}
