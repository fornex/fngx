// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// newSSHEnv is newCLIEnv with every domain rebuilt and "domain ssh"
// pointed at its paths instead of the defaults.
func newSSHEnv(t *testing.T) *cliEnv {
	t.Helper()
	e := newCLIEnv(t, strings.Replace(cliFixture, "%s", "", 1))
	if code, out, errOut := e.run("rebuild", "all"); code != ExitOK {
		t.Fatalf("rebuild all: %d\n%s%s", code, out, errOut)
	}
	old := sshDomainOptions
	sshDomainOptions = append(slices.Clone(e.args), "-source", filepath.Join(e.dir, "source.json"))
	t.Cleanup(func() { sshDomainOptions = old })
	return e
}

// sshDomain runs "fngx domain ssh" as sshd runs the forced command of a
// key: the command the client sent is in SSH_ORIGINAL_COMMAND.
func sshDomain(t *testing.T, command string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("SSH_ORIGINAL_COMMAND", command)
	var out, errOut bytes.Buffer
	code := Run(append([]string{"domain", "ssh"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestDomainSSHAllowed: the billing commands sent over a key restricted to
// "fngx domain ssh" run as with an unrestricted key, and always answer in
// JSON (decision 93).
func TestDomainSSHAllowed(t *testing.T) {
	e := newSSHEnv(t)
	settings := filepath.Join(e.dir, "settings", "domains", "b.test")
	before, err := os.ReadFile(settings) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		command                   string
		code                      int
		blocked, limited, changed bool
	}{
		{"fngx domain block on b.test -json", ExitOK, true, false, true},
		// The installed path, -json between the arguments, upper case
		// and tabs.
		{"/usr/local/sbin/fngx domain limit -json on\tB.TEST", ExitOK, true, true, true},
		// Without -json the answer is JSON too.
		{"fngx domain state b.test", ExitOK, true, true, false},
		{"  fngx  domain block off b.test -json  ", ExitOK, false, true, true},
		{"fngx domain limit off b.test -json -json", ExitOK, false, false, true},
	} {
		code, out, errOut := sshDomain(t, c.command)
		var res domainJSON
		if err := json.Unmarshal([]byte(out), &res); err != nil || code != c.code {
			t.Fatalf("%q: exit %d, %v\n%s%s", c.command, code, err, out, errOut)
		}
		if res.Domain != "b.test" {
			t.Errorf("%q: domain %q", c.command, res.Domain)
		}
		wantDomainJSON(t, c.command, res, c.blocked, c.limited, c.changed)
	}
	if after, err := os.ReadFile(settings); err != nil || !bytes.Equal(after, before) { //nolint:gosec // test file
		t.Errorf("settings after off:\n%s\nwant\n%s", after, before)
	}

	// The exit codes of "domain" come through: an unknown domain is 3,
	// with JSON.
	code, out, _ := sshDomain(t, "fngx domain state x.test -json")
	var res domainJSON
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != ExitUnknownDomain || res.OK {
		t.Errorf("unknown domain: exit %d, %v\n%s", code, err, out)
	}
}

// TestDomainSSHRefused: everything but the billing commands is refused
// with exit code 2 and no JSON, and nothing is run or written: other
// commands, options that change a path or the output, wrong arguments,
// and shell syntax, which no shell reads.
func TestDomainSSHRefused(t *testing.T) {
	e := newSSHEnv(t)
	other := filepath.Join(t.TempDir(), "other")
	before := treeOf(t, e.dir)
	refused := func(what string, code int, out, errOut string) {
		t.Helper()
		if code != ExitUsage || out != "" || !strings.Contains(errOut, "domain ssh: ") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want %d, no output, a reason", what, code, out, errOut, ExitUsage)
		}
	}
	for _, command := range []string{
		// No command: a login, or a client that sent only spaces.
		"", "   ",
		// Other programs and subsystems; scp and sftp come as commands.
		"sh", "bash -c id", "id", "scp -t /root", "sftp", "internal-sftp",
		"/tmp/fngx domain state b.test", "fngx-hook domain state b.test", "FNGX domain state b.test",
		// Other commands of fngx.
		"fngx", "fngx domain", "fngx rebuild all -json", "fngx status", "fngx -json domain state b.test",
		"fngx help", "fngx domain ssh", "fngx domain unblock b.test", "fngx domain -h", "fngx domain state -h",
		// Another command of fngx followed by the arguments of an allowed one.
		"fngx rebuild state b.test", "fngx status block on b.test", "/usr/local/sbin/fngx rebuild limit off b.test",
		// Wrong arguments.
		"fngx domain block on", "fngx domain block b.test", "fngx domain block maybe b.test",
		"fngx domain block on b.test a.test", "fngx domain state", "fngx domain state b.test a.test",
		"fngx domain block off on b.test", "fngx domain state on b.test",
		// Options that change a path, also in the place of the domain.
		"fngx domain block on b.test -settings " + other,
		"fngx domain block on b.test -settings=" + other,
		"fngx domain -root " + other + " block on b.test",
		"fngx -settings " + other + " domain state b.test",
		"fngx domain block -settings=" + other + " on b.test",
		"fngx domain block on -source " + other + " b.test",
		"fngx domain block on -settings=" + other,
		"fngx domain state -log=" + other,
		"fngx domain state --settings=" + other,
		"fngx domain state b.test -nginx=" + other,
		"fngx domain state b.test -pid=" + other,
		"fngx domain state b.test -templates=" + other,
		"fngx domain state b.test -crs-dir=" + other,
		"fngx domain state b.test -modsec-module=" + other,
		"fngx domain state b.test -modsec-log=" + other,
		// Other spellings of -json, and the end of options.
		"fngx domain -json=false state b.test", "fngx domain --json state b.test", "fngx domain -- state b.test",
		// Shell syntax is a word like any other.
		"fngx domain state b.test; touch " + other, "fngx domain state b.test;id", "fngx domain state $(id)",
		"fngx domain state 'b.test'", "fngx domain state b.test\ntouch " + other, "fngx domain state `id`",
		"fngx domain state b.test && id", "fngx domain state b.test | id", "fngx domain state ../../etc",
	} {
		code, out, errOut := sshDomain(t, command)
		refused(command, code, out, errOut)
	}

	// Not set at all, as for a login without a command.
	t.Setenv("SSH_ORIGINAL_COMMAND", "")
	if err := os.Unsetenv("SSH_ORIGINAL_COMMAND"); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	refused("unset", Run([]string{"domain", "ssh"}, &out, &errOut), out.String(), errOut.String())

	// The entry point itself takes no arguments: authorized_keys gives
	// the command line, and options there would be a second way in.
	for _, args := range [][]string{{"-settings", other}, {"-json"}, {"-h"}, {"state", "b.test"}} {
		code, out, errOut := sshDomain(t, "fngx domain state b.test", args...)
		refused(strings.Join(args, " "), code, out, errOut)
	}

	if _, err := os.Stat(other); err == nil {
		t.Errorf("%s was created", other)
	}
	if after := treeOf(t, e.dir); after != before {
		t.Errorf("files changed by refused commands:\nbefore\n%s\nafter\n%s", before, after)
	}
}

// treeOf lists every file, directory and link under dir, with the
// contents of the files, so that any change to the tree shows.
func treeOf(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %v", path, d.Type())
		switch {
		case d.Type().IsRegular():
			data, err := os.ReadFile(path) //nolint:gosec // test file
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, " %q", data)
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, " -> %s", target)
		}
		b.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}
