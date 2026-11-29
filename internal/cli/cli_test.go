// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/install"
	"github.com/fornex/fngx/internal/product"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantCode  int
		wantOut   string
		wantErr   string
		wantNoOut bool
		wantNoErr bool
	}{
		{name: "no args prints usage to stderr", args: nil, wantCode: ExitUsage, wantErr: "Usage:", wantNoOut: true},
		{name: "help", args: []string{"help"}, wantCode: ExitOK, wantOut: "Usage:", wantNoErr: true},
		{name: "help flag", args: []string{"--help"}, wantCode: ExitOK, wantOut: "version", wantNoErr: true},
		{name: "help short flag", args: []string{"-h"}, wantCode: ExitOK, wantOut: "Usage:", wantNoErr: true},
		{name: "version long flag", args: []string{"--version"}, wantCode: ExitOK, wantOut: product.Name + " " + product.Version, wantNoErr: true},
		{name: "help with extra args", args: []string{"help", "x"}, wantCode: ExitUsage, wantErr: "unexpected arguments", wantNoOut: true},
		{name: "version", args: []string{"version"}, wantCode: ExitOK, wantOut: product.Name + " " + product.Version, wantNoErr: true},
		{name: "version flag", args: []string{"-v"}, wantCode: ExitOK, wantOut: "commit " + product.Commit, wantNoErr: true},
		{name: "version with extra args", args: []string{"version", "x"}, wantCode: ExitUsage, wantErr: "unexpected arguments", wantNoOut: true},
		{name: "unknown command", args: []string{"bogus"}, wantCode: ExitUsage, wantErr: `unknown command "bogus"`, wantNoOut: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Run(tt.args, &out, &errOut)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(out.String(), tt.wantOut) {
				t.Errorf("stdout = %q, want substring %q", out.String(), tt.wantOut)
			}
			if !strings.Contains(errOut.String(), tt.wantErr) {
				t.Errorf("stderr = %q, want substring %q", errOut.String(), tt.wantErr)
			}
			if tt.wantNoOut && out.Len() != 0 {
				t.Errorf("stdout = %q, want empty", out.String())
			}
			if tt.wantNoErr && errOut.Len() != 0 {
				t.Errorf("stderr = %q, want empty", errOut.String())
			}
		})
	}
}

func TestHelpListsEveryCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := Run([]string{"help"}, &out, &errOut); code != ExitOK {
		t.Fatalf("help exit code = %d, want %d", code, ExitOK)
	}
	for _, c := range commands() {
		if !strings.Contains(out.String(), "  "+c.name+" ") {
			t.Errorf("help output does not list command %q:\n%s", c.name, out.String())
		}
	}
}

func TestCommandNamesUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range commands() {
		if seen[c.name] {
			t.Errorf("duplicate command %q", c.name)
		}
		seen[c.name] = true
	}
}

// I-1, I-6, I-7: usage errors of the lifecycle commands change nothing.
func TestLifecycleUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"disable", "x"}, "unexpected arguments"},
		{[]string{"uninstall", "-check"}, "flag provided but not defined"},
		{[]string{"install", "-check", "-apache-http-port", "80"}, "nginx needs it"},
		{[]string{"install", "-check", "-apache-http-port", "70000"}, "out of range"},
		{[]string{"install", "-check", "-settings", "relative"}, "not an absolute path"},
		{[]string{"guard"}, `want "apply" or "remove"`},
		{[]string{"guard", "on"}, `want "apply" or "remove"`},
		{[]string{"guard", "-root", "relative", "apply"}, "not an absolute path"},
	} {
		var out, errOut bytes.Buffer
		if code := Run(tc.args, &out, &errOut); code != ExitUsage || !strings.Contains(errOut.String(), tc.want) {
			t.Errorf("%v: code %d, stderr %q; want %d and %q", tc.args, code, errOut.String(), ExitUsage, tc.want)
		}
	}
}

// M-6: "guard" accepts the options the nginx unit and csfpost.sh pass it.
// Without an installer state it only removes the rule, which is not there
// (and iptables may be missing or refuse a user who is not root).
func TestGuardFlagsOfUnit(t *testing.T) {
	dir := t.TempDir()
	p := install.DefaultPaths()
	p.Config, p.State = filepath.Join(dir, "fngx", "nginx"), filepath.Join(dir, "state")
	args := append(append([]string{"guard"}, strings.Fields(install.GuardFlags(p))...), "apply")
	var out, errOut bytes.Buffer
	if code := Run(args, &out, &errOut); code != ExitOK {
		t.Errorf("%v: code %d\n%s%s", args, code, out.String(), errOut.String())
	}
}
