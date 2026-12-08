// SPDX-License-Identifier: GPL-3.0-or-later

package plugin

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	reg := DynamicUIPath()
	for _, p := range []string{"", "fngx", "/usr/sbin/fngx'; system('id')", "/a\\b", "/a\nb", "/a\x00"} {
		if _, err := Files(Config{Program: p, Registered: reg}); err == nil {
			t.Errorf("program %q accepted", p)
		}
		if _, err := Files(Config{Program: "/usr/local/sbin/fngx", Registered: p}); err == nil {
			t.Errorf("registration record %q accepted", p)
		}
	}
	if reg != "/usr/local/cpanel/base/frontend/jupiter/dynamicui/dynamicui_fngx.conf" {
		t.Errorf("registration record %s", reg)
	}
	files, err := Files(Config{Program: "/usr/local/sbin/fngx", Registered: reg})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Path != "/var/cpanel/perl/Cpanel/Admin/Modules/Fngx/Client.pm" || files[0].Mode != 0o600 ||
		files[1].Path != "/usr/local/cpanel/Cpanel/API/Fngx.pm" || files[1].Mode != 0o644 {
		t.Errorf("files: %+v", files)
	}
}

// Stand-ins for the cPanel modules the plugin's modules use, so that Perl
// can load and run them outside cPanel.
var stubs = map[string]string{
	"Cpanel/Admin/Base.pm": `package Cpanel::Admin::Base;
use strict;
sub new { my ($class, %a) = @_; return bless {%a}, $class }
sub get_caller_username { $_[0]{user} }
sub get_caller_team_user { $_[0]{team} }
sub cpuser_has_feature { my ($self, $f) = @_; return $self->{features}{$f} }
1;
`,
	"Cpanel/Exception.pm": `package Cpanel::Exception;
use strict;
sub create { my ($type, $args) = @_; my %a = @$args; return "$type: $a{message}\n" }
1;
`,
	"Cpanel/AdminBin/Call.pm": `package Cpanel::AdminBin::Call;
use strict;
our @calls;
sub call { push @calls, [@_]; return 'cmVzcG9uc2U=' }
1;
`,
	"Result.pm": `package Result;
use strict;
sub new { bless {}, shift }
sub raw_error { $_[0]{error} = $_[1] }
sub data { $_[0]{data} = $_[1] }
package Args;
sub new { my ($c, %a) = @_; bless {%a}, $c }
sub get { $_[0]{$_[1]} }
1;
`,
}

// perlRig writes the stubs, the plugin's modules, a stand-in program and
// cPanel's record of the item (dynamicui_fngx.conf in dir), and returns a function that runs a Perl snippet with them. wait, when
// not zero, replaces the admin module's wait for the program (Wait);
// zero keeps the production value.
func perlRig(t *testing.T, program string, wait int) (run func(code string) (string, error), dir string) {
	t.Helper()
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("no perl")
	}
	dir = t.TempDir()
	lib := filepath.Join(dir, "lib")
	prog := filepath.Join(dir, "prog")
	if err := os.WriteFile(prog, []byte(program), 0o700); err != nil { //nolint:gosec // test script must be executable
		t.Fatal(err)
	}
	reg := filepath.Join(dir, "dynamicui_fngx.conf")
	if err := os.WriteFile(reg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := Files(Config{Program: prog, Registered: reg})
	if err != nil {
		t.Fatal(err)
	}
	write := func(rel string, data []byte) {
		p := filepath.Join(lib, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for rel, s := range stubs {
		write(rel, []byte(s))
	}
	admin := string(files[0].Data)
	if wait != 0 {
		prod := fmt.Sprintf("my $TIMEOUT      = %d;", int(Wait.Seconds()))
		if !strings.Contains(admin, prod) {
			t.Fatal("wait not found in the admin module")
		}
		admin = strings.Replace(admin, prod, fmt.Sprintf("my $TIMEOUT      = %d;", wait), 1)
	}
	write("Cpanel/Admin/Modules/Fngx/Client.pm", []byte(admin))
	write("Cpanel/API/Fngx.pm", files[1].Data)
	return func(code string) (string, error) {
		cmd := exec.Command(perl, "-I"+lib, "-e", code) //nolint:gosec // test snippets
		cmd.Env = []string{"PATH=/usr/bin:/bin", "SECRET=x"}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}, dir
}

// echoProgram records its arguments and environment and answers with the
// request it read.
const echoProgram = `#!/bin/sh
dir=$(dirname "$0")
printf '%s\n' "$@" > "$dir/argv"
env > "$dir/env"
cat
echo
`

func TestAdminModule(t *testing.T) {
	run, dir := perlRig(t, echoProgram, 0)
	call := func(obj, req string) (string, error) {
		return run(`use Cpanel::Admin::Modules::Fngx::Client; my $m = Cpanel::Admin::Modules::Fngx::Client->new(` + obj + `);
my $r = eval { $m->REQUEST(` + req + `) }; print defined $r ? "OK:$r" : "ERR:$@";`)
	}
	owner := `user => 'alice', features => { fngx => 1 }`

	out, err := call(owner, `'eyJhIjoxfQ=='`)
	if err != nil || out != "OK:eyJhIjoxfQ==" {
		t.Fatalf("good request: %q, %v", out, err)
	}
	argv, _ := os.ReadFile(filepath.Join(dir, "argv")) //nolint:gosec // test file
	if string(argv) != "cpanel\nserve\n--user\nalice\n" {
		t.Errorf("argv = %q", argv)
	}
	env, _ := os.ReadFile(filepath.Join(dir, "env")) //nolint:gosec // test file
	if strings.Contains(string(env), "SECRET") || !strings.Contains(string(env), "PATH=/usr/local/sbin") {
		t.Errorf("environment passed on: %q", env)
	}

	for name, c := range map[string][2]string{
		"team user":   {`user => 'alice', team => 'alice_bob', features => { fngx => 1 }`, `'e30='`},
		"no feature":  {`user => 'alice', features => {}`, `'e30='`},
		"bad user":    {`user => '../root', features => { fngx => 1 }`, `'e30='`},
		"option user": {`user => '-x', features => { fngx => 1 }`, `'e30='`},
		"upper user":  {`user => 'Alice', features => { fngx => 1 }`, `'e30='`},
		"dot user":    {`user => 'a.b', features => { fngx => 1 }`, `'e30='`},
		"digit user":  {`user => '1abc', features => { fngx => 1 }`, `'e30='`},
		"long user":   {`user => 'a' x 33, features => { fngx => 1 }`, `'e30='`},
		"line user":   {`user => "alice\n", features => { fngx => 1 }`, `'e30='`},
		"no user":     {`features => { fngx => 1 }`, `'e30='`},
		"undef":       {owner, `undef`},
		"reference":   {owner, `['e30=']`},
		"not base64":  {owner, `"e30=\n; id"`},
		"shell":       {owner, `'$(id)'`},
		"too large":   {owner, `'A' x ` + strconv.Itoa(MaxRequest+1)},
	} {
		out, err := call(c[0], c[1])
		if err != nil || !strings.HasPrefix(out, "ERR:AdminError:") {
			t.Errorf("%s: %q, %v", name, out, err)
		}
	}
}

func TestAdminModuleProgramFails(t *testing.T) {
	for name, prog := range map[string]string{
		"exit":       "#!/bin/sh\ncat >/dev/null\necho e30=\nexit 1\n",
		"not base64": "#!/bin/sh\ncat >/dev/null\necho '<html>'\n",
		"too large":  "#!/bin/sh\ncat >/dev/null\nhead -c 17000000 /dev/zero | tr '\\0' 'A'\n",
	} {
		run, _ := perlRig(t, prog, 0)
		out, err := run(`use Cpanel::Admin::Modules::Fngx::Client; my $m = Cpanel::Admin::Modules::Fngx::Client->new(user => 'alice', features => { fngx => 1 });
my $r = eval { $m->REQUEST('e30=') }; print defined $r ? "OK:$r" : "ERR:$@";`)
		if err != nil || !strings.HasPrefix(out, "ERR:fngx cpanel serve failed") {
			t.Errorf("%s: %q, %v", name, out, err)
		}
	}
}

func TestUAPIModule(t *testing.T) {
	run, _ := perlRig(t, echoProgram, 0)
	call := func(features, demo, req string) (string, error) {
		team := ""
		if strings.HasPrefix(features, "team:") {
			team, features = `$ENV{'TEAM_USER'} = 'bob';`, strings.TrimPrefix(features, "team:")
		} else if strings.HasPrefix(features, "teamdomain:") {
			team, features = `$ENV{'TEAM_LOGIN_DOMAIN'} = 'alice.example';`, strings.TrimPrefix(features, "teamdomain:")
		}
		return run(team + `package main; my %f = (` + features + `); sub hasfeature { $f{$_[0]} }
package main; use Result; use Cpanel::API::Fngx; $Cpanel::CPDATA{'DEMO'} = ` + demo + `;
my $res = Result->new; my $ok = Cpanel::API::Fngx::request(Args->new(request => ` + req + `), $res);
print $ok ? "OK:$res->{data}{response}:" . join(',', @{$Cpanel::AdminBin::Call::calls[0]}) : "ERR:$res->{error}:" . scalar(@Cpanel::AdminBin::Call::calls);`)
	}
	out, err := call(`fngx => 1`, `0`, `'e30='`)
	if err != nil || out != "OK:cmVzcG9uc2U=:Fngx,Client,REQUEST,e30=" {
		t.Fatalf("good request: %q, %v", out, err)
	}
	for name, c := range map[string][3]string{
		"no feature": {``, `0`, `'e30='`},
		"team user":  {`team:fngx => 1`, `0`, `'e30='`},
		"demo":       {`fngx => 1`, `1`, `'e30='`},
		"undef":      {`fngx => 1`, `0`, `undef`},
		"not base64": {`fngx => 1`, `0`, `'e30=;'`},
		"too large":  {`fngx => 1`, `0`, `'A' x ` + strconv.Itoa(MaxRequest+1)},
	} {
		out, err := call(c[0], c[1], c[2])
		if err != nil || !strings.HasPrefix(out, "ERR:") || !strings.HasSuffix(out, ":0") {
			t.Errorf("%s: %q, %v", name, out, err)
		}
	}
	for _, team := range []string{`team:fngx => 1`, `teamdomain:fngx => 1`} {
		if out, _ := call(team, `0`, `'e30='`); out != "ERR:The fngx section is available to the account owner only.:0" {
			t.Errorf("%s: team user refusal: %q", team, out)
		}
	}
}

// A program that does not answer within the wait gets a refusal, not a
// hang. The program never answers, so the short wait of the test decides
// the outcome however loaded the machine is; the other tests keep the
// production wait.
func TestAdminModuleNoAnswer(t *testing.T) {
	run, _ := perlRig(t, "#!/bin/sh\ncat >/dev/null\nexec sleep 30\n", 1)
	out, err := run(`use Cpanel::Admin::Modules::Fngx::Client; my $m = Cpanel::Admin::Modules::Fngx::Client->new(user => 'alice', features => { fngx => 1 });
my $r = eval { $m->REQUEST('e30=') }; print defined $r ? "OK:$r" : "ERR:$@";`)
	if err != nil || !strings.HasPrefix(out, "ERR:fngx cpanel serve did not answer in time") {
		t.Errorf("%q, %v", out, err)
	}
}

// cPanel grants a feature it does not know: while the item is not
// registered, the admin module refuses every request, also of accounts
// with the feature.
func TestModulesRefuseUnregistered(t *testing.T) {
	run, dir := perlRig(t, echoProgram, 0)
	if err := os.Remove(filepath.Join(dir, "dynamicui_fngx.conf")); err != nil {
		t.Fatal(err)
	}
	out, err := run(`use Cpanel::Admin::Modules::Fngx::Client; my $m = Cpanel::Admin::Modules::Fngx::Client->new(user => 'alice', features => { fngx => 1 });
my $r = eval { $m->REQUEST('e30=') }; print defined $r ? "OK:$r" : "ERR:$@";`)
	if err != nil || out != "ERR:AdminError: The fngx section is not registered in cPanel.\n" {
		t.Errorf("admin module: %q, %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "argv")); err == nil {
		t.Error("program ran while the section is not registered")
	}
}
