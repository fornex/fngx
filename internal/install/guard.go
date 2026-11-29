// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

// The visitor address in Apache from local programs (M-6, customer
// decision of 29.11.2026). Apache trusts the address nginx connects from,
// an address of this server, for X-Forwarded-For (remoteip.go). Programs
// of the accounts (PHP, cron jobs, CGI) connect from the server's
// addresses too, so they could reach Apache's internal ports directly and
// send any visitor address. A firewall rule lets only nginx's worker
// processes and root open connections to those ports on the server's own
// addresses; nginx runs its workers as a user of its own for that
// (render.NginxUser), since Apache and nginx both ran as "nobody". The
// path through nginx is closed by nginx itself (main.conf.tmpl).
//
// The rule is a chain of its own, reached from OUTPUT, in iptables and
// ip6tables: packets of local programs pass OUTPUT, and the owner match
// sees the user of the socket there
// (https://ipset.netfilter.org/iptables-extensions.man.html, "owner":
// "only valid in the OUTPUT and POSTROUTING chains"). Root stays allowed:
// cPanel's chkservd checks Apache on its internal port as root
// (/etc/chkserv.d/httpd on the test server). New connections are refused
// with a TCP reset; packets of existing connections are not looked at.
//
// CSF flushes every chain when it starts or restarts ("csf -r") and then
// runs one csfpost.sh: /usr/local/csf/bin/csfpost.sh, else
// /etc/csf/csfpost.sh (/etc/csf/readme.txt, section 17, and /usr/sbin/csf
// v14.24 on the test server). The plugin adds a marked block that applies
// the rule to that file, and the nginx unit applies it before nginx
// starts, which covers a reboot without CSF. disable and uninstall remove
// the rule and the block.

// guardChain is the chain of the rule.
var guardChain = strings.ToUpper(product.Name) + "-APACHE"

// guardBegin and guardEnd mark the plugin's block in csfpost.sh.
var (
	guardBegin = "# BEGIN " + product.Name + " (M-6): rule for Apache's internal ports, kept after \"csf -r\""
	guardEnd   = "# END " + product.Name
)

// errGuardUser: the live nginx does not run as its own user yet, and the
// rule would refuse its connections to Apache.
var errGuardUser = fmt.Errorf("nginx does not run as %s yet; run \"%s enable\"", render.NginxUser, product.Name)

// guardJump is the OUTPUT rule that sends new TCP connections to Apache's
// ports on the server's own addresses to the chain.
func guardJump(ports []uint16) []string {
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = strconv.Itoa(int(p))
	}
	return []string{"-p", "tcp", "--syn", "-m", "addrtype", "--dst-type", "LOCAL",
		"-m", "multiport", "--dports", strings.Join(list, ","), "-j", guardChain}
}

// guardRules are the rules of the chain.
func guardRules() [][]string {
	return [][]string{
		{"-m", "owner", "--uid-owner", "0", "-j", "RETURN"},
		{"-m", "owner", "--uid-owner", render.NginxUser, "-j", "RETURN"},
		{"-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"},
	}
}

// guardTools returns the iptables commands to use: iptables, and
// ip6tables when it is installed and the kernel has IPv6.
func (in *Installer) guardTools() []string {
	tools := []string{in.p.IPTables}
	if exists(in.sys, in.p.IP6Tables) && exists(in.sys, in.p.IfInet6) {
		tools = append(tools, in.p.IP6Tables)
	}
	return tools
}

// guardPorts returns Apache's internal ports from the state, nil when
// enable never set them.
func guardPorts(st State) ([]uint16, error) {
	if !st.Installed || st.ApacheInternal == nil {
		return nil, nil
	}
	h, s, err := st.ApacheInternal.ports()
	if err != nil {
		return nil, err
	}
	return []uint16{h, s}, nil
}

// GuardApply puts the rule in place for the internal ports in the state,
// or removes it when there are none. It takes no lock: the nginx unit and
// csfpost.sh run it, also while enable holds the lock and starts nginx.
func (in *Installer) GuardApply(ctx context.Context) error {
	st, _, err := loadState(in.sys, in.p)
	if err != nil {
		return err
	}
	ports, err := guardPorts(st)
	if err != nil {
		return err
	}
	if ports == nil {
		return in.GuardRemove(ctx)
	}
	return in.applyGuard(ctx, ports)
}

func (in *Installer) applyGuard(ctx context.Context, ports []uint16) error {
	if !in.liveUser() {
		return errGuardUser
	}
	var errs []error
	for _, tool := range in.guardTools() {
		if err := in.applyGuardWith(ctx, tool, ports); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path.Base(tool), err))
		}
	}
	return errors.Join(errs...)
}

// liveUser reports whether the live nginx configuration runs the workers
// as render.NginxUser.
func (in *Installer) liveUser() bool {
	data, err := in.sys.ReadFile(path.Join(in.p.Config, "live", apply.DefaultMainFile))
	if err != nil {
		return false
	}
	for line := range bytes.Lines(data) {
		f := strings.Fields(strings.TrimSuffix(strings.TrimSpace(string(line)), ";"))
		if len(f) >= 2 && f[0] == "user" {
			return f[1] == render.NginxUser
		}
	}
	return false
}

func (in *Installer) applyGuardWith(ctx context.Context, tool string, ports []uint16) error {
	ipt := func(args ...string) ([]byte, error) {
		return in.sys.Run(ctx, tool, append([]string{"-w"}, args...)...)
	}
	// The chain first: the jump to a missing chain would be refused.
	if _, err := ipt("-S", guardChain); err != nil {
		if _, err := ipt("-N", guardChain); err != nil {
			return err
		}
	}
	if _, err := ipt("-F", guardChain); err != nil {
		return err
	}
	for _, r := range guardRules() {
		if _, err := ipt(append([]string{"-A", guardChain}, r...)...); err != nil {
			return err
		}
	}
	old, err := guardJumps(ipt)
	if err != nil {
		return err
	}
	jump := guardJump(ports)
	if _, err := ipt(append([]string{"-C", "OUTPUT"}, jump...)...); err == nil && len(old) == 1 {
		return nil
	}
	// The new jump goes first, before CSF's "-o lo -j ACCEPT"; the old
	// ones (other ports, duplicates) are removed after it is in place.
	if _, err := ipt(append([]string{"-I", "OUTPUT", "1"}, jump...)...); err != nil {
		return err
	}
	for _, o := range old {
		if _, err := ipt(append([]string{"-D", "OUTPUT"}, o...)...); err != nil {
			return err
		}
	}
	return nil
}

// guardJumps returns the OUTPUT rules that jump to the chain, as rule
// specifications for "-D OUTPUT".
func guardJumps(ipt func(args ...string) ([]byte, error)) ([][]string, error) {
	out, err := ipt("-S", "OUTPUT")
	if err != nil {
		return nil, err
	}
	var jumps [][]string
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		if len(f) > 4 && f[0] == "-A" && f[1] == "OUTPUT" && f[len(f)-2] == "-j" && f[len(f)-1] == guardChain {
			jumps = append(jumps, f[2:])
		}
	}
	return jumps, nil
}

// GuardRemove removes the rule. It is not an error when it is not there.
func (in *Installer) GuardRemove(ctx context.Context) error {
	var errs []error
	for _, tool := range in.guardTools() {
		if err := in.removeGuardWith(ctx, tool); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path.Base(tool), err))
		}
	}
	return errors.Join(errs...)
}

func (in *Installer) removeGuardWith(ctx context.Context, tool string) error {
	ipt := func(args ...string) ([]byte, error) {
		return in.sys.Run(ctx, tool, append([]string{"-w"}, args...)...)
	}
	if _, err := ipt("-S", guardChain); err != nil {
		return nil // no chain: nothing to remove
	}
	old, err := guardJumps(ipt)
	if err != nil {
		return err
	}
	for _, o := range old {
		if _, err := ipt(append([]string{"-D", "OUTPUT"}, o...)...); err != nil {
			return err
		}
	}
	if _, err := ipt("-F", guardChain); err != nil {
		return err
	}
	_, err = ipt("-X", guardChain)
	return err
}

// guardPresent reports whether the rule is in place for the ports in
// iptables (and ip6tables, when used): the chain and a jump to it.
func (in *Installer) guardPresent(ctx context.Context) bool {
	for _, tool := range in.guardTools() {
		ipt := func(args ...string) ([]byte, error) {
			return in.sys.Run(ctx, tool, append([]string{"-w"}, args...)...)
		}
		rules, err := ipt("-S", guardChain)
		if err != nil || !bytes.Contains(rules, []byte("--uid-owner")) {
			return false
		}
		if j, err := guardJumps(ipt); err != nil || len(j) == 0 {
			return false
		}
	}
	return true
}

// csfPostFile returns the csfpost.sh CSF runs, or the one to create, and
// whether CSF is installed at all.
func (in *Installer) csfPostFile() (string, bool) {
	if !exists(in.sys, in.p.CSFConf) {
		return "", false
	}
	if exists(in.sys, in.p.CSFPost) {
		return in.p.CSFPost, true
	}
	if exists(in.sys, in.p.CSFPostEtc) {
		return in.p.CSFPostEtc, true
	}
	return in.p.CSFPost, true
}

// csfPostBlock is the plugin's block. A failure is printed and ignored, so
// it never stops the rest of the administrator's csfpost.sh.
func (in *Installer) csfPostBlock() string {
	return guardBegin + "\n" + in.p.Program + " guard apply || true\n" + guardEnd + "\n"
}

// csfPostShebang starts a csfpost.sh the plugin creates.
const csfPostShebang = "#!/bin/sh\n"

// withoutBlock returns text without the plugin's block.
func withoutBlock(text string) string {
	var out []string
	in := false
	for line := range strings.Lines(text) {
		l := strings.TrimRight(line, "\n")
		switch {
		case !in && l == guardBegin:
			in = true
		case in && l == guardEnd:
			in = false
		case !in:
			out = append(out, line)
		}
	}
	return strings.Join(out, "")
}

// writeCSFPost adds the block to csfpost.sh (A-5 style: the undo restores
// the file as it was). Nothing is done without CSF.
func (in *Installer) writeCSFPost(ctx context.Context) (undoFunc, error) {
	file, ok := in.csfPostFile()
	if !ok {
		return nil, nil
	}
	old, err := in.sys.ReadFile(file)
	if err != nil && !isNotExist(err) {
		return nil, err
	}
	text := withoutBlock(string(old))
	if text == "" {
		text = csfPostShebang
	}
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	text += in.csfPostBlock()
	// CSF makes the script 0700 itself before it runs it.
	return in.writeFile(ctx, file, []byte(text), 0o700, nil)
}

// removeCSFPost removes the block from csfpost.sh, and the file when
// nothing but the plugin's shebang is left.
func (in *Installer) removeCSFPost(_ context.Context) (undoFunc, error) {
	file, ok := in.csfPostFile()
	if !ok {
		return nil, nil
	}
	old, err := in.sys.ReadFile(file)
	if isNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	text := withoutBlock(string(old))
	if text == string(old) {
		return nil, nil
	}
	undo := func(context.Context) error { return in.sys.WriteFile(file, old, 0o700) }
	if strings.TrimSpace(text) == strings.TrimSpace(csfPostShebang) {
		return undo, in.sys.Remove(file)
	}
	return undo, in.sys.WriteFile(file, []byte(text), 0o700)
}

// ensureNginxUser creates render.NginxUser, a system account without a
// home or shell whose group is render.NginxGroup ("nobody"), the group
// cPanel gives read access to the document roots and the group of the
// PHP-FPM sockets (PHP-2). It records in the state whether it created
// the account, so uninstall removes only its own.
func (in *Installer) ensureNginxUser(ctx context.Context, st *State) (undoFunc, error) {
	if _, err := in.sys.Run(ctx, "getent", "passwd", render.NginxUser); err == nil {
		return nil, nil
	}
	if _, err := in.sys.Run(ctx, "useradd", "--system", "--gid", render.NginxGroup, "--no-create-home",
		"--home-dir", "/", "--shell", "/sbin/nologin", "--comment", product.FullName+" nginx workers", render.NginxUser); err != nil {
		return nil, err
	}
	st.NginxUserCreated = true
	// The account stays on a rollback: rebuild already renders with it
	// once it exists, and nothing else depends on it.
	return noUndo, nil
}

// chownCache gives the cache and temporary directories, which nginx's
// workers write, to render.NginxUser: files left by workers that ran as
// "nobody" would otherwise be out of their reach. nginx gives the top
// directories of its paths to the worker user itself at start.
func (in *Installer) chownCache(ctx context.Context) error {
	if !exists(in.sys, in.p.Cache) {
		return nil
	}
	_, err := in.sys.Run(ctx, "chown", "-R", "--", render.NginxUser+":"+render.NginxGroup, in.p.Cache)
	return err
}

// removeNginxUser removes the account if install created it.
func (in *Installer) removeNginxUser(ctx context.Context, st State) (bool, error) {
	if !st.NginxUserCreated {
		return false, nil
	}
	if _, err := in.sys.Run(ctx, "getent", "passwd", render.NginxUser); err != nil {
		return false, nil
	}
	_, err := in.sys.Run(ctx, "userdel", render.NginxUser)
	return true, err
}

// checkGuard reports a missing rule while nginx is enabled.
func (in *Installer) checkGuard(ctx context.Context, st State) Findings {
	var f Findings
	if !st.Enabled {
		return f
	}
	if !in.guardPresent(ctx) {
		f.add(LevelWarning, "apache-guard", fmt.Sprintf("run \"%s guard apply\" or \"%s enable\"", product.Name, product.Name),
			"the firewall rule that keeps the programs of the accounts away from Apache's internal ports is missing (chain %s): they can give Apache any visitor address", guardChain)
		return f
	}
	if file, ok := in.csfPostFile(); ok {
		data, err := in.sys.ReadFile(file)
		if err != nil || !slices.Contains(strings.Split(string(data), "\n"), guardBegin) {
			f.add(LevelWarning, "apache-guard", fmt.Sprintf("run \"%s enable\"", product.Name),
				"%s does not apply the rule for Apache's internal ports: \"csf -r\" will remove it", file)
		}
	}
	return f
}
