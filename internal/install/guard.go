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
	"time"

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
// the rule and the block. The rule is applied only while the state says
// enabled; enable applies it itself as its last firewall step.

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
// ip6tables when the kernel has IPv6. IPv6 without ip6tables is an error:
// Apache may listen on IPv6 ("Listen [::]:9080" on the test server).
func (in *Installer) guardTools() ([]string, error) {
	if !exists(in.sys, in.p.IfInet6) {
		return []string{in.p.IPTables}, nil
	}
	if !exists(in.sys, in.p.IP6Tables) {
		return nil, fmt.Errorf("the kernel has IPv6 but %s is missing", in.p.IP6Tables)
	}
	return []string{in.p.IPTables, in.p.IP6Tables}, nil
}

// GuardFlags make "guard apply" use the paths of this installation.
func GuardFlags(p Paths) string {
	return "-root " + p.Config + " -state " + p.State
}

// guardLock serializes the rule changes of this program: the nginx unit
// and csfpost.sh may run "guard apply" at the same time (at boot). It is
// not the install lock, which enable holds while it starts nginx.
func (in *Installer) guardLock(ctx context.Context) (func(), error) {
	unlock, err := in.sys.Lock(ctx, path.Join(in.p.State, "guard.lock"))
	if err != nil {
		return nil, fmt.Errorf("guard lock: %w", err)
	}
	return func() { _ = unlock() }, nil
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

// GuardApply puts the rule in place for the internal ports in the state
// while the plugin is enabled, and removes it otherwise. It does not take
// the install lock: the nginx unit and csfpost.sh run it, also while
// enable holds that lock and starts nginx (the rule is then removed, and
// enable applies it at its own step).
func (in *Installer) GuardApply(ctx context.Context) error {
	st, _, err := loadState(in.sys, in.p)
	if err != nil {
		return err
	}
	ports, err := guardPorts(st)
	if err != nil {
		return err
	}
	if ports == nil || !st.Enabled {
		return in.GuardRemove(ctx)
	}
	return in.applyGuard(ctx, ports)
}

func (in *Installer) applyGuard(ctx context.Context, ports []uint16) error {
	if !in.liveUser() {
		return errGuardUser
	}
	tools, err := in.guardTools()
	if err != nil {
		return err
	}
	unlock, err := in.guardLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	var errs []error
	for _, tool := range tools {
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
	old, first, err := guardJumps(ipt)
	if err != nil {
		return err
	}
	jump := guardJump(ports)
	// Kept only when it is the one jump and the first rule: a rule
	// inserted before it later (an ACCEPT) could take its packets.
	if _, err := ipt(append([]string{"-C", "OUTPUT"}, jump...)...); err == nil && len(old) == 1 && first {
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
// specifications for "-D OUTPUT", and whether the first OUTPUT rule is
// one of them.
func guardJumps(ipt func(args ...string) ([]byte, error)) (jumps [][]string, first bool, err error) {
	out, err := ipt("-S", "OUTPUT")
	if err != nil {
		return nil, false, err
	}
	n := 0
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "-A" || f[1] != "OUTPUT" {
			continue
		}
		n++
		if len(f) > 4 && f[len(f)-2] == "-j" && f[len(f)-1] == guardChain {
			jumps = append(jumps, f[2:])
			if n == 1 {
				first = true
			}
		}
	}
	return jumps, first, nil
}

// GuardRemove removes the rule. It is not an error when it is not there.
func (in *Installer) GuardRemove(ctx context.Context) error {
	tools := []string{in.p.IPTables}
	if exists(in.sys, in.p.IP6Tables) {
		tools = append(tools, in.p.IP6Tables)
	}
	unlock, err := in.guardLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	var errs []error
	for _, tool := range tools {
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
	old, _, err := guardJumps(ipt)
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
// iptables (and ip6tables, when used): the chain, and the jump for these
// ports as the first OUTPUT rule.
func (in *Installer) guardPresent(ctx context.Context, ports []uint16) bool {
	tools, err := in.guardTools()
	if err != nil {
		return false
	}
	for _, tool := range tools {
		ipt := func(args ...string) ([]byte, error) {
			return in.sys.Run(ctx, tool, append([]string{"-w"}, args...)...)
		}
		rules, err := ipt("-S", guardChain)
		if err != nil || !bytes.Contains(rules, []byte("--uid-owner")) {
			return false
		}
		if _, first, err := guardJumps(ipt); err != nil || !first {
			return false
		}
		if _, err := ipt(append([]string{"-C", "OUTPUT"}, guardJump(ports)...)...); err != nil {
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
	return guardBegin + "\n" + in.p.Program + " guard " + GuardFlags(in.p) + " apply || true\n" + guardEnd + "\n"
}

// csfPostShebang starts a csfpost.sh the plugin creates.
const csfPostShebang = "#!/bin/sh\n"

// withoutBlock returns text without the plugin's blocks. A block without
// its end line is an error, so the administrator's lines after it are
// never removed.
func withoutBlock(text string) (string, error) {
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
	if in {
		return text, fmt.Errorf("the block of %s has no %q line; fix it by hand", product.Name, guardEnd)
	}
	return strings.Join(out, ""), nil
}

// writeCSFPost adds the block to the csfpost.sh CSF runs and removes it
// from the other one; the undo restores both. Nothing is done without CSF.
func (in *Installer) writeCSFPost(ctx context.Context) (undoFunc, error) {
	file, ok := in.csfPostFile()
	if !ok {
		return nil, nil
	}
	var undos []undoFunc
	undo := func(ctx context.Context) error {
		var errs []error
		for i := len(undos) - 1; i >= 0; i-- {
			errs = append(errs, undos[i](ctx))
		}
		return errors.Join(errs...)
	}
	for _, other := range []string{in.p.CSFPost, in.p.CSFPostEtc} {
		if other == file {
			continue
		}
		u, err := in.removeBlock(other)
		if u != nil {
			undos = append(undos, u)
		}
		if err != nil {
			return undo, err
		}
	}
	old, err := in.sys.ReadFile(file)
	if err != nil && !isNotExist(err) {
		return undo, err
	}
	text, err := withoutBlock(string(old))
	if err != nil {
		return undo, fmt.Errorf("%s: %w", file, err)
	}
	if text == "" {
		text = csfPostShebang
	}
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	text += in.csfPostBlock()
	// CSF makes the script 0700 itself before it runs it.
	u, err := in.writeFile(ctx, file, []byte(text), 0o700, nil)
	if u != nil {
		undos = append(undos, u)
	}
	if len(undos) == 0 {
		return nil, err
	}
	return undo, err
}

// removeCSFPost removes the block from both places CSF looks for
// csfpost.sh: the administrator may have created the other one since.
func (in *Installer) removeCSFPost(_ context.Context) (undoFunc, error) {
	var undos []undoFunc
	undo := func(ctx context.Context) error {
		var errs []error
		for i := len(undos) - 1; i >= 0; i-- {
			errs = append(errs, undos[i](ctx))
		}
		return errors.Join(errs...)
	}
	for _, file := range []string{in.p.CSFPost, in.p.CSFPostEtc} {
		u, err := in.removeBlock(file)
		if u != nil {
			undos = append(undos, u)
		}
		if err != nil {
			return undo, err
		}
	}
	if len(undos) == 0 {
		return nil, nil
	}
	return undo, nil
}

// removeBlock removes the block from file, and the file when nothing but
// the plugin's shebang is left.
func (in *Installer) removeBlock(file string) (undoFunc, error) {
	old, err := in.sys.ReadFile(file)
	if isNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	text, err := withoutBlock(string(old))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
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
// directories of its paths to the worker user itself at start. It runs
// after waitWorkers, so no old worker adds files behind it.
func (in *Installer) chownCache(ctx context.Context) error {
	if !exists(in.sys, in.p.Cache) {
		return nil
	}
	_, err := in.sys.Run(ctx, "chown", "-R", "--", render.NginxUser+":"+render.NginxGroup, in.p.Cache)
	return err
}

// waitWorkers waits until every child of the nginx master runs as
// render.NginxUser: after a reload the old workers finish their requests
// as "nobody" first, and the rule would refuse their new connections to
// Apache. A worker that holds long connections (downloads, WebSocket) may
// stay for long, so the wait ends after workerWaitTries seconds and the
// rule goes in anyway; established connections are not affected by it.
func (in *Installer) waitWorkers(ctx context.Context) error {
	out, err := in.sys.Run(ctx, "getent", "passwd", render.NginxUser)
	if err != nil {
		return err
	}
	f := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(f) < 3 {
		return fmt.Errorf("getent passwd %s: %q", render.NginxUser, out)
	}
	uid := f[2]
	for i := 0; ; i++ {
		old := in.oldWorkers(uid)
		if old == 0 {
			return nil
		}
		if i == workerWaitTries {
			fmt.Fprintf(in.cfg.Out, "    warning: %d nginx workers still run as another user after %d s\n", old, workerWaitTries)
			return nil
		}
		if err := in.cfg.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// workerWaitTries is how many seconds waitWorkers waits.
const workerWaitTries = 30

// oldWorkers counts the children of the nginx master (the PID file) whose
// real user ID is not uid, from /proc/<pid>/status ("PPid:" and "Uid:"
// lines, proc(5)).
func (in *Installer) oldWorkers(uid string) int {
	data, err := in.sys.ReadFile(in.p.PIDFile)
	if err != nil {
		return 0
	}
	master := strings.TrimSpace(string(data))
	files, err := in.sys.Glob("/proc/[0-9]*/status")
	if err != nil {
		return 0
	}
	n := 0
	for _, file := range files {
		st, err := in.sys.ReadFile(file)
		if err != nil {
			continue
		}
		var ppid, ruid string
		for line := range strings.Lines(string(st)) {
			f := strings.Fields(line)
			switch {
			case len(f) >= 2 && f[0] == "PPid:":
				ppid = f[1]
			case len(f) >= 2 && f[0] == "Uid:":
				ruid = f[1]
			}
		}
		if ppid == master && ruid != uid {
			n++
		}
	}
	return n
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
	ports, err := guardPorts(st)
	if err != nil || ports == nil {
		return f
	}
	if !in.guardPresent(ctx, ports) {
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
