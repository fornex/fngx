// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

// Units of the relay that writes the requests nginx answers itself into
// cPanel's access logs (N-8, docs/domlogs.md).
const (
	DomLogSocketName  = product.Name + "-domlog.socket"
	DomLogServiceName = product.Name + "-domlog.service"
)

// DomLogInstalled reports whether the relay's service unit is in dir (the
// systemd directory). The rebuild sends nginx's lines to the relay only
// then: with no one at the socket, nginx would log an alert for every
// request it answers.
func DomLogInstalled(sys System, dir string) bool {
	return exists(sys, path.Join(dir, DomLogServiceName))
}

// domLogUnits are the socket and the service of the relay. systemd holds
// the socket (socket activation), so the lines nginx sends while the
// relay restarts wait in its queue, up to net.unix.max_dgram_qlen
// datagrams (unix(7)). Only nginx's workers
// (group "nobody") and root may write to it, and the relay takes only the
// lines whose sender credentials (PassCredentials=, SO_PASSCRED) are
// root's or nginx's user's. KillMode=mixed stops the relay alone first:
// it closes the input of its splitlogs processes, which then write out
// their buffers (systemd.socket(5), systemd.kill(5)).
func domLogUnits(p Paths) []hookUnit {
	n, doc := product.Name, "https://github.com/fornex/"+product.Name+"/blob/main/docs/domlogs.md"
	head := fmt.Sprintf("# Managed by %[1]s. Removed by \"%[1]s uninstall\"; do not edit.\n", n)
	return []hookUnit{
		{DomLogSocketName, head + fmt.Sprintf(`[Unit]
Description=%[1]s: socket for the requests nginx answers itself (cPanel access logs)
Documentation=%[2]s

[Socket]
ListenDatagram=%[3]s
SocketUser=root
SocketGroup=%[4]s
SocketMode=0660
PassCredentials=yes

[Install]
WantedBy=sockets.target
`, product.FullName, doc, p.DomLogSocket, render.NginxGroup)},
		{DomLogServiceName, head + fmt.Sprintf(`[Unit]
Description=%[1]s: write the requests nginx answers itself into cPanel's access logs
Documentation=%[2]s
Requires=%[3]s
After=%[3]s

[Service]
ExecStart=%[4]s domlog
Restart=always
RestartSec=1
KillMode=mixed
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
`, product.FullName, doc, DomLogSocketName, p.Program)},
	}
}

// domLogSteps writes the units of the relay and (re)starts it when they
// changed, when it does not run, or when it runs an old program.
func (in *Installer) domLogSteps(ctx context.Context, t *txn) error {
	changed := false
	if err := t.step(ctx, "write the units of the access log relay (N-8)", func(ctx context.Context) (undoFunc, error) {
		var undos []undoFunc
		undo := func(ctx context.Context) error {
			for i := len(undos) - 1; i >= 0; i-- {
				if err := undos[i](ctx); err != nil {
					return err
				}
			}
			return in.daemonReload(ctx)
		}
		for _, u := range domLogUnits(in.p) {
			un, err := in.writeFile(ctx, path.Join(in.p.SystemdDir, u.name), []byte(u.text), 0o644, nil)
			if err != nil {
				return undo, err
			}
			if un != nil {
				undos = append(undos, un)
			}
		}
		if len(undos) == 0 {
			return nil, nil
		}
		changed = true
		return undo, in.daemonReload(ctx)
	}); err != nil {
		return err
	}
	return t.step(ctx, "start "+DomLogSocketName+" and "+DomLogServiceName, func(ctx context.Context) (undoFunc, error) {
		names := []string{DomLogSocketName, DomLogServiceName}
		running := in.domLogRunning(ctx)
		if !changed && running && in.domLogProgramCurrent(ctx) {
			return nil, nil
		}
		// An undo stops only a relay this step started. One that ran
		// before keeps running: nginx may still send to it.
		var undo undoFunc
		if !running {
			undo = in.stopUnits(names)
		}
		if _, err := in.sys.Run(ctx, "systemctl", "enable", "--", names[0], names[1]); err != nil {
			return undo, err
		}
		// A changed socket unit takes effect only when the socket is
		// made again; the lines queued in it are then lost.
		verb := "start"
		if changed {
			verb = "restart"
		}
		if _, err := in.sys.Run(ctx, "systemctl", verb, "--", names[0]); err != nil {
			return undo, err
		}
		if _, err := in.sys.Run(ctx, "systemctl", "restart", "--", names[1]); err != nil {
			return undo, err
		}
		return undo, nil
	})
}

// domLogRunning reports whether both units of the relay are enabled and
// active.
func (in *Installer) domLogRunning(ctx context.Context) bool {
	for _, name := range []string{DomLogSocketName, DomLogServiceName} {
		u, err := showUnit(ctx, in.sys, name)
		if err != nil || u.Active != "active" || u.UnitFile != "enabled" {
			return false
		}
	}
	return true
}

// domLogProgramCurrent reports whether the relay's process runs the
// installed program. A program replaced on disk shows in /proc/PID/exe
// with " (deleted)" appended (proc(5)), so an upgrade restarts the
// relay. Both paths are compared with their links resolved.
func (in *Installer) domLogProgramCurrent(ctx context.Context) bool {
	out, err := in.sys.Run(ctx, "systemctl", "show", "--property=MainPID", "--value", "--", DomLogServiceName)
	pid := strings.TrimSpace(string(out))
	if err != nil || pid == "" || pid == "0" {
		return false
	}
	exe, err := in.sys.Run(ctx, "readlink", "--", "/proc/"+pid+"/exe")
	if err != nil {
		return false
	}
	prog, err := in.sys.Run(ctx, "readlink", "-f", "--", in.p.Program)
	return err == nil && strings.TrimSpace(string(exe)) == strings.TrimSpace(string(prog))
}

// removeDomLog stops and removes the relay. Uninstall calls it after nginx
// was stopped, so no request is answered without it.
func (in *Installer) removeDomLog(remove func(string, func(context.Context) (bool, error))) {
	remove("remove the units of the access log relay", func(ctx context.Context) (bool, error) {
		changed := false
		for _, name := range []string{DomLogServiceName, DomLogSocketName} {
			if u, err := showUnit(ctx, in.sys, name); err == nil && u.Load == "loaded" {
				if _, err := in.sys.Run(ctx, "systemctl", "disable", "--now", "--", name); err != nil {
					return changed, err
				}
				changed = true
			}
		}
		for _, u := range domLogUnits(in.p) {
			p := path.Join(in.p.SystemdDir, u.name)
			if exists(in.sys, p) {
				if err := in.sys.Remove(p); err != nil {
					return changed, err
				}
				changed = true
			}
		}
		if changed {
			if err := in.daemonReload(ctx); err != nil {
				return true, err
			}
		}
		reset, err := in.resetFailed(ctx, DomLogServiceName, DomLogSocketName)
		return changed || reset, err
	})
}
