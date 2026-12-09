// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/fornex/fngx/internal/hooks"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/product"
)

// ReconcileSchedule is when the reconcile timer runs: every quarter of an
// hour (systemd.time(7) calendar event). Proposal of the developer: a
// full reconcile reads every account (seconds for 10 000 domains,
// docs/cpanel-source.md) and reloads nginx only when something changed.
const ReconcileSchedule = "*:00/15"

// hookUnit is one unit file of the hook queue and the reconcile.
type hookUnit struct {
	name string
	text string
}

// hookFlags are the options that make the units use the paths of this
// installation.
func hookFlags(p Paths, queue bool, templates string) string {
	f := []string{
		"-settings " + p.Settings, "-root " + p.Config, "-nginx " + p.Nginx,
		"-pid " + p.PIDFile, "-log " + p.Journal, "-state " + p.State,
	}
	if queue {
		f = append(f, "-queue "+p.QueueDir, "-queue-tmp "+p.QueueTmp)
	}
	if templates != "" {
		f = append(f, "-templates "+templates)
	}
	return strings.Join(f, " ")
}

// hookEventArgs are the options of "fngx hook event" in the hook script.
func hookEventArgs(p Paths) []string {
	return []string{"-queue", p.QueueDir, "-queue-tmp", p.QueueTmp, "-log", p.Journal, "-state", p.State}
}

// checkUnitPath refuses a path that systemd or the shell would read as
// something else: the units and the hook script hold paths unquoted, and
// systemd expands "%" specifiers and "$" variables in ExecStart.
func checkUnitPath(p string) error {
	for _, c := range p {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._+-", c)
		if !ok {
			return fmt.Errorf("path %q: only letters, digits and / . _ + - are allowed", p)
		}
	}
	return nil
}

// hookUnits are the systemd units of A-2:
//
//   - the path unit starts the queue service while the queue directory is
//     not empty (DirectoryNotEmpty=, systemd.path(5)); the service drains
//     the queue and exits, and systemd starts it again if entries arrived
//     meanwhile;
//   - the timer runs a full reconcile periodically, for changes no hook
//     reports. It uses a calendar event: monotonic timers
//     (OnActiveSec=) count again from every "systemctl daemon-reload"
//     until their first run (systemd 252 on the test server), and cPanel
//     reloads systemd on account changes, 22 times in 90 minutes there,
//     which put the first reconcile after install or boot off for as long
//     as the changes went on. A start
//     while a run is still active does not start a second one, so runs
//     never overlap (systemd.timer(5)). RandomizedDelaySec= spreads the
//     runs of many servers.
//
// StartLimitIntervalSec=0 keeps systemd from giving up on the drain when
// the path unit starts it often; the drain itself waits before it exits
// on an error that leaves the queue full (see the cli package).
func hookUnits(p Paths, templates string) []hookUnit {
	n, doc := product.Name, "https://github.com/fornex/"+product.Name+"/blob/main/docs/hooks.md"
	head := fmt.Sprintf("# Managed by %[1]s. Removed by \"%[1]s uninstall\"; do not edit.\n", n)
	return []hookUnit{
		{QueuePathName, head + fmt.Sprintf(`[Unit]
Description=%[1]s: watch the queue of cPanel hook events
Documentation=%[2]s

[Path]
DirectoryNotEmpty=%[3]s
MakeDirectory=yes
DirectoryMode=0700
Unit=%[4]s

[Install]
WantedBy=multi-user.target
`, product.FullName, doc, p.QueueDir, QueueServiceName)},
		{QueueServiceName, head + fmt.Sprintf(`[Unit]
Description=%[1]s: apply queued cPanel hook events
Documentation=%[2]s
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=%[3]s hook drain %[4]s
`, product.FullName, doc, p.Program, hookFlags(p, true, templates))},
		{ReconcileServiceName, head + fmt.Sprintf(`[Unit]
Description=%[1]s: bring the nginx configuration in line with cPanel
Documentation=%[2]s
After=%[5]s

[Service]
Type=oneshot
ExecStart=%[3]s hook reconcile %[4]s
`, product.FullName, doc, p.Program, hookFlags(p, false, templates), UnitName)},
		{ReconcileTimerName, head + fmt.Sprintf(`[Unit]
Description=%[1]s: periodic reconcile with cPanel
Documentation=%[2]s

[Timer]
OnCalendar=%[3]s
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
`, product.FullName, doc, ReconcileSchedule)},
	}
}

// hookSteps installs the hook script, the units and the cPanel hook
// registrations (A-2). Every step checks first, so running install again
// changes only what differs.
func (in *Installer) hookSteps(ctx context.Context, t *txn, templates string) error {
	if err := t.step(ctx, "write "+in.p.HookScript, func(ctx context.Context) (undoFunc, error) {
		return in.writeFile(ctx, in.p.HookScript, []byte(hooks.ScriptText(in.p.Program, hookEventArgs(in.p))), 0o755, nil)
	}); err != nil {
		return err
	}
	if err := t.step(ctx, "write the units of the hook queue and the reconcile", func(ctx context.Context) (undoFunc, error) {
		var undos []undoFunc
		undo := func(ctx context.Context) error {
			for i := len(undos) - 1; i >= 0; i-- {
				if err := undos[i](ctx); err != nil {
					return err
				}
			}
			return in.daemonReload(ctx)
		}
		for _, u := range hookUnits(in.p, templates) {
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
		return undo, in.daemonReload(ctx)
	}); err != nil {
		return err
	}
	if err := t.step(ctx, "start "+QueuePathName+" and "+ReconcileTimerName, func(ctx context.Context) (undoFunc, error) {
		var started []string
		for _, name := range []string{QueuePathName, ReconcileTimerName} {
			u, err := showUnit(ctx, in.sys, name)
			if err != nil {
				return in.stopUnits(started), err
			}
			if u.Active == "active" && u.UnitFile == "enabled" {
				continue
			}
			if _, err := in.sys.Run(ctx, "systemctl", "enable", "--now", "--", name); err != nil {
				return in.stopUnits(started), err
			}
			started = append(started, name)
		}
		if len(started) == 0 {
			return nil, nil
		}
		return in.stopUnits(started), nil
	}); err != nil {
		return err
	}
	return t.step(ctx, "register the cPanel hooks", func(ctx context.Context) (undoFunc, error) {
		plan, err := hooks.Register(ctx, in.sys.Run, in.p.ManageHooks, in.p.HookScript)
		if len(plan.Add) > 0 || len(plan.Remove) > 0 {
			fmt.Fprintf(in.cfg.Out, "    %d hooks added, %d removed\n", len(plan.Add), len(plan.Remove))
		}
		if plan.Empty() && err == nil {
			return nil, nil
		}
		// Undo removes every registration: a partial set would miss
		// events without anyone noticing.
		return func(ctx context.Context) error {
			_, err := hooks.Unregister(ctx, in.sys.Run, in.p.ManageHooks, in.p.HookScript)
			return err
		}, err
	})
}

func (in *Installer) stopUnits(names []string) undoFunc {
	return func(ctx context.Context) error {
		for i := len(names) - 1; i >= 0; i-- {
			if _, err := in.sys.Run(ctx, "systemctl", "disable", "--now", "--", names[i]); err != nil {
				return err
			}
		}
		return nil
	}
}

// removeHooks is the uninstall part of A-2: the cPanel registrations
// first, so no new event is queued, then the units and the script. The
// queue itself is in the state directory, which uninstall removes.
func (in *Installer) removeHooks(remove func(string, func(context.Context) (bool, error))) {
	unregistered := true
	remove("unregister the cPanel hooks", func(ctx context.Context) (bool, error) {
		if !exists(in.sys, in.p.ManageHooks) {
			return false, nil
		}
		removed, err := hooks.Unregister(ctx, in.sys.Run, in.p.ManageHooks, in.p.HookScript)
		if err != nil {
			unregistered = false
		}
		return len(removed) > 0, err
	})
	remove("remove the units of the hook queue and the reconcile", func(ctx context.Context) (bool, error) {
		changed := false
		for _, name := range []string{ReconcileTimerName, QueuePathName, ReconcileServiceName, QueueServiceName} {
			if u, err := showUnit(ctx, in.sys, name); err == nil && u.Load == "loaded" {
				if _, err := in.sys.Run(ctx, "systemctl", "disable", "--now", "--", name); err != nil {
					return changed, err
				}
				changed = true
			}
		}
		for _, u := range hookUnits(in.p, "") {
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
		reset, err := in.resetFailed(ctx, ReconcileTimerName, QueuePathName, ReconcileServiceName, QueueServiceName)
		return changed || reset, err
	})
	remove("remove "+in.p.HookScript, func(context.Context) (bool, error) {
		if !exists(in.sys, in.p.HookScript) {
			return false, nil
		}
		if !unregistered {
			// cPanel would run a missing script on every event; keep it
			// until the registrations are gone (uninstall again).
			return false, fmt.Errorf("kept %s: the cPanel hooks are still registered", in.p.HookScript)
		}
		return true, in.sys.Remove(in.p.HookScript)
	})
}

// newDomainMode warns when new domains would get nginx mode (M-4) while
// no PHP version is set up for it (docs/php-fpm.md): such a domain cannot
// be rendered without a PHP-FPM socket, so nginx does not serve it.
func (in *Installer) newDomainMode() Findings {
	if in.cfg.Store == nil {
		return nil
	}
	srv, err := in.cfg.Store.LoadServer()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil // the rebuild reports a broken server file
	}
	if model.Resolve(srv, model.Settings{}, model.Settings{}).Mode.Value != model.ModeNginx {
		return nil
	}
	// A version is set up when its directory, named as a version, holds
	// php-fpm.conf (as uninstall counts them). Whether it is the version
	// a new domain gets from MultiPHP is not known here: that domain
	// fails with its own message if not.
	confs, _ := in.sys.Glob(path.Join(in.p.PHPRoot, "*", "php-fpm.conf"))
	for _, c := range confs {
		if _, err := phpfpm.ParseVersion(model.PHPVersion(path.Base(path.Dir(c)))); err == nil {
			return nil
		}
	}
	return Findings{{
		Level: LevelWarning, Code: "new-domain-mode",
		Msg: "domains created from now on get nginx mode (M-4), but no PHP version is set up for nginx mode, so nginx will not serve them",
		Fix: product.Name + ` php add -installed (docs/php-fpm.md), or set {"version": 1, "defaults": {"mode": "proxy"}} in ` + path.Join(in.p.Settings, "server.json"),
	}}
}
