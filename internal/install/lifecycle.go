// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

// Config configures an Installer.
type Config struct {
	Sys   System
	Paths Paths
	// Log is the operation journal (N-9).
	Log *slog.Logger
	// Out receives progress for the administrator.
	Out io.Writer
	Now func() time.Time
	// Sleep waits; tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error

	// Source is the cPanel data: the sites to register (M-5) and the input
	// of the first rebuild.
	Source pipeline.Source
	// Store is the settings store.
	Store *store.Store
	// Rebuild runs "rebuild all" with src as the cPanel data.
	Rebuild func(ctx context.Context, src pipeline.Source) (*pipeline.Report, error)

	// Apache's ports while nginx is enabled. 0 keeps the ports of the last
	// enable, or the defaults on the first one.
	HTTPPort, HTTPSPort uint16
	// CleanCpnginx moves Cpnginx leftovers aside (install only).
	CleanCpnginx bool
	// NoEnable makes install stop before enable.
	NoEnable bool
	// SkipNginxCheck leaves out the check that nginx is built; install.sh
	// runs the checks before it builds nginx.
	SkipNginxCheck bool
	// Templates is the directory of custom templates (T-3) given to
	// install; the hook units pass it to every drain and reconcile, which
	// would otherwise render with the built-in templates. Empty keeps the
	// one recorded at the last install, or sets up <Etc>/templates when
	// none is recorded (U-4: the WHM templates page saves there); "none"
	// clears it.
	Templates string
}

// Installer runs the lifecycle operations. One operation runs at a time,
// across processes (lock file in the state directory).
type Installer struct {
	cfg Config
	sys System
	p   Paths
}

// New checks cfg and fills defaults.
func New(cfg Config) (*Installer, error) {
	if cfg.Sys == nil {
		return nil, errors.New("install: no System")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	cfg.Log = cfg.Log.With("component", "install")
	if cfg.Out == nil {
		cfg.Out = io.Discard
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	if err := checkInternalPorts(cfg.HTTPPort, cfg.HTTPSPort); err != nil {
		return nil, fmt.Errorf("install: %w", err)
	}
	for _, d := range []string{cfg.Paths.Settings, cfg.Paths.Config} {
		if err := checkOwnDir(d); err != nil {
			return nil, fmt.Errorf("install: %w", err)
		}
	}
	// The units run in /, so a relative templates directory would name
	// another one there ("none" clears the recorded one).
	if t := cfg.Templates; t != "" && t != "none" && !path.IsAbs(t) {
		return nil, fmt.Errorf("install: templates directory %q is not an absolute path", t)
	}
	// These paths go into systemd units and the hook script unquoted.
	for _, v := range []string{cfg.Paths.Program, cfg.Paths.Settings, cfg.Paths.Config, cfg.Paths.Nginx,
		cfg.Paths.PIDFile, cfg.Paths.Journal, cfg.Paths.State, cfg.Paths.QueueDir, cfg.Paths.QueueTmp, cfg.Templates} {
		if err := checkUnitPath(v); err != nil {
			return nil, fmt.Errorf("install: %w", err)
		}
	}
	// The unit's tmpfiles entry creates RunDir at boot; a PID file
	// elsewhere would have no directory after a reboot.
	if path.Dir(path.Clean(cfg.Paths.PIDFile)) != path.Clean(cfg.Paths.RunDir) {
		return nil, fmt.Errorf("install: the PID file must be in %s", cfg.Paths.RunDir)
	}
	return &Installer{cfg: cfg, sys: cfg.Sys, p: cfg.Paths}, nil
}

func checkInternalPorts(h, s uint16) error {
	for _, port := range []uint16{h, s} {
		if port == 80 || port == 443 {
			return fmt.Errorf("apache cannot keep port %d: nginx needs it", port)
		}
	}
	if h != 0 && h == s {
		return errors.New("apache's HTTP and HTTPS ports must differ")
	}
	return nil
}

// portsFor returns Apache's internal ports: the configured ones, else
// those of the last enable, else the defaults.
func (in *Installer) portsFor(st State) (uint16, uint16, error) {
	h, s := in.cfg.HTTPPort, in.cfg.HTTPSPort
	if st.ApacheInternal != nil {
		ih, is, err := st.ApacheInternal.ports()
		if err != nil {
			return 0, 0, err
		}
		if h == 0 {
			h = ih
		}
		if s == 0 {
			s = is
		}
	}
	if h == 0 {
		h = DefaultApacheHTTPPort
	}
	if s == 0 {
		s = DefaultApacheHTTPSPort
	}
	return h, s, checkInternalPorts(h, s)
}

func (in *Installer) newTxn(op string) *txn {
	id := op + "-" + in.cfg.Now().UTC().Format("20060102T150405.000Z")
	return &txn{op: id, log: in.cfg.Log, out: in.cfg.Out}
}

func (in *Installer) lock(ctx context.Context) (func(), error) {
	unlock, err := in.sys.Lock(ctx, in.p.lockFile())
	if err != nil {
		return nil, fmt.Errorf("install lock: %w", err)
	}
	return func() { _ = unlock() }, nil
}

// noUndo is the undo of a step that changed something harmless to leave.
func noUndo(context.Context) error { return nil }

// Check runs the checks of install without changing anything (I-4, U-17).
func (in *Installer) Check(ctx context.Context) (Findings, State, error) {
	st, _, err := loadState(in.sys, in.p)
	if err != nil {
		return nil, st, err
	}
	f := in.preflight(ctx, st)
	if h, s, err := in.portsFor(st); err == nil {
		f = append(f, checkFirewall(ctx, in.sys, in.p, h, s)...)
	}
	f = append(f, in.checkGuard(ctx, st)...)
	return f, st, nil
}

// preflight checks the server before install and enable (I-4).
func (in *Installer) preflight(ctx context.Context, st State) Findings {
	var f Findings
	c := checker{sys: in.sys, p: in.p}
	c.checkOS(&f)
	c.checkCPanel(&f)
	pkgs, err := c.eaPackages(ctx)
	switch {
	case err != nil:
		f.add(LevelError, "easyapache", "", "cannot list EasyApache 4 packages: %v", err)
	case !slices.Contains(pkgs, "ea-apache24"):
		f.add(LevelError, "easyapache", "", "Apache 2.4 from EasyApache 4 (ea-apache24) is not installed; it serves proxy and hybrid sites")
	}
	c.checkConflicts(&f, pkgs)
	c.checkLeftovers(ctx, &f)
	c.checkRemoteIP(&f)

	switch {
	case in.cfg.SkipNginxCheck:
	case !exists(in.sys, in.p.Nginx):
		f.add(LevelError, "nginx-build", "run build/nginx/build.sh from the release archive (install.sh does it)", "nginx is not built: %s does not exist", in.p.Nginx)
	default:
		// "nginx -v" prints the version on standard error, which Run
		// returns only on failure.
		if _, err := in.sys.Run(ctx, in.p.Nginx, "-v"); err != nil {
			f.add(LevelError, "nginx-build", "rebuild nginx with build/nginx/build.sh", "%s does not run: %v", in.p.Nginx, err)
		} else {
			f.add(LevelInfo, "nginx-build", "", "nginx is built: %s", in.p.Nginx)
		}
	}

	ih, is, err := in.portsFor(st)
	if err != nil {
		f.add(LevelError, "port", "", "%v", err)
	}
	l, err := c.listeners(ctx)
	if err != nil {
		f.add(LevelError, "port", "", "cannot list listening ports: %v", err)
	} else {
		// The plugin's nginx may hold 80 and 443 also when the state does
		// not say enabled: a run that stopped after starting it.
		ours := st.Enabled || unitActive(ctx, in.sys, UnitName)
		checkPorts(&f, l, func(name string) bool { return isApache(name) || (ours && name == "nginx") }, ih, is)
	}

	cur, err := getApachePorts(ctx, in.sys, in.p)
	switch {
	case err != nil:
		f.add(LevelError, "apache", "", "cannot read Apache's ports from Tweak Settings: %v", err)
	case st.ApacheOriginal == nil:
		h, s, err := cur.ports()
		if err != nil {
			f.add(LevelError, "apache", "", "%v", err)
		} else if h != 80 || s != 443 {
			f.add(LevelError, "apache", "find what moved Apache and remove it, or set the ports back to 80 and 443 in WHM > Tweak Settings",
				"Apache is set to %s and %s instead of ports 80 and 443; another proxy is probably installed", cur.HTTP, cur.HTTPS)
		}
	}
	return f
}

func (in *Installer) mustPass(f Findings) error {
	errs := f.Errors()
	if len(errs) == 0 {
		return nil
	}
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Msg
	}
	return fmt.Errorf("checks failed: %s", strings.Join(msgs, "; "))
}

// Install installs the plugin and, unless NoEnable, enables it. Running it
// again on an installed server updates the unit and restarts nginx if its
// binary changed (I-1). On failure everything this run did is undone.
func (in *Installer) Install(ctx context.Context) (Findings, error) {
	unlock, err := in.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, _, err := loadState(in.sys, in.p)
	if err != nil {
		return nil, err
	}
	f := in.preflight(ctx, st)
	if err := in.mustPass(f); err != nil {
		return f, err
	}
	t := in.newTxn("install")
	t.log.Info("operation start", "op", t.op, "version", product.Version)
	prev := st
	run := func() error {
		if in.cfg.CleanCpnginx {
			if err := t.step(ctx, "move Cpnginx leftovers aside", func(ctx context.Context) (undoFunc, error) {
				return in.cleanLeftovers(ctx, &st)
			}); err != nil {
				return err
			}
		}
		if err := t.step(ctx, "write "+in.p.TmpFiles, func(ctx context.Context) (undoFunc, error) {
			undo, err := in.writeFile(ctx, in.p.TmpFiles, []byte(tmpfilesText(in.p)), 0o644, nil)
			if err != nil {
				return nil, err
			}
			if _, err := in.sys.Run(ctx, "systemd-tmpfiles", "--create", in.p.TmpFiles); err != nil {
				return undo, err
			}
			return undo, nil
		}); err != nil {
			return err
		}
		unitChanged := false
		if err := t.step(ctx, "write "+in.p.Unit, func(ctx context.Context) (undoFunc, error) {
			undo, err := in.writeFile(ctx, in.p.Unit, []byte(unitText(in.p)), 0o644, in.daemonReload)
			if err != nil || undo == nil {
				return undo, err
			}
			unitChanged = true
			return undo, in.daemonReload(ctx)
		}); err != nil {
			return err
		}
		if !st.SitesRegistered {
			if err := t.step(ctx, "give the existing sites proxy mode (M-5)", func(ctx context.Context) (undoFunc, error) {
				return noUndo, in.registerSites(ctx)
			}); err != nil {
				return err
			}
			st.SitesRegistered = true
		}
		st.Installed = true
		switch in.cfg.Templates {
		case "":
			if st.Templates == "" && !st.NoTemplates {
				dir := path.Join(in.p.Etc, "templates")
				if err := t.step(ctx, "create "+dir, func(context.Context) (undoFunc, error) {
					return in.mkdirStep(dir)
				}); err != nil {
					return err
				}
				st.Templates = dir
			}
		case "none":
			st.Templates, st.NoTemplates = "", true
		default:
			st.Templates, st.NoTemplates = in.cfg.Templates, false
		}
		for _, d := range []string{in.p.Settings, in.p.Config} {
			if !slices.Contains(st.Dirs, d) {
				st.Dirs = append(st.Dirs, d)
			}
		}
		if err := in.saveStateStep(ctx, t, &st, prev); err != nil {
			return err
		}
		// After the state is saved: the queue drops events while the
		// state does not say the existing sites are registered (M-5).
		if err := in.hookSteps(ctx, t, st.Templates); err != nil {
			return err
		}
		// Before the first rebuild, which sends nginx's lines to the
		// relay only when its unit exists.
		if err := in.domLogSteps(ctx, t); err != nil {
			return err
		}
		if err := in.whmSteps(ctx, t); err != nil {
			return err
		}
		if err := in.cpanelSteps(ctx, t); err != nil {
			return err
		}
		if in.cfg.NoEnable {
			return nil
		}
		return in.enableSteps(ctx, t, &st, unitChanged)
	}
	if err := run(); err != nil {
		if rerr := t.rollback(ctx); rerr != nil {
			err = errors.Join(err, rerr)
		}
		t.log.Error("operation failed", "op", t.op, "error", err.Error())
		return f, err
	}
	t.log.Info("operation done", "op", t.op)
	if in.cfg.CleanCpnginx {
		// The leftovers found before were moved: report what is left now.
		f = slices.DeleteFunc(f, func(x Finding) bool { return x.Code == "cpnginx-leftover" || x.Code == "nginx-unit" })
		checker{sys: in.sys, p: in.p}.checkLeftovers(ctx, &f)
	}
	if st.Enabled {
		f = append(f, in.firewall(ctx, st)...)
	}
	f = append(f, in.newDomainMode()...)
	return f, nil
}

// Enable moves Apache to the internal ports and starts nginx (I-6).
func (in *Installer) Enable(ctx context.Context) (Findings, error) {
	unlock, err := in.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, _, err := loadState(in.sys, in.p)
	if err != nil {
		return nil, err
	}
	if !st.Installed {
		return nil, fmt.Errorf("%s is not installed; run \"%s install\"", product.Name, product.Name)
	}
	f := in.preflight(ctx, st)
	if err := in.mustPass(f); err != nil {
		return f, err
	}
	t := in.newTxn("enable")
	t.log.Info("operation start", "op", t.op)
	if err := in.enableSteps(ctx, t, &st, false); err != nil {
		if rerr := t.rollback(ctx); rerr != nil {
			err = errors.Join(err, rerr)
		}
		t.log.Error("operation failed", "op", t.op, "error", err.Error())
		return f, err
	}
	t.log.Info("operation done", "op", t.op)
	return append(f, in.firewall(ctx, st)...), nil
}

func (in *Installer) firewall(ctx context.Context, st State) Findings {
	if st.ApacheInternal == nil {
		return nil
	}
	h, s, err := st.ApacheInternal.ports()
	if err != nil {
		return nil
	}
	return checkFirewall(ctx, in.sys, in.p, h, s)
}

func (in *Installer) internalPorts(st State) (ApachePorts, error) {
	hp, sp, err := in.portsFor(st)
	if err != nil {
		return ApachePorts{}, err
	}
	h, err := withPort(st.ApacheOriginal.HTTP, hp)
	if err != nil {
		return ApachePorts{}, err
	}
	s, err := withPort(st.ApacheOriginal.HTTPS, sp)
	if err != nil {
		return ApachePorts{}, err
	}
	return ApachePorts{HTTP: h, HTTPS: s}, nil
}

// apacheListens reports whether Apache listens on both ports and on
// neither of the others.
func (in *Installer) apacheListens(ctx context.Context, want ApachePorts, notOn ...uint16) (bool, error) {
	l, err := checker{sys: in.sys, p: in.p}.listeners(ctx)
	if err != nil {
		return false, err
	}
	h, s, err := want.ports()
	if err != nil {
		return false, err
	}
	on := func(port uint16) bool { return slices.ContainsFunc(l[port], isApache) }
	if !on(h) || !on(s) {
		return false, nil
	}
	for _, port := range notOn {
		if on(port) {
			return false, nil
		}
	}
	return true, nil
}

// moveApache sets the Tweak Settings to to, rebuilds httpd.conf and
// returns an undo that sets from again. *restarted tells the undo whether
// Apache was restarted with the new value and must be restarted again.
func (in *Installer) moveApache(ctx context.Context, from, to ApachePorts, restarted *bool) (undoFunc, error) {
	undo := func(ctx context.Context) error {
		if err := setApachePorts(ctx, in.sys, in.p, from); err != nil {
			return err
		}
		if _, err := in.sys.Run(ctx, in.p.RebuildHTTPDConf); err != nil {
			return err
		}
		if *restarted {
			return in.settleApache(ctx, from)
		}
		// Apache was not restarted by us, but cPanel has queued its own
		// restart since the first set_tweaksetting; a restart of the
		// steps undone after this one must not run at the same time.
		return in.waitApacheQueue(ctx)
	}
	if err := setApachePorts(ctx, in.sys, in.p, to); err != nil {
		return undo, err
	}
	// rebuildhttpdconf rewrites httpd.conf and does not restart Apache
	// ("build_apache_conf --help" on the test server).
	if _, err := in.sys.Run(ctx, in.p.RebuildHTTPDConf); err != nil {
		return undo, err
	}
	return undo, nil
}

// restartApache restarts Apache with cPanel's script and checks that it
// listens where the Tweak Settings say. Assumption: the script may return
// before Apache has bound its ports, so the check is retried for a while.
func (in *Installer) restartApache(ctx context.Context, want ApachePorts, notOn ...uint16) error {
	if _, err := in.sys.Run(ctx, in.p.RestartHTTPD); err != nil {
		return err
	}
	for i := 0; ; i++ {
		ok, err := in.apacheListens(ctx, want, notOn...)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if i == apacheWaitTries {
			return fmt.Errorf("apache was restarted but does not listen on %s and %s", want.HTTP, want.HTTPS)
		}
		if err := in.cfg.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// apacheWaitTries is how many seconds restartApache waits for the ports.
const apacheWaitTries = 15

// settleApache brings Apache to want after a Tweak Settings change of its
// ports. cPanel queues its own rebuild of httpd.conf and forced restart of
// Apache on that change (build_apache_conf and apache_restart in
// queueprocd's queue, observed on the test server). A restart of ours at
// the same time races with it: on a server with 400 domains both waited
// about two minutes, with no web server on ports 80 and 443 meanwhile
// (docs/scale.md). So settleApache waits for cPanel's restart and restarts
// Apache itself only if Apache does not listen on want once the queue
// holds no Apache task, if the queue cannot be read, or if the task is
// still queued after apacheQueueWaitTries seconds.
func (in *Installer) settleApache(ctx context.Context, want ApachePorts, notOn ...uint16) error {
	idle := 0 // seconds with no Apache task queued and Apache not on want
	for i := 0; ; i++ {
		q, err := in.apacheQueued()
		if err != nil {
			in.cfg.Log.Info("restarting Apache without waiting for cPanel's queue", "error", err.Error())
			return in.restartApache(ctx, want, notOn...)
		}
		if !q.restart {
			// A rebuild queued after the restart does not restart Apache
			// again; one queued before it means the restart is still to
			// come unless Apache already listens on want.
			ok, err := in.apacheListens(ctx, want, notOn...)
			if err != nil {
				return err
			}
			if ok {
				return nil
			}
			if !q.rebuild {
				// cPanel's task may leave the queue a moment before
				// Apache has bound its ports: give it apacheWaitTries
				// seconds, as after a restart of ours.
				if idle == apacheWaitTries {
					return in.restartApache(ctx, want, notOn...)
				}
				idle++
			}
		}
		if i == apacheQueueWaitTries {
			in.cfg.Log.Info("cPanel's Apache task is still queued; restarting Apache", "waited_s", i)
			return in.restartApache(ctx, want, notOn...)
		}
		if i == apacheWaitNotice {
			fmt.Fprintf(in.cfg.Out, "    waiting for cPanel to restart Apache (queueprocd)\n")
		}
		if err := in.cfg.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// waitApacheQueue waits, for at most apacheQueueWaitTries seconds, while
// cPanel's Apache restart is queued, so that a restart of ours does not
// run at the same time. A queue that cannot be read is not waited for.
func (in *Installer) waitApacheQueue(ctx context.Context) error {
	for i := 0; i < apacheQueueWaitTries; i++ {
		q, err := in.apacheQueued()
		if err != nil || !q.restart {
			return nil
		}
		if err := in.cfg.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
	return nil
}

// apacheWaitNotice is after how many seconds of waiting settleApache says
// so on the terminal.
const apacheWaitNotice = 5

// apacheQueueWaitTries is how many seconds settleApache waits for cPanel's
// Apache tasks. On the test server they were done within about 15 s of
// the Tweak Settings change; a stuck queue still ends in a restart of ours.
const apacheQueueWaitTries = 300

// apacheTasks are cPanel's Apache tasks in queueprocd's queue, waiting,
// running or deferred.
type apacheTasks struct{ restart, rebuild bool }

// apacheQueued reads queueprocd's queue. The file is cPanel's TaskQueue
// (["TaskQueue", version, {...}]); its format is not documented, so any
// other content is an error and the caller restarts Apache itself.
func (in *Installer) apacheQueued() (apacheTasks, error) {
	data, err := in.sys.ReadFile(in.p.ServersQueue)
	if err != nil {
		return apacheTasks{}, err
	}
	return parseApacheTasks(data)
}

func parseApacheTasks(data []byte) (apacheTasks, error) {
	var top []json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return apacheTasks{}, fmt.Errorf("cPanel's task queue: %w", err)
	}
	var kind string
	if len(top) != 3 || json.Unmarshal(top[0], &kind) != nil || kind != "TaskQueue" {
		return apacheTasks{}, errors.New("cPanel's task queue: unknown format")
	}
	type task struct {
		Command string `json:"_command"`
	}
	var q struct {
		Waiting    *[]task `json:"waiting_queue"`
		Processing *[]task `json:"processing_queue"`
		Deferral   *[]task `json:"deferral_queue"`
	}
	if err := json.Unmarshal(top[2], &q); err != nil {
		return apacheTasks{}, fmt.Errorf("cPanel's task queue: %w", err)
	}
	if q.Waiting == nil || q.Processing == nil || q.Deferral == nil {
		return apacheTasks{}, errors.New("cPanel's task queue: unknown format")
	}
	var a apacheTasks
	for _, l := range [][]task{*q.Waiting, *q.Processing, *q.Deferral} {
		for _, t := range l {
			switch t.Command {
			case "apache_restart":
				a.restart = true
			case "build_apache_conf":
				a.rebuild = true
			}
		}
	}
	return a, nil
}

// restoreApache sets Apache back to orig and restarts it. It is the way
// back to "sites on Apache" when nginx cannot serve them.
func (in *Installer) restoreApache(ctx context.Context, orig ApachePorts) error {
	if err := setApachePorts(ctx, in.sys, in.p, orig); err != nil {
		return err
	}
	if _, err := in.sys.Run(ctx, in.p.RebuildHTTPDConf); err != nil {
		return err
	}
	return in.settleApache(ctx, orig)
}

func (in *Installer) enableSteps(ctx context.Context, t *txn, st *State, unitChanged bool) error {
	prev := *st
	cur, err := getApachePorts(ctx, in.sys, in.p)
	if err != nil {
		return err
	}
	if st.ApacheOriginal == nil {
		o := cur
		st.ApacheOriginal = &o
	}
	internal, err := in.internalPorts(*st)
	if err != nil {
		return err
	}
	// Changing the ports while nginx serves the sites would point nginx at
	// ports Apache does not listen on yet; it goes through disable.
	if prev.Enabled && prev.ApacheInternal != nil && *prev.ApacheInternal != internal {
		return fmt.Errorf("apache's ports cannot change while %s is enabled: run \"%s disable\" first", product.Name, product.Name)
	}
	st.ApacheInternal = &internal
	// Record the original ports before touching them, so a crash in the
	// middle still leaves disable and uninstall able to restore them. The
	// undo of this record is skipped once another undo failed (txn).
	if err := in.saveStateStep(ctx, t, st, prev); err != nil {
		return err
	}
	moved, err := in.apacheListens(ctx, internal, 80, 443)
	if err != nil {
		return err
	}
	// The account first: rebuild renders "user" with it once it exists.
	if err := t.step(ctx, "create the account of nginx's workers ("+render.NginxUser+")", func(ctx context.Context) (undoFunc, error) {
		undo, err := in.ensureNginxUser(ctx, st)
		if err != nil || undo == nil {
			return undo, err
		}
		// Recorded at once: the account stays on a rollback, and
		// uninstall must still know it is the plugin's (saveStateStep
		// keeps the flag when it restores an earlier state).
		return undo, saveState(in.sys, in.p, *st, in.cfg.Now())
	}); err != nil {
		return err
	}
	// The configuration is built first, before Apache is touched: on a
	// large server it takes long, and Apache serves the sites meanwhile:
	// the Tweak Settings change below restarts it (settleApache).
	if err := t.step(ctx, "rebuild the nginx configuration of all sites", func(ctx context.Context) (undoFunc, error) {
		return noUndo, in.firstRebuild(ctx, internal)
	}); err != nil {
		return err
	}
	restarted := false
	remoteIPChanged := false
	// tweaked: the Tweak Settings changed, so cPanel restarts Apache
	// (settleApache).
	tweaked := false
	if err := t.step(ctx, "let Apache take the visitor address from nginx (mod_remoteip)", func(ctx context.Context) (undoFunc, error) {
		undo, err := in.writeRemoteIP(ctx, st, &restarted)
		remoteIPChanged = undo != nil || st.ApacheRestartPending
		return undo, err
	}); err != nil {
		return err
	}
	if err := t.step(ctx, fmt.Sprintf("set Apache to %s and %s in Tweak Settings", internal.HTTP, internal.HTTPS), func(ctx context.Context) (undoFunc, error) {
		switch {
		case cur == internal && moved && prev.Enabled:
			return nil, nil
		case cur == internal && moved:
			// An earlier run moved Apache but did not finish: nothing to
			// change now, but a failure later must still move it back.
			restarted = true
			orig := *st.ApacheOriginal
			return func(ctx context.Context) error { return in.restoreApache(ctx, orig) }, nil
		}
		// A run that stopped after the Tweak Settings change left the
		// internal ports in cur; undo must still go back to the original.
		from := cur
		if cur == internal {
			from = *st.ApacheOriginal
		}
		tweaked = true
		return in.moveApache(ctx, from, internal, &restarted)
	}); err != nil {
		return err
	}
	if err := t.step(ctx, "restart Apache on the internal ports", func(ctx context.Context) (undoFunc, error) {
		if moved && !remoteIPChanged {
			return nil, nil
		}
		restarted = true // even a failed restart may have changed the ports
		if tweaked {
			return noUndo, in.settleApache(ctx, internal, 80, 443)
		}
		return noUndo, in.restartApache(ctx, internal, 80, 443)
	}); err != nil {
		return err
	}
	if err := t.step(ctx, "start "+UnitName+" on ports 80 and 443", func(ctx context.Context) (undoFunc, error) {
		return in.startNginx(ctx, t, st, unitChanged)
	}); err != nil {
		return err
	}
	// nginx runs with its own account now (the rebuild reloaded it, or it
	// was started with it); the workers of before finish first.
	if err := t.step(ctx, "wait for nginx's workers to run as "+render.NginxUser+", give them "+in.p.Cache, func(ctx context.Context) (undoFunc, error) {
		if err := in.waitWorkers(ctx); err != nil {
			return nil, err
		}
		return noUndo, in.chownCache(ctx)
	}); err != nil {
		return err
	}
	if err := t.step(ctx, "let only nginx and root connect to Apache's internal ports (firewall, M-6)", func(ctx context.Context) (undoFunc, error) {
		h, s, err := internal.ports()
		if err != nil {
			return nil, err
		}
		undo := func(ctx context.Context) error { return in.GuardRemove(ctx) }
		return undo, in.applyGuard(ctx, []uint16{h, s})
	}); err != nil {
		return err
	}
	if err := t.step(ctx, "keep that rule after \"csf -r\" (csfpost.sh)", func(ctx context.Context) (undoFunc, error) {
		return in.writeCSFPost(ctx)
	}); err != nil {
		return err
	}
	if err := t.step(ctx, "monitor nginx with cPanel's chkservd", func(ctx context.Context) (undoFunc, error) {
		return in.monitorStep(ctx, monitorOn)
	}); err != nil {
		return err
	}
	before := *st
	before.Enabled = prev.Enabled
	st.Enabled = true
	st.ApacheRestartPending = false
	return in.saveStateStep(ctx, t, st, before)
}

func (in *Installer) monitorStep(ctx context.Context, want monitorState) (undoFunc, error) {
	was := currentMonitor(in.sys, in.p)
	if was == want {
		return nil, nil
	}
	undo := func(ctx context.Context) error {
		_, err := setMonitor(ctx, in.sys, in.p, was)
		return err
	}
	if _, err := setMonitor(ctx, in.sys, in.p, want); err != nil {
		return undo, err
	}
	return undo, nil
}

// startNginx enables and starts the unit. A running nginx is restarted when
// its binary or unit changed (upgrade, I-1).
func (in *Installer) startNginx(ctx context.Context, t *txn, st *State, unitChanged bool) (undoFunc, error) {
	sum, err := in.nginxSum()
	if err != nil {
		return nil, err
	}
	u, err := showUnit(ctx, in.sys, UnitName)
	if err != nil {
		return nil, err
	}
	stop := func(ctx context.Context) error {
		_, err := in.sys.Run(ctx, "systemctl", "disable", "--now", "--", UnitName)
		return err
	}
	if u.Active == "active" {
		if u.UnitFile != "enabled" {
			if _, err := in.sys.Run(ctx, "systemctl", "enable", "--", UnitName); err != nil {
				return nil, err
			}
		}
		if sum == st.NginxSHA256 && !unitChanged {
			if u.UnitFile != "enabled" {
				return noUndo, nil
			}
			return nil, nil
		}
		return in.restartNginx(ctx, t, st, sum)
	}
	l, err := checker{sys: in.sys, p: in.p}.listeners(ctx)
	if err != nil {
		return nil, err
	}
	for _, port := range []uint16{80, 443} {
		if len(l[port]) > 0 {
			return nil, fmt.Errorf("port %d is still used by %s", port, strings.Join(l[port], ", "))
		}
	}
	if _, err := in.sys.Run(ctx, "systemctl", "enable", "--now", "--", UnitName); err != nil {
		return stop, err
	}
	if !unitActive(ctx, in.sys, UnitName) {
		return stop, fmt.Errorf("%s did not start; see \"journalctl -u %s\"", UnitName, UnitName)
	}
	st.NginxSHA256 = sum
	return stop, nil
}

// restartNginx restarts a running nginx after an upgrade: the old binary
// keeps running until then (docs/build.md). The new binary tests the live
// configuration first. The old binary is already replaced, so a failed
// restart cannot be undone; the sites are then given back to Apache, as
// disable does, and enable can be run again once the cause is fixed.
func (in *Installer) restartNginx(ctx context.Context, t *txn, st *State, sum string) (undoFunc, error) {
	conf := path.Join(in.p.Config, "live", apply.DefaultMainFile)
	if _, err := in.sys.Run(ctx, in.p.Nginx, "-t", "-q", "-c", conf); err != nil {
		return nil, fmt.Errorf("the new nginx rejects the configuration; nginx keeps running the old binary: %w", err)
	}
	_, rerr := in.sys.Run(ctx, "systemctl", "restart", "--", UnitName)
	if rerr == nil && unitActive(ctx, in.sys, UnitName) {
		st.NginxSHA256 = sum
		return noUndo, nil
	}
	if rerr == nil {
		rerr = fmt.Errorf("%s is not active after the restart", UnitName)
	}
	orig := *st.ApacheOriginal
	fallback := func(ctx context.Context) error {
		// chkservd would keep restarting nginx against Apache on 80/443.
		_, merr := setMonitor(ctx, in.sys, in.p, monitorOff)
		_, serr := in.sys.Run(ctx, "systemctl", "disable", "--now", "--", UnitName)
		if err := errors.Join(merr, serr, in.restoreApache(ctx, orig)); err != nil {
			return err
		}
		next := *st
		next.Enabled = false
		t.keepState = true
		return saveState(in.sys, in.p, next, in.cfg.Now())
	}
	return fallback, fmt.Errorf("%s did not restart with the new binary (%w); the sites go back to Apache; see \"journalctl -u %s\", then run \"%s enable\"", UnitName, rerr, UnitName, product.Name)
}

func (in *Installer) nginxSum() (string, error) {
	data, err := in.sys.ReadFile(in.p.Nginx)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:]), nil
}

// apacheSource gives a rebuild Apache's internal ports before Apache is on
// them: enable's first rebuild, and every rebuild while the plugin is
// disabled (RenderSource). The cPanel data names Apache's address; the
// ports are the ones enable sets.
type apacheSource struct {
	pipeline.Source
	http, https uint16
}

func (s apacheSource) Server(ctx context.Context) (pipeline.ServerData, error) {
	sd, err := s.Source.Server(ctx)
	if err != nil {
		return sd, err
	}
	if sd.Apache == nil || !sd.Apache.HTTP.IsValid() {
		return sd, errors.New("the cPanel data gives no address of Apache")
	}
	a := *sd.Apache
	// cPanel writes Apache's Listen directives from the same Tweak
	// Settings (internal/cpanel), so after the move they name the new
	// ports where they name the current ones now.
	move := map[uint16]uint16{a.HTTP.Port(): s.http}
	a.HTTP = netip.AddrPortFrom(a.HTTP.Addr(), s.http)
	if a.HTTPS.IsValid() {
		move[a.HTTPS.Port()] = s.https
		a.HTTPS = netip.AddrPortFrom(a.HTTPS.Addr(), s.https)
	}
	if a.Listen != nil {
		a.Listen = make([]netip.AddrPort, len(sd.Apache.Listen))
		for i, l := range sd.Apache.Listen {
			if p, ok := move[l.Port()]; ok {
				l = netip.AddrPortFrom(l.Addr(), p)
			}
			a.Listen[i] = l
		}
	}
	sd.Apache = &a
	return sd, nil
}

// RenderSource returns the cPanel data that a rebuild outside the
// installer (rebuild, the hooks, the panels) renders with. While the
// plugin is installed but disabled, cPanel lists Apache on its original
// ports, 80 and 443, where nginx listens once enabled: rendered as they
// are, every domain would fail with "nginx listens there itself". The
// configuration is then rendered for the internal ports of the last
// enable (State.ApacheInternal, else the defaults, as enable picks them),
// so that it is current when enable puts nginx in front again. Enable
// rebuilds everything with the ports it sets in any case. While enabled,
// or not installed, src is returned as it is.
func RenderSource(src pipeline.Source, st State) (pipeline.Source, error) {
	if !st.Installed || st.Enabled {
		return src, nil
	}
	h, s := uint16(DefaultApacheHTTPPort), uint16(DefaultApacheHTTPSPort)
	if st.ApacheInternal != nil {
		var err error
		if h, s, err = st.ApacheInternal.ports(); err != nil {
			return nil, fmt.Errorf("installer state: Apache's internal ports: %w", err)
		}
		if h == 0 || s == 0 {
			return nil, fmt.Errorf("installer state: Apache's internal ports %s and %s: port 0", st.ApacheInternal.HTTP, st.ApacheInternal.HTTPS)
		}
	}
	if err := checkInternalPorts(h, s); err != nil {
		return nil, fmt.Errorf("installer state: %w", err)
	}
	return apacheSource{Source: src, http: h, https: s}, nil
}

// firstRebuild applies the configuration of every site before nginx
// starts. Sites that fail keep working: unknown names go to Apache
// (docs/templates.md). The configuration must exist, or nginx cannot start.
func (in *Installer) firstRebuild(ctx context.Context, internal ApachePorts) error {
	if in.cfg.Source == nil || in.cfg.Rebuild == nil {
		return errors.New("no cPanel data source")
	}
	h, s, err := internal.ports()
	if err != nil {
		return err
	}
	rep, err := in.cfg.Rebuild(ctx, apacheSource{Source: in.cfg.Source, http: h, https: s})
	if err != nil {
		return err
	}
	if !rep.Applied {
		return fmt.Errorf("rebuild %s applied nothing (%d domains failed); see the journal", rep.ID, rep.Count(pipeline.OutcomeFailed))
	}
	fmt.Fprintf(in.cfg.Out, "    rebuild %s: %d applied, %d failed\n", rep.ID, rep.Count(pipeline.OutcomeApplied), rep.Count(pipeline.OutcomeFailed))
	for _, d := range rep.Domains {
		if d.Outcome != pipeline.OutcomeApplied && d.Outcome != pipeline.OutcomeRemoved {
			fmt.Fprintf(in.cfg.Out, "    warning: %s %s at %s: %s (served by Apache)\n", d.Domain, d.Outcome, d.Stage, d.Error)
		}
	}
	return nil
}

// registerSites gives every domain that exists now proxy mode (M-5, I-5).
// An account that cannot be read is reported and skipped (N-4): its
// domains get no configuration and stay with Apache.
func (in *Installer) registerSites(ctx context.Context) error {
	if in.cfg.Source == nil || in.cfg.Store == nil {
		return errors.New("no cPanel data source or settings store")
	}
	users, err := in.cfg.Source.Users(ctx)
	if err != nil {
		return err
	}
	var domains []model.Domain
	for _, u := range users {
		a, err := in.cfg.Source.Account(ctx, u)
		if err != nil {
			fmt.Fprintf(in.cfg.Out, "    warning: account %s skipped: %v\n", u, err)
			in.cfg.Log.Warn("account skipped", "user", string(u), "error", err.Error())
			continue
		}
		for _, d := range a.Domains {
			domains = append(domains, d.Name)
		}
	}
	unlock, err := in.sys.Lock(ctx, path.Join(in.cfg.Store.Root(), ".lock"))
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	srv, err := in.cfg.Store.LoadServer()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	n, err := in.cfg.Store.InitExistingSites(srv, domains)
	fmt.Fprintf(in.cfg.Out, "    %d of %d domains registered in proxy mode\n", n, len(domains))
	return err
}

func (in *Installer) daemonReload(ctx context.Context) error {
	_, err := in.sys.Run(ctx, "systemctl", "daemon-reload")
	return err
}

// writeFile writes data to p unless it already holds it, and returns an
// undo that restores the previous content (or removes the file and the
// directories the write created, while they are empty) and then calls
// after.
func (in *Installer) writeFile(_ context.Context, p string, data []byte, perm fs.FileMode, after func(context.Context) error) (undoFunc, error) {
	old, err := in.sys.ReadFile(p)
	if err != nil && !isNotExist(err) {
		return nil, err
	}
	had := err == nil
	if had && bytes.Equal(old, data) {
		return nil, nil
	}
	var created []string
	if !had {
		if created, err = in.missingDirs(path.Dir(p)); err != nil {
			return nil, err
		}
	}
	undo := func(ctx context.Context) error {
		var err error
		if had {
			err = in.sys.WriteFile(p, old, perm)
		} else if err = in.sys.Remove(p); err == nil {
			err = in.removeEmptyDirs(created)
		}
		if err == nil && after != nil {
			err = after(ctx)
		}
		return err
	}
	if err := in.sys.WriteFile(p, data, perm); err != nil {
		// The directories may have been created before the write failed.
		return nil, errors.Join(err, in.removeEmptyDirs(created))
	}
	return undo, nil
}

func (in *Installer) saveStateStep(ctx context.Context, t *txn, st *State, prev State) error {
	return t.step(ctx, "save the installer state", func(context.Context) (undoFunc, error) {
		if err := saveState(in.sys, in.p, *st, in.cfg.Now()); err != nil {
			return nil, err
		}
		return func(context.Context) error {
			if t.keepState {
				t.log.Info("state kept", "op", t.op)
				return nil
			}
			// The account of nginx's workers is not removed on a
			// rollback, so the record that it is the plugin's stays.
			prev.NginxUserCreated = prev.NginxUserCreated || st.NginxUserCreated
			if !prev.Installed && !prev.SitesRegistered && prev.ApacheOriginal == nil && !prev.NginxUserCreated {
				return in.sys.Remove(in.p.stateFile())
			}
			return saveState(in.sys, in.p, prev, in.cfg.Now())
		}, nil
	})
}

// cleanLeftovers moves Cpnginx leftovers into the state directory and
// disables a stale nginx.service. Only what checkLeftovers names as
// movable is touched; the undo puts everything back.
func (in *Installer) cleanLeftovers(ctx context.Context, st *State) (undoFunc, error) {
	var undos []undoFunc
	undo := func(ctx context.Context) error {
		var errs []error
		for i := len(undos) - 1; i >= 0; i-- {
			errs = append(errs, undos[i](ctx))
		}
		return errors.Join(errs...)
	}
	n, err := checker{sys: in.sys, p: in.p}.nginxUnit(ctx)
	if err != nil {
		return nil, err
	}
	if n != nil && n.stale && n.info.UnitFile == "enabled" {
		if _, err := in.sys.Run(ctx, "systemctl", "disable", "--", "nginx.service"); err != nil {
			return undo, err
		}
		st.DisabledUnits = append(st.DisabledUnits, "nginx.service")
		undos = append(undos, func(ctx context.Context) error {
			_, err := in.sys.Run(ctx, "systemctl", "enable", "--", "nginx.service")
			return err
		})
	}
	for _, p := range movableLeftovers {
		if !exists(in.sys, p) {
			continue
		}
		dst := path.Join(in.p.leftoversDir(), strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", "_"))
		if err := in.sys.Rename(p, dst); err != nil {
			return undo, err
		}
		if st.Moved == nil {
			st.Moved = map[string]string{}
		}
		st.Moved[p] = dst
		undos = append(undos, func(context.Context) error { return in.sys.Rename(dst, p) })
	}
	if len(undos) == 0 {
		return nil, nil
	}
	return undo, nil
}

// Disable stops nginx and gives the ports back to Apache, so the sites
// are served by Apache alone (I-6). The plugin stays installed.
func (in *Installer) Disable(ctx context.Context) error {
	unlock, err := in.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return in.disable(ctx)
}

func (in *Installer) disable(ctx context.Context) error {
	st, _, err := loadState(in.sys, in.p)
	if err != nil {
		return err
	}
	if !st.Installed {
		return fmt.Errorf("%s is not installed", product.Name)
	}
	if st.ApacheOriginal == nil {
		// Enable never ran: Apache was not moved, only nginx may need to stop.
		o, err := getApachePorts(ctx, in.sys, in.p)
		if err != nil {
			return err
		}
		st.ApacheOriginal = &o
	}
	t := in.newTxn("disable")
	t.log.Info("operation start", "op", t.op)
	run := func() error {
		prev := st
		if err := t.step(ctx, "stop monitoring nginx with chkservd", func(ctx context.Context) (undoFunc, error) {
			if currentMonitor(in.sys, in.p) == monitorRemoved {
				return nil, nil
			}
			return in.monitorStep(ctx, monitorOff)
		}); err != nil {
			return err
		}
		orig := *st.ApacheOriginal
		cur, err := getApachePorts(ctx, in.sys, in.p)
		if err != nil {
			return err
		}
		h, s, err := orig.ports()
		if err != nil {
			return err
		}
		back, err := in.apacheListens(ctx, orig)
		if err != nil {
			return err
		}
		var notOn []uint16
		if st.ApacheInternal != nil {
			ih, is, err := st.ApacheInternal.ports()
			if err != nil {
				return err
			}
			notOn = []uint16{ih, is}
		}
		// nginx stops before the Tweak Settings change: cPanel restarts
		// Apache on that change (settleApache), and Apache could not take
		// ports 80 and 443 from a running nginx. The undo order follows: Apache leaves the
		// ports before nginx starts again.
		if err := t.step(ctx, "stop "+UnitName, func(ctx context.Context) (undoFunc, error) {
			u, err := showUnit(ctx, in.sys, UnitName)
			if err != nil {
				return nil, err
			}
			if u.Active != "active" && u.UnitFile != "enabled" {
				return nil, nil
			}
			undo := func(ctx context.Context) error {
				_, err := in.sys.Run(ctx, "systemctl", "enable", "--now", "--", UnitName)
				return err
			}
			if _, err := in.sys.Run(ctx, "systemctl", "disable", "--now", "--", UnitName); err != nil {
				return undo, err
			}
			return undo, nil
		}); err != nil {
			return err
		}
		if err := t.step(ctx, "stop keeping the rule for Apache's internal ports (csfpost.sh)", func(ctx context.Context) (undoFunc, error) {
			return in.removeCSFPost(ctx)
		}); err != nil {
			return err
		}
		if err := t.step(ctx, "remove the firewall rule for Apache's internal ports", func(ctx context.Context) (undoFunc, error) {
			ports, err := guardPorts(st)
			if err != nil || ports == nil {
				return nil, err
			}
			undo := func(ctx context.Context) error { return in.applyGuard(ctx, ports) }
			return undo, in.GuardRemove(ctx)
		}); err != nil {
			return err
		}
		restarted := false
		remoteIPRemoved := false
		tweaked := false // as in enableSteps
		if err := t.step(ctx, "remove "+in.p.RemoteIP, func(context.Context) (undoFunc, error) {
			undo, err := in.removeRemoteIP(&st, &restarted)
			remoteIPRemoved = undo != nil || st.ApacheRestartPending
			return undo, err
		}); err != nil {
			return err
		}
		if err := t.step(ctx, fmt.Sprintf("set Apache back to %s and %s in Tweak Settings", orig.HTTP, orig.HTTPS), func(ctx context.Context) (undoFunc, error) {
			if cur == orig && back {
				return nil, nil
			}
			from := cur
			if cur == orig && st.ApacheInternal != nil {
				from = *st.ApacheInternal
			}
			tweaked = true
			return in.moveApache(ctx, from, orig, &restarted)
		}); err != nil {
			return err
		}
		if err := t.step(ctx, fmt.Sprintf("restart Apache on ports %d and %d", h, s), func(ctx context.Context) (undoFunc, error) {
			if back && !remoteIPRemoved {
				return nil, nil
			}
			restarted = true
			if tweaked {
				return noUndo, in.settleApache(ctx, orig, notOn...)
			}
			return noUndo, in.restartApache(ctx, orig, notOn...)
		}); err != nil {
			return err
		}
		st.Enabled = false
		st.ApacheRestartPending = false
		return in.saveStateStep(ctx, t, &st, prev)
	}
	if err := run(); err != nil {
		if rerr := t.rollback(ctx); rerr != nil {
			err = errors.Join(err, rerr)
		}
		t.log.Error("operation failed", "op", t.op, "error", err.Error())
		return err
	}
	t.log.Info("operation done", "op", t.op)
	return nil
}

// missingDirs returns dir and those of its parents that do not exist,
// deepest first: the directories a write into dir would create.
func (in *Installer) missingDirs(dir string) ([]string, error) {
	var out []string
	for d := path.Clean(dir); d != "/" && d != "."; d = path.Dir(d) {
		if _, err := in.sys.Lstat(d); err == nil {
			break
		} else if !isNotExist(err) {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// removeEmptyDirs removes dirs, deepest first, and stops at the first one
// that is not empty: it then holds someone else's files, and so do its
// parents.
func (in *Installer) removeEmptyDirs(dirs []string) error {
	for _, d := range dirs {
		if err := in.sys.Remove(d); errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
			return nil
		} else if err != nil && !isNotExist(err) {
			return err
		}
	}
	return nil
}

// mkdirStep creates dir (mode 0700: the templates are the admin's) and
// undoes that by removing it while it is still empty. An existing
// directory is kept as it is.
func (in *Installer) mkdirStep(dir string) (undoFunc, error) {
	if _, err := in.sys.Lstat(dir); err == nil {
		return noUndo, nil
	} else if !isNotExist(err) {
		return nil, err
	}
	if err := in.sys.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return func(context.Context) error { return in.sys.Remove(dir) }, nil
}
