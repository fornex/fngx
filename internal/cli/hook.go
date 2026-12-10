// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/hooks"
	"github.com/fornex/fngx/internal/install"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
)

func hookUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s hook event [options]       (run by cPanel; reads the event on stdin)
  %[1]s hook drain [options]       (run by %[2]s)
  %[1]s hook reconcile [options]   (run by %[3]s)

Keeps the nginx configuration in line with cPanel (A-2). "event" queues a
cPanel hook event and returns at once. "drain" takes every queued event,
gives new domains the default mode (M-4) and rebuilds the accounts
concerned with one reload. "reconcile" does the same for every account,
which also removes the domains no longer in cPanel. See docs/hooks.md.
`, product.Name, install.QueueServiceName, install.ReconcileServiceName)
}

func runHook(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		hookUsage(stderr)
		return ExitUsage
	}
	switch args[0] {
	case "event":
		return runHookEvent(args[1:], hookStdin, stdout, stderr)
	case "drain":
		return runHookDrain(args[1:], stdout, stderr)
	case "reconcile":
		return runHookReconcile(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		hookUsage(stdout)
		return ExitOK
	}
	fmt.Fprintf(stderr, "%s hook: unknown subcommand %q\n", product.Name, args[0])
	hookUsage(stderr)
	return ExitUsage
}

type queueFlags struct {
	dir, tmp string
}

func (q *queueFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&q.dir, "queue", hooks.DefaultQueueDir, "queue directory")
	fs.StringVar(&q.tmp, "queue-tmp", hooks.DefaultQueueTmp, "directory for queue files being written (same file system as -queue)")
}

func (q *queueFlags) queue() (*hooks.Queue, error) {
	if !filepath.IsAbs(q.dir) || !filepath.IsAbs(q.tmp) || filepath.Clean(q.dir) == filepath.Clean(q.tmp) {
		return nil, errors.New("-queue and -queue-tmp must be different absolute paths")
	}
	return &hooks.Queue{Dir: q.dir, Tmp: q.tmp}, nil
}

// geteuid, hookStdin and drainRetryDelay are replaced by tests.
var (
	geteuid                   = os.Geteuid
	hookStdin       io.Reader = os.Stdin
	drainRetryDelay           = 20 * time.Second
)

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// runHookEvent is the cPanel hook script. cPanel reads one line from
// stdout: "1 message" on success, "0 message" on failure
// (docs/discovery/cpanel.md, section 2). The exit code is 0 either way:
// the events are "post" events, which cannot be blocked.
func runHookEvent(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if slices.Contains(args, "--describe") {
		// manage_hooks runs a script with --describe when it adds a hook
		// (observed). The plugin registers each event with explicit
		// options instead (docs/hooks.md), so it describes nothing.
		fmt.Fprintln(stdout, "1 registered with explicit manage_hooks options")
		return ExitOK
	}
	var q queueFlags
	fs := newCmdFlags("hook event", stderr, hookUsage)
	q.register(fs)
	logPath := fs.String("log", apply.DefaultLogFile, "operation journal")
	stateDir := fs.String("state", install.DefaultPaths().State, "installer state directory; events are ignored while the plugin is not installed")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	// cPanel requires the whole input to be read, whatever happens.
	e, rerr := hooks.Parse(stdin, time.Now())
	reply := func(ok bool, msg string) int {
		r := 0
		if ok {
			r = 1
		}
		fmt.Fprintf(stdout, "%d %s\n", r, oneLine(msg))
		return ExitOK
	}
	if rerr != nil {
		return reply(false, "read the event: "+rerr.Error())
	}
	if geteuid() != 0 {
		return reply(false, product.Name+" hook must run as root; register Cpanel events with --escalateprivs")
	}
	ip := install.DefaultPaths()
	ip.State = *stateDir
	if _, found, err := install.ReadState(install.Host{}, ip); err == nil && !found {
		// Uninstalled, with an event already running: recreating the
		// queue and the journal would leave them behind.
		return reply(true, product.Name+" is not installed; event ignored")
	}
	queue, err := q.queue()
	if err != nil {
		return reply(false, err.Error())
	}
	if err := queue.Add(e); err != nil {
		return reply(false, "queue the event: "+err.Error())
	}
	if logger, closer, err := journal(*logPath); err == nil {
		logger.Info("hook queued", "component", "hooks", "event", e.Event, "users", e.Users,
			"names", e.Names, "full", e.Full, "reason", e.Reason)
		_ = closer.Close()
	}
	return reply(true, "queued for "+product.Name)
}

// journal opens the operation journal (N-9) for a slog logger.
func journal(path string) (*slog.Logger, io.Closer, error) {
	_, closer, err := apply.OpenLog(path)
	if err != nil {
		return nil, nil, err
	}
	w, ok := closer.(io.Writer)
	if !ok {
		_ = closer.Close()
		return nil, nil, errors.New("journal: not writable")
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})), closer, nil
}

// reconcileFlags are the options of drain and reconcile.
type reconcileFlags struct {
	p         paths
	q         queueFlags
	state     string
	templates string
	source    string
	asJSON    bool
}

func (f *reconcileFlags) register(fs *flag.FlagSet, withQueue bool) {
	f.p.register(fs)
	if withQueue {
		f.q.register(fs)
	}
	fs.StringVar(&f.state, "state", install.DefaultPaths().State, "installer state directory; nothing runs unless the plugin is installed")
	fs.StringVar(&f.templates, "templates", "", "directory with custom <mode>.conf.tmpl templates (T-3); default: the one given to install, \"none\" for the built-in ones")
	fs.StringVar(&f.source, "source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	fs.BoolVar(&f.asJSON, "json", false, "print the reports as JSON")
}

// errNotInstalled: the plugin was uninstalled, or its state lost, while a
// hook run waited for the installer's lock.
var errNotInstalled = errors.New("the plugin is not installed any more")

// installed reports whether hooks may change anything: the plugin is
// installed and the sites that existed at installation have their proxy
// mode (M-5). Before that, registering domains would give existing sites
// the default mode for new domains.
func (f *reconcileFlags) installed() (bool, error) {
	ip := install.DefaultPaths()
	ip.State = f.state
	st, ok, err := install.ReadState(install.Host{}, ip)
	if err != nil {
		return false, err
	}
	return ok && st.Installed && st.SitesRegistered, nil
}

func runHookDrain(args []string, stdout, stderr io.Writer) int {
	var f reconcileFlags
	fs := newCmdFlags("hook drain", stderr, hookUsage)
	f.register(fs, true)
	settle := fs.Duration("settle", 2*time.Second, "wait this long before the first batch, so the events of one cPanel action land together")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	fail := func(code int, err error) int {
		fmt.Fprintf(stderr, "%s hook drain: %v\n", product.Name, err)
		return code
	}
	if fs.NArg() > 0 {
		return fail(ExitUsage, errors.New("unexpected arguments"))
	}
	if err := f.p.check(); err != nil {
		return fail(ExitUsage, err)
	}
	queue, err := f.q.queue()
	if err != nil {
		return fail(ExitUsage, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// An error that leaves the queue as it is makes the path unit start
	// the drain again at once; waiting first keeps that to a few starts a
	// minute instead of a busy loop. The timer reconciles meanwhile.
	failStuck := func(err error) int {
		fmt.Fprintf(stderr, "%s hook drain: %v; retrying in %s\n", product.Name, err, drainRetryDelay)
		_ = sleepCtx(ctx, drainRetryDelay)
		return ExitError
	}
	ok, err := f.installed()
	if err != nil {
		return failStuck(fmt.Errorf("installer state: %w", err))
	}
	if _, serr := os.Stat(queue.Dir); !ok && errors.Is(serr, iofs.ErrNotExist) {
		// Not installed and nothing queued: create nothing (for example
		// after an uninstall).
		fmt.Fprintf(stdout, "%s is not installed: nothing queued\n", product.Name)
		return ExitOK
	}
	logger, closer, err := journal(f.p.log)
	if err != nil {
		return failStuck(fmt.Errorf("journal: %w", err))
	}
	defer func() { _ = closer.Close() }()
	logger = logger.With("component", "hooks")

	if err := os.MkdirAll(queue.Tmp, 0o700); err != nil {
		return failStuck(err)
	}
	unlock, err := apply.Lock(ctx, filepath.Join(queue.Tmp, ".lock"))
	if err != nil {
		return failStuck(fmt.Errorf("queue lock: %w", err))
	}
	defer func() { _ = unlock() }()

	if !ok {
		// Events queued before installation finished, or left behind by
		// an uninstall, must not register domains.
		items, err := queue.Take()
		if err == nil {
			err = queue.Remove(items)
		}
		logger.Warn("hook events dropped: the plugin is not installed", "entries", len(items))
		fmt.Fprintf(stdout, "%s is not installed: %d queued events dropped\n", product.Name, len(items))
		if err != nil {
			return failStuck(err)
		}
		return ExitOK
	}

	d := &hooks.Drainer{
		Queue: queue, Settle: *settle, Log: logger,
		Run: func(ctx context.Context, b hooks.Batch) error {
			rep, err := f.reconcile(ctx, func(src pipeline.Source) (pipeline.Target, []string) {
				return hooks.Resolve(ctx, src, b)
			})
			f.print(stdout, rep)
			// Domains that failed are in the report and the journal; they
			// do not fail the service, or one broken domain would mark it
			// failed after every cPanel action.
			return err
		},
		Rename: func(ctx context.Context, r hooks.Rename) error {
			return renameAccount(ctx, &f.p, r, logger)
		},
		Created: func(ctx context.Context, users []model.User) error {
			return forgetAccounts(ctx, &f.p, users)
		},
	}
	rounds, err := d.Drain(ctx)
	if err != nil {
		var qerr *hooks.QueueError
		if errors.As(err, &qerr) {
			return failStuck(err)
		}
		return fail(ExitError, err)
	}
	if rounds == 0 {
		fmt.Fprintln(stdout, "queue empty")
	}
	return ExitOK
}

func runHookReconcile(args []string, stdout, stderr io.Writer) int {
	var f reconcileFlags
	fs := newCmdFlags("hook reconcile", stderr, hookUsage)
	f.register(fs, false)
	force := fs.Bool("force", false, "let the reconcile remove more than half of the configured domains")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	fail := func(code int, err error) int {
		fmt.Fprintf(stderr, "%s hook reconcile: %v\n", product.Name, err)
		return code
	}
	if fs.NArg() > 0 {
		return fail(ExitUsage, errors.New("unexpected arguments"))
	}
	if err := f.p.check(); err != nil {
		return fail(ExitUsage, err)
	}
	ok, err := f.installed()
	if err != nil {
		return fail(ExitError, fmt.Errorf("installer state: %w", err))
	}
	if !ok {
		fmt.Fprintf(stdout, "%s is not installed: nothing to reconcile\n", product.Name)
		return ExitOK
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rep, err := f.reconcile(ctx, func(pipeline.Source) (pipeline.Target, []string) {
		return pipeline.Target{All: true, Force: *force}, nil
	})
	f.print(stdout, rep)
	if err != nil {
		return fail(ExitError, err)
	}
	if !rep.OK() {
		return ExitError
	}
	return ExitOK
}

// reconcile opens the cPanel data afresh, so a batch never sees what an
// earlier one cached, and runs Reconcile on the target that target
// returns.
func (f *reconcileFlags) reconcile(ctx context.Context, target func(pipeline.Source) (pipeline.Target, []string)) (*pipeline.Report, error) {
	// An install, enable or disable runs under the installer's lock and
	// changes Apache's ports after its own rebuild; a rebuild in between
	// would read the ports cPanel lists before the move and point nginx
	// at itself. Waiting for the lock keeps the hooks out of that window.
	ip := install.DefaultPaths()
	ip.State = f.state
	unlock, err := install.Host{}.Lock(ctx, ip.OperationLock())
	if err != nil {
		return nil, fmt.Errorf("installer lock: %w", err)
	}
	defer func() { _ = unlock() }()
	if ok, err := f.installed(); err != nil || !ok {
		return nil, errors.Join(errNotInstalled, err)
	}
	src, extras, closeSrc, err := openSource(&f.p, f.source)
	if err != nil {
		return nil, fmt.Errorf("source: %w", err)
	}
	// While the plugin is disabled, cPanel lists Apache on ports 80 and
	// 443; the configuration is rendered for the internal ports enable
	// moves it to, so enable finds it current (docs/hooks.md).
	src = stateSource{Source: src, dir: f.state}
	pl, closeLog, err := newPipelineFrom(&f.p, src, extras, closeSrc, f.templates)
	if err != nil {
		return nil, err
	}
	defer closeLog()
	t, notes := target(src)
	rep, err := pl.Reconcile(ctx, t)
	if rep != nil {
		rep.Warnings = append(notes, rep.Warnings...)
	}
	return rep, err
}

func (f *reconcileFlags) print(w io.Writer, rep *pipeline.Report) {
	if rep == nil {
		return
	}
	if f.asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	fmt.Fprintf(w, "target: %s\n", rep.Target)
	for _, d := range rep.Registered {
		fmt.Fprintf(w, "  %-11s %s\n", "registered", d)
	}
	printReport(w, rep)
}

// forgetAccounts drops the main domain records of new accounts
// (pipeline.ForgetAccountNames) under the settings lock: a new account
// with the name of a removed one must not take over its domains' data.
func forgetAccounts(ctx context.Context, p *paths, users []model.User) error {
	unlock, err := apply.Lock(ctx, filepath.Join(p.settings, pipeline.LockName))
	if err != nil {
		return fmt.Errorf("settings lock: %w", err)
	}
	defer func() { _ = unlock() }()
	return pipeline.ForgetAccountNames(filepath.Join(p.settings, pipeline.NamesFile), users)
}

// renameAccount moves the account's settings layer and client rules to
// its new name (docs/hooks.md), under the settings lock, so that no change
// from WHM or cPanel lands between the checks and the moves. Data the new
// name has already (a removed account's) is moved aside first and logged.
func renameAccount(ctx context.Context, p *paths, r hooks.Rename, log *slog.Logger) error {
	st, err := store.Open(p.settings)
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	unlock, err := apply.Lock(ctx, filepath.Join(p.settings, pipeline.LockName))
	if err != nil {
		return fmt.Errorf("settings lock: %w", err)
	}
	defer func() { _ = unlock() }()
	var errs []error
	for _, m := range []struct {
		what string
		move func(from, to model.User) (bool, string, error)
	}{
		{"settings", st.RenameUser},
		{"client rules", clientrules.Open(clientRulesRoot(p)).RenameUser},
		{"main domain record", func(from, to model.User) (bool, string, error) {
			// Reconcile follows a main domain changed by the same action
			// under the account's new name (pipeline.NamesFile).
			return false, "", pipeline.RenameAccountNames(filepath.Join(p.settings, pipeline.NamesFile), from, to)
		}},
	} {
		moved, aside, err := m.move(r.From, r.To)
		if aside != "" {
			log.Warn("account renamed: "+m.what+" of a removed account with the new name moved aside", "to", string(r.To), "aside", aside)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", m.what, err))
			continue
		}
		if moved {
			log.Info("account renamed: "+m.what+" moved", "from", string(r.From), "to", string(r.To))
		}
	}
	return errors.Join(errs...)
}
