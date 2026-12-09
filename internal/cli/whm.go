// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http/cgi" //nolint:gosec // G504 (httpoxy) was fixed in Go 1.6.3: the package ignores a Proxy header
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/install"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/modsec"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/pipeline/fixture"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/services"
	"github.com/fornex/fngx/internal/tmplstore"
	"github.com/fornex/fngx/internal/whm"
	"github.com/fornex/fngx/internal/whm/plugin"
)

// whmLockWait is how long a domain change from WHM waits for another
// operation (A-6) before it reports the server busy.
const whmLockWait = 20 * time.Second

func whmUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s whm cgi [options]
  %[1]s whm job [options] ID

The WHM pages (U-1 to U-7; docs/whm.md). "cgi" serves one request of the
WHM plugin as a CGI program; cPanel runs it through the plugin's wrapper,
which checks the WHM user and adds WHM's header and footer. "job" applies
a background job a page queued (a change of the server settings, a rebuild
of every domain); the page starts it in the background.

Options:
`, product.Name)
}

// whmFiles are the plugin's own files on the server.
type whmFiles struct {
	jobs, secret, locale string
}

func defaultWHMFiles() whmFiles {
	p := install.DefaultPaths()
	return whmFiles{
		jobs:   filepath.Join(p.State, "whm", "jobs"),
		secret: filepath.Join(p.State, "whm", "secret"),
		locale: filepath.Join(p.Etc, "locale"),
	}
}

func runWHM(args []string, stdout, stderr io.Writer) int {
	fs := newCmdFlags("whm", stderr, whmUsage)
	var p paths
	p.register(fs)
	files := defaultWHMFiles()
	fs.StringVar(&files.jobs, "jobs", files.jobs, "directory of the background jobs")
	fs.StringVar(&files.secret, "secret", files.secret, "key of the form tokens, created on first use")
	fs.StringVar(&files.locale, "locale", files.locale, "directory of the admin's language files (U-13)")
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	resellers := fs.String("resellers", whm.DefaultResellers, "cPanel's file of WHM users and their privileges")
	if len(args) == 0 {
		fs.Usage()
		return ExitUsage
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "-h", "--help", "help":
		printHelp(fs, whmUsage, stdout)
		return ExitOK
	case "cgi", "job":
	default:
		fmt.Fprintf(stderr, "%s whm: unknown subcommand %q: want cgi or job\n", product.Name, sub)
		fs.Usage()
		return ExitUsage
	}
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if err := p.check(); err != nil {
		fmt.Fprintf(stderr, "%s whm: %v\n", product.Name, err)
		return ExitUsage
	}
	// The job process gets the options this one was given.
	var passed []string
	fs.Visit(func(f *flag.Flag) { passed = append(passed, "-"+f.Name+"="+f.Value.String()) })
	core := &whmCore{p: &p, source: *source}
	msf := newModSecFlags(&p, *source)
	jobs := ops.Jobs{Dir: files.jobs, Templates: tmplstore.Store{Dir: resolveTemplates("")}, CRS: msf.crs, ModSecAllowed: msf.ensureFiles}
	logger, closeLog := whmLogger(p.log, stderr)
	defer closeLog()

	if sub == "job" {
		if fs.NArg() != 1 {
			fmt.Fprintf(stderr, "%s whm job: want one job ID\n", product.Name)
			return ExitUsage
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := jobs.Run(ctx, core, fs.Arg(0)); err != nil {
			logger.Error("job failed", "job", fs.Arg(0), "error", err.Error())
			fmt.Fprintf(stderr, "%s whm job: %v\n", product.Name, err)
			return ExitError
		}
		logger.Info("job done", "job", fs.Arg(0))
		return ExitOK
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "%s whm cgi: unexpected arguments\n", product.Name)
		return ExitUsage
	}
	secret, err := whm.LoadSecret(files.secret)
	if err != nil {
		fmt.Fprintf(stderr, "%s whm: %v\n", product.Name, err)
		return ExitError
	}
	h := &whm.Handler{
		Core: core, Jobs: jobs, ACL: whm.ACL{Resellers: *resellers}, Secret: secret,
		Script: plugin.Script, LocaleDir: files.locale, LockWait: whmLockWait, Log: logger,
		StartJob: func(id string) error { return startJob(passed, id) },
		Services: &whmServices{p: &p, source: *source, log: logger}, Logs: logPaths(),
		Templates: func() ([]model.TemplateName, error) { return appTemplates(resolveTemplates("")) },
		Rules:     adminrules.Open(adminRulesRoot(&p)), ModSec: whmModSec{p: &p},
	}
	if err := cgi.Serve(h); err != nil {
		fmt.Fprintf(stderr, "%s whm cgi: %v\n", product.Name, err)
		return ExitError
	}
	return ExitOK
}

// whmLogger writes to the operation journal (N-9), or to stderr when the
// journal cannot be opened, so that a page still works.
func whmLogger(path string, stderr io.Writer) (*slog.Logger, func()) {
	return journalLogger(path, stderr, "whm")
}

// journalLogger is a logger of component on the operation journal.
func journalLogger(path string, stderr io.Writer, component string) (*slog.Logger, func()) {
	_, f, err := apply.OpenLog(path)
	if err != nil {
		return slog.New(slog.NewJSONHandler(stderr, nil)).With("component", component), func() {}
	}
	w, ok := f.(io.Writer)
	if !ok {
		_ = f.Close()
		return slog.New(slog.NewJSONHandler(stderr, nil)).With("component", component), func() {}
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})).With("component", component), func() { _ = f.Close() }
}

// startJob runs "whm job ID" as a process of its own session, so that it
// outlives the CGI request and the web server does not wait for it.
var startJob = func(passed []string, id string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := append([]string{"whm", "job"}, passed...)
	cmd := exec.Command(exe, append(args, id)...) //nolint:gosec // our own program with checked arguments
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// whmCore is ops.Core on the same pipeline as "rebuild".
type whmCore struct {
	p      *paths
	source string
	// templates is the custom template directory; empty takes the one
	// given to install.
	templates string
}

func (c *whmCore) Store() (*store.Store, error) { return store.Open(c.p.settings) }

func (c *whmCore) Source() (pipeline.Source, func(), error) {
	if c.source != "" {
		src, err := fixture.Load(c.source)
		if err != nil {
			return nil, nil, err
		}
		return src, func() {}, nil
	}
	src, err := openCPanel()
	if err != nil {
		return nil, nil, err
	}
	return src, func() { _ = src.Close() }, nil
}

func (c *whmCore) Change(ctx context.Context, t pipeline.Target, change pipeline.ChangeFunc) (*pipeline.ChangeResult, error) {
	pl, closeLog, err := newPipeline(c.p, c.source, c.templates)
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	defer closeLog()
	return pl.Change(ctx, t, change)
}

func (c *whmCore) PHPVersions(ctx context.Context) ([]model.PHPVersion, error) {
	if c.source != "" {
		return nil, nil
	}
	m, err := newPHPManager(phpfpm.DefaultRoot)
	if err != nil {
		return nil, err
	}
	list, err := m.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []model.PHPVersion
	for _, v := range list {
		if v.SetUp {
			out = append(out, model.PHPVersion(v.Version))
		}
	}
	return out, nil
}

var _ ops.Core = (*whmCore)(nil)

// whmServices is whm.Services on the real nginx and PHP-FPM, with the
// same bounded wait for the lock as a domain change.
type whmServices struct {
	p      *paths
	source string
	log    *slog.Logger
}

func (s *whmServices) nginx() services.Nginx {
	n := newNginxService(s.p, s.log)
	n.LockWait = whmLockWait
	return n
}

func (s *whmServices) Status(context.Context) whm.ServiceStatus {
	st := collectStatus(s.p)
	out := whm.ServiceStatus{Nginx: st.Nginx, PID: st.PID, Live: st.Live, Pending: st.Pending, ApplyError: st.ApplyError}
	// A stale PID file also means nginx is not running.
	if strings.HasPrefix(out.Nginx, "not running") {
		out.Nginx = "stopped"
	}
	return out
}

func (s *whmServices) PHP(ctx context.Context) ([]phpfpm.VersionStatus, error) {
	if s.source != "" {
		return nil, nil
	}
	m, err := newPHPManager(phpfpm.DefaultRoot)
	if err != nil {
		return nil, err
	}
	return m.List(ctx)
}

func (s *whmServices) ReloadNginx(ctx context.Context) error  { return s.nginx().Reload(ctx) }
func (s *whmServices) RestartNginx(ctx context.Context) error { return s.nginx().Restart(ctx) }

func (s *whmServices) RestartPHP(ctx context.Context, versions []model.PHPVersion) ([]model.PHPVersion, error) {
	php, err := newPHPService(s.p, s.log)
	if err != nil {
		return nil, err
	}
	php.LockWait = whmLockWait
	var vs []phpfpm.Version
	for _, v := range versions {
		pv, err := phpfpm.ParseVersion(v)
		if err != nil {
			return nil, err
		}
		vs = append(vs, pv)
	}
	done, err := php.Restart(ctx, vs)
	out := make([]model.PHPVersion, 0, len(done))
	for _, v := range done {
		out = append(out, v.Name())
	}
	return out, err
}

var _ whm.Services = (*whmServices)(nil)

// whmModSec tells the WHM ModSecurity page about the module and the rule
// set (S-1): what "modsecurity status" and "crs list" print.
type whmModSec struct{ p *paths }

func (m whmModSec) Status(ctx context.Context) whm.ModSecStatus {
	out := whm.ModSecStatus{Default: modsec.DefaultVersion, AuditLog: m.p.modsecLog}
	if _, err := os.Stat(m.p.module()); err != nil {
		out.NoModule = true
	}
	if in, err := m.p.locateModSec(ctx, false); err != nil {
		out.Problem = err.Error()
	} else {
		out.Available = true
		out.Active = in.CRSVersion
	}
	st := modsec.Store{Root: m.p.crs}
	if in, err := st.Active(); err == nil {
		out.Active = in.Version
	}
	if in, err := st.Previous(); err == nil {
		out.Previous = in.Version
	}
	return out
}
