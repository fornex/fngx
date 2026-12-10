// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/cpanel"
	"github.com/fornex/fngx/internal/domlog"
	"github.com/fornex/fngx/internal/install"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/modsec"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/pipeline/fixture"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

// paths are the locations shared by rebuild and status. The defaults are
// the constants of the packages that own them.
type paths struct {
	settings, root, nginx, pid, log string
	// ModSecurity (S-1): the OWASP CRS releases, the connector module
	// (empty: ../modules/ next to the nginx binary) and the audit log.
	crs, modsecModule, modsecLog string
}

func (p *paths) register(fs *flag.FlagSet) {
	fs.StringVar(&p.settings, "settings", pipeline.DefaultSettingsRoot, "settings directory")
	fs.StringVar(&p.root, "root", apply.DefaultRoot, "generated configuration directory; nginx runs with -c ROOT/live/"+apply.DefaultMainFile)
	fs.StringVar(&p.nginx, "nginx", apply.DefaultNginxBinary, "nginx binary")
	fs.StringVar(&p.pid, "pid", apply.DefaultPIDFile, "nginx PID file")
	fs.StringVar(&p.log, "log", apply.DefaultLogFile, "operation journal")
	fs.StringVar(&p.crs, "crs-dir", modsec.DefaultRoot, "directory of the OWASP CRS releases (S-1)")
	fs.StringVar(&p.modsecModule, "modsec-module", "", "ModSecurity module (default: ../modules/"+render.ModSecModuleName+" next to the nginx binary)")
	fs.StringVar(&p.modsecLog, "modsec-log", modsec.DefaultAuditLog, "ModSecurity audit log")
}

// module returns the ModSecurity module path.
func (p *paths) module() string {
	if p.modsecModule != "" {
		return p.modsecModule
	}
	return filepath.Join(filepath.Dir(filepath.Dir(p.nginx)), "modules", render.ModSecModuleName)
}

// modsecInput locates the parts of ModSecurity for the generator (S-1).
// It fails when one is missing, and the pipeline then generates no
// ModSecurity.
func (p *paths) modsecInput(ctx context.Context) (*render.ModSecInput, error) {
	return p.locateModSec(ctx, true)
}

// locateModSec is modsecInput; create says whether a missing audit log
// directory is created (rebuilds) or reported (status, which changes
// nothing).
func (p *paths) locateModSec(_ context.Context, create bool) (*render.ModSecInput, error) {
	mod := p.module()
	if _, err := os.Stat(mod); err != nil {
		return nil, fmt.Errorf("the ModSecurity module is missing (%w); rebuild nginx with build/nginx", err)
	}
	in, err := modsec.Store{Root: p.crs}.Active()
	if errors.Is(err, modsec.ErrNotInstalled) {
		return nil, fmt.Errorf("no OWASP CRS is installed; run \"%s modsecurity crs install\"", product.Name)
	}
	if err != nil {
		return nil, err
	}
	// nginx -t fails when the audit log's directory is missing; a cleaned
	// up /var/log must not switch ModSecurity off for every domain.
	if create {
		if err := os.MkdirAll(filepath.Dir(p.modsecLog), 0o750); err != nil {
			return nil, fmt.Errorf("the audit log directory: %w", err)
		}
	} else if _, err := os.Stat(filepath.Dir(p.modsecLog)); err != nil {
		return nil, fmt.Errorf("the audit log directory is missing (%w); the next rebuild creates it", err)
	}
	return &render.ModSecInput{Module: mod, CRS: in.Dir, CRSVersion: in.Version, AuditLog: p.modsecLog}, nil
}

func (p *paths) check() error {
	for _, v := range []struct{ flag, path string }{
		{"-settings", p.settings}, {"-root", p.root}, {"-nginx", p.nginx}, {"-pid", p.pid}, {"-log", p.log},
		{"-crs-dir", p.crs}, {"-modsec-module", p.module()}, {"-modsec-log", p.modsecLog},
	} {
		if !filepath.IsAbs(v.path) {
			return fmt.Errorf("%s: %q is not an absolute path", v.flag, v.path)
		}
	}
	// Both directories hold a ".lock"; the same file for the pipeline and
	// the engine would make an operation wait for itself.
	if filepath.Clean(p.settings) == filepath.Clean(p.root) {
		return errors.New("-settings and -root must be different directories")
	}
	return nil
}

func rebuildUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s rebuild [options] all
  %[1]s rebuild [options] user USER...
  %[1]s rebuild [options] domain DOMAIN...

Regenerates the nginx configuration of every domain, of the domains of the
given accounts, or of the given domains, tests it with nginx -t and reloads
nginx once. A domain that fails keeps its current configuration; the
others are applied. A domain that is configured but no longer in the
cPanel data is removed by "all" and by naming it with "domain".

Options go before the target:
`, product.Name)
}

// domLogUnitDir is where the rebuild looks for the unit of the access
// log relay (N-8); tests replace it.
var domLogUnitDir = install.DefaultPaths().SystemdDir

func newCmdFlags(name string, stderr io.Writer, usage func(io.Writer)) *flag.FlagSet {
	fs := flag.NewFlagSet(product.Name+" "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		usage(stderr)
		fs.PrintDefaults()
	}
	return fs
}

// printHelp writes the usage and the options of fs to w, for a "-h" the
// command answers itself before the flags are parsed.
func printHelp(fs *flag.FlagSet, usage func(io.Writer), w io.Writer) {
	usage(w)
	fs.SetOutput(w)
	fs.PrintDefaults()
}

func runRebuild(args []string, stdout, stderr io.Writer) int {
	var p paths
	fs := newCmdFlags("rebuild", stderr, rebuildUsage)
	p.register(fs)
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	templates := fs.String("templates", "", "directory with custom <mode>.conf.tmpl templates (T-3); default: the one given to install, \"none\" for the built-in ones")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	force := fs.Bool("force", false, "let \"all\" remove more than half of the configured domains")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	target, err := parseTarget(fs.Args())
	if err != nil {
		fmt.Fprintf(stderr, "%s rebuild: %v\n", product.Name, err)
		fs.Usage()
		return ExitUsage
	}
	if err := p.check(); err != nil {
		fmt.Fprintf(stderr, "%s rebuild: %v\n", product.Name, err)
		return ExitUsage
	}
	if *force && !target.All {
		fmt.Fprintf(stderr, "%s rebuild: -force applies only to \"all\"\n", product.Name)
		return ExitUsage
	}
	target.Force = *force

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rep, err := rebuild(ctx, &p, *source, *templates, target)
	if rep != nil {
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			printReport(stdout, rep)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s rebuild: %v\n", product.Name, err)
		return ExitError
	}
	if !rep.OK() {
		return ExitError
	}
	return ExitOK
}

func parseTarget(args []string) (pipeline.Target, error) {
	var t pipeline.Target
	if len(args) == 0 {
		return t, errors.New("missing target: all, user or domain")
	}
	rest := args[1:]
	switch args[0] {
	case "all":
		if len(rest) > 0 {
			return t, errors.New("\"all\" takes no arguments")
		}
		t.All = true
	case "user":
		if len(rest) == 0 {
			return t, errors.New("\"user\" needs at least one account name")
		}
		for _, a := range rest {
			u, err := model.ParseUser(a)
			if err != nil {
				return t, err
			}
			t.Users = append(t.Users, u)
		}
	case "domain":
		if len(rest) == 0 {
			return t, errors.New("\"domain\" needs at least one domain name")
		}
		for _, a := range rest {
			d, err := model.ParseDomain(a)
			if err != nil {
				return t, err
			}
			t.Domains = append(t.Domains, d)
		}
	default:
		return t, fmt.Errorf("unknown target %q: want all, user or domain", args[0])
	}
	return t, nil
}

func rebuild(ctx context.Context, p *paths, source, templates string, t pipeline.Target) (*pipeline.Report, error) {
	pl, closeLog, err := newPipeline(p, source, templates)
	if err != nil {
		return nil, err
	}
	defer closeLog()
	return pl.Rebuild(ctx, t)
}

// openCPanel opens the reader of the cPanel data; tests replace it.
var openCPanel = func() (*cpanel.Source, error) { return cpanel.New(cpanel.Config{}) }

// openSource opens the cPanel data (A-1), or the fixture file when one is
// given. With the cPanel data the extras are the admin rules (T-6), the
// client rules (T-7) and the PHP-FPM pools of the server (section 6);
// application templates come from the renderer.
func openSource(p *paths, fixtureFile string) (pipeline.Source, pipeline.Extras, func(), error) {
	if fixtureFile != "" {
		src, err := fixture.Load(fixtureFile)
		if err != nil {
			return nil, nil, nil, err
		}
		return src, fixtureExtras{Extras: src, rules: adminrules.Extras{Store: adminrules.Open(adminRulesRoot(p))}, client: clientRulesExtras(p)}, func() {}, nil
	}
	src, err := openCPanel()
	if err != nil {
		return nil, nil, nil, err
	}
	php, err := newPHPManager(phpfpm.DefaultRoot)
	if err != nil {
		_ = src.Close()
		return nil, nil, nil, fmt.Errorf("php-fpm: %w", err)
	}
	ex := serverExtras{rules: adminrules.Extras{Store: adminrules.Open(adminRulesRoot(p))}, client: clientRulesExtras(p), php: php}
	return src, ex, func() { _ = src.Close() }, nil
}

// clientRulesRoot is the directory of the client rules (T-7), inside the
// settings directory like the admin rules: /etc/fngx/settings/client-rules
// by default.
func clientRulesRoot(p *paths) string {
	return filepath.Join(p.settings, "client-rules")
}

// clientRulesExtras gives the pipeline the client rules, checked under
// the server layer of the settings directory.
func clientRulesExtras(p *paths) clientrules.Extras {
	return clientrules.Extras{Store: clientrules.Open(clientRulesRoot(p)), Server: func() (model.Server, error) {
		st, err := store.Open(p.settings)
		if err != nil {
			return model.Server{}, err
		}
		return ops.LoadServer(st)
	}}
}

// adminRulesRoot is the directory of the admin rules (T-6), inside the
// settings directory, so the installer's backup and removal cover it:
// /etc/fngx/settings/admin-rules by default.
func adminRulesRoot(p *paths) string {
	return filepath.Join(p.settings, "admin-rules")
}

// newPipeline builds the pipeline of rebuild and domain. closeLog closes
// the journal and the source. While the plugin is disabled it renders for
// Apache's internal ports (stateSource).
func newPipeline(p *paths, source, templates string) (pl *pipeline.Pipeline, closeLog func(), err error) {
	src, extras, closeSrc, err := openSource(p, source)
	if err != nil {
		return nil, nil, fmt.Errorf("source: %w", err)
	}
	return newPipelineFrom(p, stateSource{Source: src, dir: installStateDir}, extras, closeSrc, templates)
}

// newPipelineFrom is newPipeline with the cPanel data and the extras
// given; closeSrc is called by closeLog, or on error.
func newPipelineFrom(p *paths, src pipeline.Source, extras pipeline.Extras, closeSrc func(), templates string) (pl *pipeline.Pipeline, closeLog func(), err error) {
	defer func() {
		if err != nil {
			closeSrc()
		}
	}()
	st, err := store.Open(p.settings)
	if err != nil {
		return nil, nil, fmt.Errorf("settings: %w", err)
	}
	templates = resolveTemplates(templates)
	rcfg := render.Config{}
	if templates != "" {
		rcfg.Custom = os.DirFS(templates)
	}
	r, err := render.New(rcfg)
	if err != nil {
		return nil, nil, err
	}
	applyLog, logFile, err := apply.OpenLog(p.log)
	if err != nil {
		return nil, nil, fmt.Errorf("journal: %w", err)
	}
	closeLog = func() { _ = logFile.Close(); closeSrc() }
	defer func() {
		if err != nil {
			closeLog()
		}
	}()
	w, ok := logFile.(io.Writer)
	if !ok {
		return nil, nil, errors.New("journal: not writable")
	}
	cfg := apply.DefaultConfig()
	cfg.Root = p.root
	cfg.Logger = applyLog
	if n, ok := cfg.Nginx.(*apply.ExecNginx); ok {
		n.Binary, n.PIDFile = p.nginx, p.pid
	}
	eng, err := apply.New(cfg)
	if err != nil {
		return nil, nil, err
	}
	srv := render.DefaultServer()
	srv.PIDFile = p.pid // must match what the engine signals
	if !userExists(srv.User) {
		// "enable" creates the account (M-6). Until then the workers run
		// as "nobody", as they did before it existed, so a rebuild does
		// not fail on a server that has not been enabled again since.
		srv.User, srv.Group = render.NginxGroup, ""
	}
	if srv.User == render.NginxUser && install.DomLogInstalled(install.Host{}, domLogUnitDir) {
		// N-8: the relay runs (install writes its unit before the first
		// rebuild); without it nginx would log an alert per request. Not
		// while the workers run as "nobody": the relay takes lines only
		// from nginx's own account, since Apache and the accounts' CGI
		// scripts may run as "nobody" too.
		srv.DomLog = &render.DomLog{Socket: install.DefaultPaths().DomLogSocket, Dir: domlog.DefaultDir}
	}
	logger := slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if ex, ok := extras.(serverExtras); ok {
		ex.php.SetLogger(logger)
	}
	pcfg := pipeline.Config{
		Store: st, Source: src, Extras: extras, Renderer: r, Server: srv, Engine: eng,
		Logger: logger, ModSecurity: p.modsecInput,
		DomainData: []pipeline.DomainData{
			{What: "admin rules", Move: adminrules.Open(adminRulesRoot(p)).MoveDomain},
			{What: "client rules", Move: clientrules.Open(clientRulesRoot(p)).MoveDomain},
		},
	}
	if rcfg.Custom != nil {
		// The templates are read again under the lock, so that a change
		// of a template (U-4) is rendered by the operation that makes it.
		pcfg.Reload = func() (*render.Renderer, error) { return render.New(rcfg) }
	}
	pl, err = pipeline.New(pcfg)
	if err != nil {
		return nil, nil, err
	}
	return pl, closeLog, nil
}

func printReport(w io.Writer, rep *pipeline.Report) {
	switch {
	case rep.RollbackFailed:
		fmt.Fprintf(w, "operation %s: RELOAD AND ROLLBACK FAILED: %s is live on disk, but nginx may run another configuration; check nginx, then rebuild again\n", rep.ID, rep.Generation)
	case rep.Nothing:
		fmt.Fprintf(w, "operation %s: nothing to apply\n", rep.ID)
	case !rep.Applied:
		fmt.Fprintf(w, "operation %s: nothing applied\n", rep.ID)
	case rep.Unchanged:
		fmt.Fprintf(w, "operation %s: configuration unchanged (%s)\n", rep.ID, rep.Generation)
	case rep.Reloaded:
		fmt.Fprintf(w, "operation %s: applied %s, nginx reloaded\n", rep.ID, rep.Generation)
	default:
		fmt.Fprintf(w, "operation %s: applied %s; nginx is not running and will use it when started\n", rep.ID, rep.Generation)
	}
	for _, u := range rep.UserErrors {
		fmt.Fprintf(w, "  %-11s user %s: %s\n", "FAILED", u.User, u.Error)
	}
	for _, d := range rep.Domains {
		who := ""
		if d.User != "" {
			who = " (" + string(d.User)
			if d.Mode != "" {
				who += ", " + string(d.Mode)
			}
			if d.Suspended {
				who += ", account suspended"
			}
			who += ")"
		}
		switch d.Outcome {
		case pipeline.OutcomeApplied, pipeline.OutcomeRemoved:
			fmt.Fprintf(w, "  %-11s %s%s\n", d.Outcome, d.Domain, who)
		default:
			fmt.Fprintf(w, "  %-11s %s%s: %s: %s\n", strings.ToUpper(string(d.Outcome)), d.Domain, who, d.Stage, oneLine(d.Error))
		}
	}
	for _, msg := range rep.Warnings {
		fmt.Fprintf(w, "  warning: %s\n", msg)
	}
	fmt.Fprintf(w, "%d applied, %d failed, %d removed, %d not applied, %d unknown, %d accounts failed\n",
		rep.Count(pipeline.OutcomeApplied), rep.Count(pipeline.OutcomeFailed), rep.Count(pipeline.OutcomeRemoved),
		rep.Count(pipeline.OutcomeNotApplied), rep.Count(pipeline.OutcomeUnknown), len(rep.UserErrors))
}

// oneLine keeps multi-line nginx output readable in a list.
func oneLine(s string) string {
	s = strings.TrimSpace(s)
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " | ")), " ")
}

func statusUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s status [options]

Shows the live configuration generation, whether a reload is pending,
whether nginx is running and how many domains have settings. Changes
nothing.

Options:
`, product.Name)
}

// statusReport is the output of "status".
type statusReport struct {
	Settings      string `json:"settings"`
	SettingsError string `json:"settings_error,omitempty"`
	// SettingsMissing: the settings directory does not exist yet.
	SettingsMissing bool `json:"settings_missing,omitempty"`
	// SettingsEmpty: no account or domain was registered yet.
	SettingsEmpty bool `json:"settings_empty,omitempty"`
	Users         int  `json:"users"`
	Domains       int  `json:"domains"`
	// SettingsStray lists, one error message each (directory and quoted
	// name), the files in the users and domains directories whose names
	// are no account or domain name; rebuild never reads them.
	SettingsStray []string `json:"settings_stray,omitempty"`
	Root          string   `json:"root"`
	// RootMissing: nothing was ever applied.
	RootMissing bool     `json:"root_missing,omitempty"`
	LiveConf    string   `json:"live_conf"`
	Live        string   `json:"live,omitempty"`
	Units       int      `json:"units"`
	Generations []string `json:"generations,omitempty"`
	Pending     bool     `json:"pending"`
	ApplyError  string   `json:"apply_error,omitempty"`
	Nginx       string   `json:"nginx"`
	PID         int      `json:"pid,omitempty"`
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	var p paths
	fs := newCmdFlags("status", stderr, statusUsage)
	p.register(fs)
	asJSON := fs.Bool("json", false, "print the status as JSON")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s status: unexpected arguments\n", product.Name)
		return ExitUsage
	}
	if err := p.check(); err != nil {
		fmt.Fprintf(stderr, "%s status: %v\n", product.Name, err)
		return ExitUsage
	}
	s := collectStatus(&p)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(s)
	} else {
		printStatus(stdout, s)
	}
	if s.SettingsError != "" || s.ApplyError != "" || s.Pending {
		return ExitError
	}
	return ExitOK
}

func collectStatus(p *paths) *statusReport {
	s := &statusReport{
		Settings: p.settings, Root: p.root,
		LiveConf: filepath.Join(p.root, "live", apply.DefaultMainFile),
	}
	// store.Open creates missing directories; status must not change
	// anything, so it only opens a directory that exists.
	if _, err := os.Stat(p.settings); errors.Is(err, fs.ErrNotExist) {
		s.SettingsMissing = true
	} else if err != nil {
		s.SettingsError = err.Error()
	} else if !isDir(filepath.Join(p.settings, "users")) || !isDir(filepath.Join(p.settings, "domains")) {
		s.SettingsEmpty = true // store.Open would create them; nothing is registered yet
	} else if st, err := store.Open(p.settings); err != nil {
		s.SettingsError = err.Error()
	} else {
		// A stray file holds no settings, so it is reported but is not an
		// error of the settings.
		users, ustray, uerr := st.ScanUsers()
		domains, dstray, derr := st.ScanDomains()
		s.Users, s.Domains = len(users), len(domains)
		for _, e := range append(ustray, dstray...) {
			s.SettingsStray = append(s.SettingsStray, e.Error())
		}
		if err := errors.Join(uerr, derr); err != nil {
			s.SettingsError = err.Error()
		}
	}
	// Only a missing root means nothing was ever applied; any other
	// error, such as a live link to a missing generation, is reported.
	if _, err := os.Stat(p.root); errors.Is(err, fs.ErrNotExist) {
		s.RootMissing = true
	} else if as, err := apply.ReadStatus(p.root); err != nil {
		s.ApplyError = err.Error()
	} else {
		s.Live, s.Units, s.Generations, s.Pending = as.Live, len(as.Units), as.Generations, as.Pending
	}
	s.Nginx, s.PID = nginxState(p.pid)
	return s
}

// nginxState reads the PID file and checks that the process exists. It
// does not prove the process is nginx; the engine's reload does that.
func nginxState(pidFile string) (string, int) {
	data, err := os.ReadFile(pidFile) //nolint:gosec // path comes from the command line
	if errors.Is(err, fs.ErrNotExist) {
		return "not running", 0
	}
	if err != nil {
		return "unknown: " + err.Error(), 0
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		// nginx -t creates an empty PID file when it is missing.
		return "not running", 0
	}
	pid, err := strconv.Atoi(text)
	if err != nil || pid <= 0 {
		return fmt.Sprintf("unknown: bad PID file content %q", text), 0
	}
	switch err := syscall.Kill(pid, 0); {
	case err == nil, errors.Is(err, syscall.EPERM):
		return "running", pid
	case errors.Is(err, syscall.ESRCH):
		return "not running (stale PID file)", pid
	default:
		return "unknown: " + err.Error(), pid
	}
}

func printStatus(w io.Writer, s *statusReport) {
	fmt.Fprintf(w, "settings:  %s", s.Settings)
	switch {
	case s.SettingsError != "":
		fmt.Fprintf(w, " (error: %s)\n", oneLine(s.SettingsError))
	case s.SettingsMissing:
		fmt.Fprintf(w, " (does not exist yet)\n")
	default:
		fmt.Fprintf(w, " (%d users, %d domains with settings)\n", s.Users, s.Domains)
	}
	for _, e := range s.SettingsStray {
		fmt.Fprintf(w, "           ignored: %s\n", oneLine(e))
	}
	fmt.Fprintf(w, "config:    %s\n", s.Root)
	switch {
	case s.ApplyError != "":
		fmt.Fprintf(w, "live:      error: %s\n", oneLine(s.ApplyError))
	case s.Live == "":
		fmt.Fprintf(w, "live:      none (nothing applied yet)\n")
	default:
		fmt.Fprintf(w, "live:      %s, %d domains, %d generations kept (%s)\n", s.Live, s.Units, len(s.Generations), s.LiveConf)
	}
	if s.Pending {
		fmt.Fprintf(w, "pending:   yes: a reload was not confirmed; the next rebuild finishes it\n")
	} else {
		fmt.Fprintf(w, "pending:   no\n")
	}
	if s.PID != 0 {
		fmt.Fprintf(w, "nginx:     %s (pid %d)\n", s.Nginx, s.PID)
	} else {
		fmt.Fprintf(w, "nginx:     %s\n", s.Nginx)
	}
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// installStateDir is the installer state directory, which records the
// templates directory of the installation and whether the plugin is
// enabled; tests replace it.
var installStateDir = install.DefaultPaths().State

// renderSource gives the pipeline the cPanel data for the installer state
// in stateDir (install.RenderSource): while the plugin is disabled, with
// Apache's internal ports instead of the ports cPanel lists.
func renderSource(src pipeline.Source, stateDir string) (pipeline.Source, error) {
	ip := install.DefaultPaths()
	ip.State = stateDir
	st, ok, err := install.ReadState(install.Host{}, ip)
	if err != nil {
		return nil, fmt.Errorf("installer state: %w", err)
	}
	if !ok {
		return src, nil
	}
	return install.RenderSource(src, st)
}

// stateSource reads the installer state in dir each time the pipeline
// asks for the server data, which it does under its own lock, and renders
// as renderSource says. Read when the pipeline is built instead, the
// state could be older than the rebuild: an enable with new internal
// ports saves them, then rebuilds every site under the pipeline lock; a
// rebuild that had read the old ports and waited for the lock would apply
// them after it, and nginx would pass to ports Apache no longer uses.
type stateSource struct {
	pipeline.Source
	dir string
}

func (s stateSource) Server(ctx context.Context) (pipeline.ServerData, error) {
	src, err := renderSource(s.Source, s.dir)
	if err != nil {
		return pipeline.ServerData{}, err
	}
	return src.Server(ctx)
}

// resolveTemplates returns the custom templates directory (T-3) to
// render with: the one given, none for "none", else the one recorded by
// "install -templates", which the hook units use as well. Every command
// that renders then uses the same templates, and none undoes another's.
func resolveTemplates(flag string) string {
	switch flag {
	case "none":
		return ""
	case "":
		ip := install.DefaultPaths()
		ip.State = installStateDir
		if st, ok, err := install.ReadState(install.Host{}, ip); err == nil && ok {
			return st.Templates
		}
		return ""
	}
	return flag
}

// fixtureExtras are the extras of a fixture, with the admin and client
// rules of the settings directory for a domain the fixture gives none, so
// that "rules set" and the cPanel page work on a fixture as on a server.
type fixtureExtras struct {
	pipeline.Extras
	rules  adminrules.Extras
	client clientrules.Extras
}

func (e fixtureExtras) Domain(ctx context.Context, u model.User, d pipeline.Domain, eff model.Effective) (pipeline.DomainExtras, error) {
	ex, err := e.Extras.Domain(ctx, u, d, eff)
	if err != nil {
		return ex, err
	}
	if ex.Client == nil {
		var warn string
		if ex.Client, warn, err = e.client.Domain(ctx, u, d, eff); err != nil {
			return ex, err
		}
		if warn != "" {
			ex.Warnings = append(ex.Warnings, warn)
		}
	}
	if ex.Admin != (render.AdminRules{}) {
		return ex, nil
	}
	r, err := e.rules.Domain(ctx, u, d, eff)
	ex.Admin = r.Admin
	return ex, err
}

// serverExtras are the extras of a real server: the admin rules (T-6),
// the client rules (T-7) and the PHP-FPM pools (section 6), which also run
// as pipeline.Services.
type serverExtras struct {
	rules  adminrules.Extras
	client clientrules.Extras
	php    *phpfpm.Manager
}

var _ pipeline.Services = serverExtras{}

// AppTemplates implements pipeline.Extras: the renderer has the built-in
// application templates and the admin's from the templates directory
// (T-2, T-3), so there are none to add.
func (e serverExtras) AppTemplates(context.Context) (map[model.TemplateName]string, error) {
	return nil, nil
}

func (e serverExtras) Domain(ctx context.Context, u model.User, d pipeline.Domain, eff model.Effective) (pipeline.DomainExtras, error) {
	ex, err := e.rules.Domain(ctx, u, d, eff)
	if err != nil {
		return pipeline.DomainExtras{}, err
	}
	var warn string
	if ex.Client, warn, err = e.client.Domain(ctx, u, d, eff); err != nil {
		return pipeline.DomainExtras{}, err
	}
	if warn != "" {
		ex.Warnings = append(ex.Warnings, warn)
	}
	php, err := e.php.Domain(ctx, u, d, eff)
	if err != nil {
		return pipeline.DomainExtras{}, err
	}
	ex.PHPSocket = php.PHPSocket
	return ex, nil
}

func (e serverExtras) Prepare(ctx context.Context, domains []pipeline.ServiceDomain) map[model.Domain]error {
	return e.php.Prepare(ctx, domains)
}

func (e serverExtras) Cleanup(ctx context.Context, c pipeline.Cleanup) []string {
	return e.php.Cleanup(ctx, c)
}

// userExists reports whether the system has the account; tests replace
// it.
var userExists = func(name string) bool {
	_, err := user.Lookup(name)
	return err == nil
}
