// SPDX-License-Identifier: GPL-3.0-or-later

package bench

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/cpanel"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
	"github.com/fornex/fngx/internal/whm"
)

// memoryPerDomain is the memory a reload needs per domain, about three
// times the peak of nginx -t (docs/scale.md).
const memoryPerDomain = 450 << 10

// Options configures a run.
type Options struct {
	// Dir is the work directory, an absolute path that does not exist or
	// is empty. Everything the run writes is inside it.
	Dir string
	// Domains is the number of domains, rounded up to a multiple of
	// DomainsPerAccount.
	Domains int
	// Nginx is the nginx binary.
	Nginx string
	// HTTPPort and HTTPSPort are the ports the nginx of the run listens
	// on, on Address only.
	HTTPPort, HTTPSPort int
	// Address is the address nginx listens on; default 127.0.0.1.
	Address string
	// HTTP3 adds QUIC listeners, as in production (M-1). The nginx binary
	// must be built with HTTP/3.
	HTTP3 bool
	// Repeat is how many times each repeatable step runs; default 3.
	Repeat int
	// RulesEvery gives client rules (T-7) to every RulesEvery-th domain in
	// nginx mode; 0 gives none.
	RulesEvery int
	// WorkerUser runs the nginx workers when the run is root; default
	// "nobody". It must be able to read Dir.
	WorkerUser string
	// Force runs even when the memory available looks too small for the
	// number of domains.
	Force bool
	// Progress receives a line per step; nil discards them.
	Progress io.Writer
}

// Result is what a run measured.
type Result struct {
	Domains  int    `json:"domains"`
	Accounts int    `json:"accounts"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	CPUs     int    `json:"cpus"`
	Nginx    string `json:"nginx"`
	// ConfigBytes is the size of the generated configuration.
	ConfigBytes int64  `json:"config_bytes"`
	Steps       []Step `json:"steps"`
	Memory      Memory `json:"memory"`
	// Notes are things the run could not measure.
	Notes []string `json:"notes,omitempty"`
}

// Step is one measured action, run one or more times.
type Step struct {
	Name string   `json:"name"`
	Runs []Sample `json:"runs"`
}

// Sample is one run of a step. Test and Reload are the time spent in
// "nginx -t" and in the reload inside a rebuild; Tests counts the
// "nginx -t" runs.
type Sample struct {
	Total  time.Duration `json:"total_ns"`
	Test   time.Duration `json:"test_ns,omitempty"`
	Reload time.Duration `json:"reload_ns,omitempty"`
	Tests  int           `json:"tests,omitempty"`
}

// Median returns the run with the median total; the zero Sample when
// there is none.
func (s Step) Median() Sample {
	if len(s.Runs) == 0 {
		return Sample{}
	}
	runs := slices.Clone(s.Runs)
	slices.SortFunc(runs, func(a, b Sample) int { return cmp.Compare(a.Total, b.Total) })
	return runs[len(runs)/2]
}

// Memory holds sizes in bytes; zero is not measured.
type Memory struct {
	// NginxMaster and NginxWorkers (all workers together) are the
	// proportional set sizes after the last reload (see procRSS);
	// Workers is their number. StartMaster is the master's right after
	// it started, before any reload.
	NginxMaster  int64 `json:"nginx_master"`
	NginxWorkers int64 `json:"nginx_workers"`
	Workers      int   `json:"workers"`
	StartMaster  int64 `json:"start_master"`
	// RSS is set when a size above is a resident set size instead: the
	// proportional size of a worker cannot be read without
	// CAP_SYS_PTRACE (in a container, for example), and a resident set
	// counts the pages a worker shares with the master in full, so the
	// workers' sum is far above the memory they use.
	RSS bool `json:"rss,omitempty"`
	// StartUsed is how much MemAvailable (/proc/meminfo) fell while nginx
	// started: master and workers together, whatever can be read per
	// process, but also anything else the machine did meanwhile.
	StartUsed int64 `json:"start_used"`
	// NginxTestPeak is the peak of the largest nginx process this run
	// waited for: "nginx -t" or the start of nginx.
	NginxTestPeak int64 `json:"nginx_test_peak"`
	// SelfPeak is the peak of this process over the whole run: the
	// rebuilds and the domain lists.
	SelfPeak int64 `json:"self_peak"`
}

// bench is the state of one run.
type bench struct {
	opt   Options
	tree  *Tree
	nginx *timedNginx
	res   *Result
	log   *slog.Logger
	srv   render.Server
	eng   *apply.Engine
	paths struct{ settings, rules, root, pid, errLog, php string }
	// running is set once the run's nginx has started: from then on a
	// rebuild that changes something must reload it.
	running bool
	// workers is the number of workers right after the start.
	workers int
}

// Run builds a synthetic server, applies its configuration with the
// nginx binary of opt and measures the steps of docs/scale.md. It starts
// its own nginx and stops it at the end; it touches nothing outside
// opt.Dir.
func Run(ctx context.Context, opt Options) (*Result, error) {
	if err := opt.setDefaults(); err != nil {
		return nil, err
	}
	b := &bench{opt: opt, res: &Result{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU()}}
	out, err := exec.CommandContext(ctx, opt.Nginx, "-v").CombinedOutput() //nolint:gosec // binary chosen by the operator
	if err != nil {
		return nil, fmt.Errorf("bench: %s -v: %w", opt.Nginx, err)
	}
	b.res.Nginx = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "nginx version:"))
	if err := b.setup(ctx); err != nil {
		return b.res, err
	}
	stop, err := b.measure(ctx)
	if stop != nil {
		if serr := stop(); serr != nil && err == nil {
			err = serr
		}
	}
	b.res.Memory.NginxTestPeak = childrenPeakRSS()
	b.res.Memory.SelfPeak = selfPeakRSS()
	return b.res, err
}

func (o *Options) setDefaults() error {
	switch {
	case !filepath.IsAbs(o.Dir):
		return fmt.Errorf("bench: work directory %q is not an absolute path", o.Dir)
	case o.Domains < 1:
		return errors.New("bench: at least one domain is needed")
	case o.Nginx == "":
		return errors.New("bench: no nginx binary")
	case o.HTTPPort < 1024 || o.HTTPPort > 65535 || o.HTTPSPort < 1024 || o.HTTPSPort > 65535 || o.HTTPPort == o.HTTPSPort:
		// Below 1024 are the ports the server's own nginx serves.
		return errors.New("bench: the ports must be two different numbers from 1024 to 65535")
	case o.RulesEvery < 0:
		return errors.New("bench: RulesEvery must not be negative")
	}
	if fi, err := os.Lstat(o.Dir); err == nil && !fi.IsDir() {
		return fmt.Errorf("bench: work directory %s is not a directory", o.Dir)
	}
	if entries, err := os.ReadDir(o.Dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("bench: work directory %s is not empty", o.Dir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("bench: %w", err)
	}
	if o.Address == "" {
		o.Address = "127.0.0.1"
	}
	// About three copies of the configuration at once during a reload
	// (docs/scale.md): measured 1.4 GB for nginx -t at 10 000 domains.
	if need, avail := int64(o.Domains)*memoryPerDomain, memAvailable(); avail > 0 && need > avail && !o.Force {
		return fmt.Errorf("bench: %d domains need about %d MB of memory during reloads and %d MB are available; the kernel could kill other processes of this server; use fewer domains or Force",
			o.Domains, need>>20, avail>>20)
	}
	if o.Repeat < 1 {
		o.Repeat = 3
	}
	if o.WorkerUser == "" {
		o.WorkerUser = "nobody"
	}
	if o.Progress == nil {
		o.Progress = io.Discard
	}
	return nil
}

func (b *bench) progress(format string, args ...any) {
	fmt.Fprintf(b.opt.Progress, format+"\n", args...)
}

// setup writes the cPanel tree, the settings and the client rules, and
// sets up the engine.
func (b *bench) setup(_ context.Context) error {
	dir := b.opt.Dir
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // the nginx workers read document roots inside it
		return fmt.Errorf("bench: %w", err)
	}
	accounts := (b.opt.Domains + DomainsPerAccount - 1) / DomainsPerAccount
	start := time.Now()
	// Apache's ports: never listened on, only named in proxy_pass.
	apacheHTTP, apacheHTTPS := freeNeighbour(b.opt.HTTPPort, b.opt.HTTPSPort)
	tree, err := writeTree(filepath.Join(dir, "cpanel"), accounts, b.opt.Address, apacheHTTP, apacheHTTPS)
	if err != nil {
		return fmt.Errorf("bench: cPanel tree: %w", err)
	}
	b.tree = tree
	b.res.Accounts = accounts
	b.res.Domains = accounts * DomainsPerAccount

	b.paths.settings = filepath.Join(dir, "settings")
	b.paths.rules = filepath.Join(b.paths.settings, "client-rules")
	b.paths.root = filepath.Join(dir, "nginx")
	b.paths.pid = filepath.Join(dir, "nginx.pid")
	b.paths.errLog = filepath.Join(dir, "logs", "error.log")
	b.paths.php = filepath.Join(dir, "php")
	for _, d := range []string{"logs", "temp", "cache", "php"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil { //nolint:gosec // nginx workers write temp files
			return fmt.Errorf("bench: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "mime.types"), []byte("types {\n    text/html html;\n    text/css css;\n    application/javascript js;\n}\n"), 0o644); err != nil { //nolint:gosec // read by nginx
		return fmt.Errorf("bench: %w", err)
	}
	if err := b.writeSettings(); err != nil {
		return err
	}
	b.progress("setup: %d accounts, %d domains in %s", accounts, b.res.Domains, time.Since(start).Round(time.Millisecond))

	b.srv = render.DefaultServer()
	b.srv.User, b.srv.Group = "", ""
	if os.Geteuid() == 0 {
		// nginx takes a group of the user's own name when none is given;
		// not every system has one ("nogroup" on Debian).
		u, err := user.Lookup(b.opt.WorkerUser)
		if err != nil {
			return fmt.Errorf("bench: worker user: %w", err)
		}
		g, err := user.LookupGroupId(u.Gid)
		if err != nil {
			return fmt.Errorf("bench: group of the worker user: %w", err)
		}
		b.srv.User, b.srv.Group = u.Username, g.Name
	}
	b.srv.PIDFile = b.paths.pid
	b.srv.ErrorLog = b.paths.errLog
	b.srv.AccessLog = filepath.Join(dir, "logs", "access.log")
	b.srv.MimeTypes = filepath.Join(dir, "mime.types")
	b.srv.TempDir = filepath.Join(dir, "temp")
	b.srv.CacheDir = filepath.Join(dir, "cache")
	b.srv.HTTPPort, b.srv.HTTPSPort = b.opt.HTTPPort, b.opt.HTTPSPort
	b.srv.HTTP3 = b.opt.HTTP3

	journal, err := os.OpenFile(filepath.Join(dir, "journal.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // inside the work directory
	if err != nil {
		return fmt.Errorf("bench: %w", err)
	}
	// The journal stays open until the process ends; a run is one
	// command.
	b.log = slog.New(slog.NewJSONHandler(journal, nil))
	b.nginx = &timedNginx{ExecNginx: apply.ExecNginx{
		Binary: b.opt.Nginx, Prefix: dir, ExtraArgs: []string{"-e", b.paths.errLog},
		PIDFile: b.paths.pid, TestTimeout: 30 * time.Minute, ReloadTimeout: 30 * time.Minute,
	}}
	b.eng, err = apply.New(apply.Config{
		Root: b.paths.root, MainFile: apply.DefaultMainFile, Keep: 1, MaxTests: apply.DefaultMaxTests,
		Nginx: b.nginx, Logger: b.log,
	})
	if err != nil {
		return fmt.Errorf("bench: %w", err)
	}
	return nil
}

// freeNeighbour picks Apache ports that differ from nginx's.
func freeNeighbour(http, https int) (int, int) {
	pick := func(p int) int {
		for _, c := range []int{p + 1, p - 1, p + 2, p - 2} {
			if c > 0 && c <= 65535 && c != http && c != https {
				return c
			}
		}
		return p + 3
	}
	a := pick(http)
	s := pick(https)
	if s == a {
		s = pick(a)
	}
	return a, s
}

// The mix of modes: a third of the domains each (section 5).
var modes = []model.Mode{model.ModeProxy, model.ModeHybrid, model.ModeNginx}

// sampleRules are the client rules (T-7) of the domains that have rules:
// a few common directives, a prefix and a regex location.
const sampleRules = `expires 7d;
add_header X-Frame-Options SAMEORIGIN;
location /old/ {
    return 301 https://$host/new/;
}
location ~* \.(?:css|js)$ {
    expires 30d;
}
`

func (b *bench) writeSettings() error {
	st, err := store.Open(b.paths.settings)
	if err != nil {
		return fmt.Errorf("bench: settings: %w", err)
	}
	rules := clientrules.Open(b.paths.rules)
	domains := b.tree.Domains()
	srv := model.Server{}
	names := make([]model.Domain, 0, len(domains))
	names = append(names, domains...)
	// InitExistingSites writes the domain files without a sync per file,
	// as the installer does; the modes are set below.
	if _, err := st.InitExistingSites(srv, names); err != nil {
		return fmt.Errorf("bench: settings: %w", err)
	}
	withRules := 0
	for i, d := range domains {
		m := modes[i%len(modes)]
		if err := st.SaveDomain(d, model.Settings{Mode: &m}); err != nil {
			return fmt.Errorf("bench: settings: %w", err)
		}
		if m == model.ModeNginx && b.opt.RulesEvery > 0 && (i/len(modes))%b.opt.RulesEvery == 0 {
			if err := rules.Save(b.tree.Owner(i).User, d, sampleRules); err != nil {
				return fmt.Errorf("bench: client rules: %w", err)
			}
			withRules++
		}
	}
	b.progress("settings: %d domains, %d with client rules", len(domains), withRules)
	return nil
}

// openSource opens the cPanel data of the tree, as every operation and
// every page request does.
func (b *bench) openSource() (*cpanel.Source, error) {
	ips := b.tree.listIPs()
	return cpanel.New(cpanel.Config{Root: b.tree.Root, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") != "--output=json listips" {
			return nil, fmt.Errorf("bench: unexpected command %s %v", name, args)
		}
		return ips, nil
	}})
}

// newPipeline sets up a pipeline as "fngx rebuild" does, with a new
// cPanel reader: one per operation.
func (b *bench) newPipeline() (*pipeline.Pipeline, func(), error) {
	src, err := b.openSource()
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(b.paths.settings)
	if err != nil {
		_ = src.Close()
		return nil, nil, err
	}
	r, err := render.New(render.Config{})
	if err != nil {
		_ = src.Close()
		return nil, nil, err
	}
	ex := extras{
		client: clientrules.Extras{Store: clientrules.Open(b.paths.rules), Server: func() (model.Server, error) {
			s, err := store.Open(b.paths.settings)
			if err != nil {
				return model.Server{}, err
			}
			return ops.LoadServer(s)
		}},
		php: b.paths.php,
	}
	pl, err := pipeline.New(pipeline.Config{
		Store: st, Source: src, Extras: ex, Renderer: r, Server: b.srv, Engine: b.eng, Logger: b.log,
	})
	if err != nil {
		_ = src.Close()
		return nil, nil, err
	}
	return pl, func() { _ = src.Close() }, nil
}

// extras gives every nginx-mode domain a PHP-FPM socket (nginx -t does
// not open it) and the client rules.
type extras struct {
	client clientrules.Extras
	php    string
}

func (extras) AppTemplates(context.Context) (map[model.TemplateName]string, error) { return nil, nil }

func (e extras) Domain(ctx context.Context, u model.User, d pipeline.Domain, eff model.Effective) (pipeline.DomainExtras, error) {
	var ex pipeline.DomainExtras
	if eff.Mode.Value == model.ModeNginx {
		ex.PHPSocket = filepath.Join(e.php, string(u)+".sock")
	}
	r, warn, err := e.client.Domain(ctx, u, d, eff)
	if err != nil {
		return ex, err
	}
	ex.Client = r
	if warn != "" {
		ex.Warnings = append(ex.Warnings, warn)
	}
	return ex, nil
}

// timedNginx adds up the time spent testing and reloading.
type timedNginx struct {
	apply.ExecNginx
	test, reload time.Duration
	tests        int
}

func (n *timedNginx) Test(ctx context.Context, conf string) (string, error) {
	start := time.Now()
	out, err := n.ExecNginx.Test(ctx, conf)
	n.test += time.Since(start)
	n.tests++
	return out, err
}

func (n *timedNginx) Reload(ctx context.Context, conf string) (string, error) {
	start := time.Now()
	out, err := n.ExecNginx.Reload(ctx, conf)
	n.reload += time.Since(start)
	return out, err
}

func (n *timedNginx) reset() { n.test, n.reload, n.tests = 0, 0, 0 }

func (b *bench) step(name string) *Step {
	b.res.Steps = append(b.res.Steps, Step{Name: name})
	return &b.res.Steps[len(b.res.Steps)-1]
}

func (b *bench) report(s *Step) {
	m := s.Median()
	line := fmt.Sprintf("%-34s median %8s", s.Name, m.Total.Round(time.Millisecond))
	if m.Tests > 0 {
		line += fmt.Sprintf("  (nginx -t %s × %d, reload %s)", m.Test.Round(time.Millisecond), m.Tests, m.Reload.Round(time.Millisecond))
	}
	b.progress("%s", line)
}

// rebuild runs one operation through a new pipeline and checks that
// every domain was applied.
func (b *bench) rebuild(ctx context.Context, t pipeline.Target, change pipeline.ChangeFunc) (Sample, error) {
	pl, done, err := b.newPipeline()
	if err != nil {
		return Sample{}, err
	}
	defer done()
	b.nginx.reset()
	start := time.Now()
	var rep *pipeline.Report
	if change != nil {
		var res *pipeline.ChangeResult
		res, err = pl.Change(ctx, t, change)
		if res != nil {
			rep = res.Rebuild
		}
	} else {
		rep, err = pl.Rebuild(ctx, t)
	}
	run := Sample{Total: time.Since(start), Test: b.nginx.test, Reload: b.nginx.reload, Tests: b.nginx.tests}
	if err != nil {
		return run, fmt.Errorf("bench: rebuild %s: %w", t, err)
	}
	if rep == nil || !rep.OK() {
		return run, fmt.Errorf("bench: rebuild %s did not apply everything: %s", t, summarize(rep))
	}
	// Without /proc a reload cannot be confirmed (apply.ExecNginx).
	if b.running && runtime.GOOS == "linux" && !rep.Unchanged && !rep.Reloaded {
		return run, fmt.Errorf("bench: rebuild %s: nginx did not reload; is it still running (out of memory)?", t)
	}
	return run, nil
}

func summarize(rep *pipeline.Report) string {
	if rep == nil {
		return "no report"
	}
	var parts []string
	for _, d := range rep.Domains {
		if d.Outcome != pipeline.OutcomeApplied && d.Outcome != pipeline.OutcomeRemoved {
			parts = append(parts, fmt.Sprintf("%s: %s %s", d.Domain, d.Outcome, d.Error))
			if len(parts) == 3 {
				break
			}
		}
	}
	for _, u := range rep.UserErrors {
		parts = append(parts, fmt.Sprintf("user %s: %s", u.User, u.Error))
	}
	return fmt.Sprintf("applied=%v %s", rep.Applied, strings.Join(parts, "; "))
}

// measure runs the steps. stop stops nginx once it was started.
func (b *bench) measure(ctx context.Context) (stop func() error, err error) {
	repeat := b.opt.Repeat
	all := pipeline.Target{All: true}

	s := b.step("cpanel read (all accounts)")
	for range repeat {
		start := time.Now()
		n, err := b.readAll(ctx)
		if err != nil {
			return nil, err
		}
		if n != b.res.Domains {
			return nil, fmt.Errorf("bench: read %d domains, want %d", n, b.res.Domains)
		}
		s.Runs = append(s.Runs, Sample{Total: time.Since(start)})
	}
	b.report(s)

	// The lists need no nginx; measured first, they are there even when
	// nginx runs out of memory later.
	if err := b.measureLists(ctx); err != nil {
		return nil, err
	}

	s = b.step("rebuild all (first, nginx stopped)")
	run, err := b.rebuild(ctx, all, nil)
	if err != nil {
		return nil, err
	}
	s.Runs = append(s.Runs, run)
	b.report(s)
	b.res.ConfigBytes = dirSize(filepath.Join(b.paths.root, "live") + string(filepath.Separator))

	s = b.step("nginx start")
	availBefore := memAvailable()
	start := time.Now()
	stop, err = b.startNginx(ctx)
	if err != nil {
		return stop, err
	}
	s.Runs = append(s.Runs, Sample{Total: time.Since(start)})
	b.report(s)
	if pid, err := b.waitPID(ctx); err == nil {
		m := nginxMemory(pid)
		b.res.Memory.StartMaster, b.res.Memory.RSS = m.NginxMaster, m.RSS
		if after := memAvailable(); availBefore > 0 && after > 0 {
			b.res.Memory.StartUsed = availBefore - after
		}
	}

	s = b.step("rebuild all (nothing changed)")
	for range repeat {
		run, err := b.rebuild(ctx, all, nil)
		if err != nil {
			return stop, err
		}
		s.Runs = append(s.Runs, run)
	}
	b.report(s)

	s = b.step("rebuild all (every domain changed)")
	for range repeat {
		if err := b.tree.renewCertificates(); err != nil {
			return stop, err
		}
		run, err := b.rebuild(ctx, all, nil)
		if err != nil {
			return stop, err
		}
		s.Runs = append(s.Runs, run)
	}
	b.report(s)

	// One domain changes mode, as the WHM or cPanel page does
	// (ops.ChangeDomain runs the same pipeline.Change).
	s = b.step("change one domain")
	// A domain in nginx mode (every third, see modes) that becomes
	// proxy, then hybrid, then proxy again: every run changes it.
	idx := len(b.tree.Domains()) / 2
	idx += 2 - idx%len(modes)
	if idx >= len(b.tree.Domains()) {
		idx -= len(modes)
	}
	d := b.tree.Domains()[max(idx, 0)]
	for i := range repeat {
		m := modes[i%2] // proxy, hybrid, proxy...
		change := func(st *store.Store) (func(*store.Store) error, error) {
			before, err := st.LoadDomain(d)
			if err != nil {
				return nil, err
			}
			after := before
			after.Mode = &m
			if err := st.SaveDomain(d, after); err != nil {
				return nil, err
			}
			return func(st *store.Store) error { return st.SaveDomain(d, before) }, nil
		}
		run, err := b.rebuild(ctx, pipeline.Target{Domains: []model.Domain{d}}, change)
		if err != nil {
			return stop, err
		}
		s.Runs = append(s.Runs, run)
	}
	b.report(s)

	conf := filepath.Join(b.paths.root, "live", apply.DefaultMainFile)
	s = b.step("nginx -t")
	for range repeat {
		start := time.Now()
		if out, err := b.nginx.ExecNginx.Test(ctx, conf); err != nil {
			return stop, fmt.Errorf("bench: nginx -t: %w\n%s", err, out)
		}
		s.Runs = append(s.Runs, Sample{Total: time.Since(start)})
	}
	b.report(s)

	if runtime.GOOS == "linux" {
		s = b.step("nginx reload")
		for range repeat {
			start := time.Now()
			if out, err := b.nginx.ExecNginx.Reload(ctx, conf); err != nil {
				return stop, fmt.Errorf("bench: reload: %w\n%s", err, out)
			}
			s.Runs = append(s.Runs, Sample{Total: time.Since(start)})
		}
		b.report(s)
	} else {
		b.res.Notes = append(b.res.Notes, "nginx reload not measured, in no step: confirming a reload needs Linux /proc")
	}
	b.measureNginxMemory(ctx)
	return stop, nil
}

// readAll reads every account, as the start of "rebuild all" does, and
// returns the number of domains.
func (b *bench) readAll(ctx context.Context) (int, error) {
	src, err := b.openSource()
	if err != nil {
		return 0, err
	}
	defer func() { _ = src.Close() }()
	users, err := src.Users(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, u := range users {
		a, err := src.Account(ctx, u)
		if err != nil {
			return 0, err
		}
		for _, d := range a.Domains {
			if d.Err != nil {
				return 0, fmt.Errorf("bench: %s: %w", d.Name, d.Err)
			}
		}
		n += len(a.Domains)
	}
	return n, nil
}

// measureLists times the domain list of WHM (U-2) and of cPanel (U-8)
// as one page request computes them. A page request is a new process in
// both panels; starting it is not included.
func (b *bench) measureLists(ctx context.Context) error {
	c := &core{b: b}
	s := b.step("WHM domain list (one page)")
	for range b.opt.Repeat {
		start := time.Now()
		rows, err := ops.ListDomains(ctx, c)
		if err != nil {
			return fmt.Errorf("bench: WHM list: %w", err)
		}
		page, _, total, _ := ops.Page(rows, ops.DomainFilter{}, 1, whm.PageSize)
		if total != b.res.Domains || len(page) == 0 {
			return fmt.Errorf("bench: WHM list has %d domains, want %d", total, b.res.Domains)
		}
		s.Runs = append(s.Runs, Sample{Total: time.Since(start)})
	}
	b.report(s)

	s = b.step("cPanel domain list (one account)")
	u := b.tree.Accounts[len(b.tree.Accounts)/2].User
	for range b.opt.Repeat {
		start := time.Now()
		rows, err := ops.ClientDomains(ctx, c, u)
		if err != nil {
			return fmt.Errorf("bench: cPanel list: %w", err)
		}
		if len(rows) != DomainsPerAccount {
			return fmt.Errorf("bench: cPanel list has %d domains, want %d", len(rows), DomainsPerAccount)
		}
		s.Runs = append(s.Runs, Sample{Total: time.Since(start)})
	}
	b.report(s)
	return nil
}

// core is the ops.Core of the lists.
type core struct{ b *bench }

func (c *core) Store() (*store.Store, error) { return store.Open(c.b.paths.settings) }

func (c *core) Source() (pipeline.Source, func(), error) {
	src, err := c.b.openSource()
	if err != nil {
		return nil, nil, err
	}
	return src, func() { _ = src.Close() }, nil
}

func (c *core) Change(context.Context, pipeline.Target, pipeline.ChangeFunc) (*pipeline.ChangeResult, error) {
	return nil, errors.New("bench: not supported")
}

func (c *core) PHPVersions(context.Context) ([]model.PHPVersion, error) { return nil, nil }

// startNginx starts nginx on the live configuration and waits for its
// PID file and, on Linux, its workers. stop asks it to quit and waits
// until it has; it is returned whenever nginx was started, even if the
// wait failed.
func (b *bench) startNginx(ctx context.Context) (func() error, error) {
	conf := filepath.Join(b.paths.root, "live", apply.DefaultMainFile)
	cmd := exec.CommandContext(ctx, b.opt.Nginx, "-p", b.opt.Dir, "-c", conf, "-e", b.paths.errLog) //nolint:gosec // binary chosen by the operator
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("bench: start nginx: %w\n%s", err, out)
	}
	stop := b.stopNginx
	pid, err := b.waitPID(ctx)
	if err != nil {
		return stop, err
	}
	b.running = true
	if !hasProc() {
		return stop, nil
	}
	for {
		if m := nginxMemory(pid); m.Workers > 0 {
			b.workers = m.Workers
			return stop, nil
		}
		if !b.isNginx(pid) {
			return stop, errors.New("bench: nginx exited after it started")
		}
		select {
		case <-ctx.Done():
			return stop, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// stopNginx stops the nginx of this run, if its PID file names a running
// nginx: never a process that took over the number after nginx died.
func (b *bench) stopNginx() error {
	data, err := os.ReadFile(b.paths.pid)
	if err != nil {
		return nil
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 || !b.isNginx(pid) {
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := p.Signal(quitSignal); err != nil {
		return fmt.Errorf("bench: stop nginx: %w", err)
	}
	for range 600 {
		if !alive(pid) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("bench: nginx %d did not stop", pid)
}

// isNginx reports whether pid is a running process of the run's nginx
// binary (/proc/PID/comm, truncated to 15 bytes); without /proc, whether
// it runs at all.
func (b *bench) isNginx(pid int) bool {
	if !alive(pid) {
		return false
	}
	if !hasProc() {
		return true
	}
	want := filepath.Base(b.opt.Nginx)
	if len(want) > 15 {
		want = want[:15]
	}
	return procComm(pid) == want
}

func (b *bench) waitPID(ctx context.Context) (int, error) {
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(b.paths.pid); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 0 {
				return pid, nil
			}
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return 0, errors.New("bench: nginx wrote no PID file")
}

func (b *bench) measureNginxMemory(ctx context.Context) {
	data, err := os.ReadFile(b.paths.pid)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return
	}
	// Old workers leave once their connections are done; the run has
	// none, so they go quickly.
	want := b.workers
	var m Memory
	for range 100 {
		m = nginxMemory(pid)
		if m.Workers <= want {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	b.res.Memory.NginxMaster, b.res.Memory.NginxWorkers, b.res.Memory.Workers = m.NginxMaster, m.NginxWorkers, m.Workers
	b.res.Memory.RSS = b.res.Memory.RSS || m.RSS
	if m.NginxMaster == 0 {
		b.res.Notes = append(b.res.Notes, "nginx memory not measured: needs Linux /proc")
	}
}

// dirSize adds up the sizes of the regular files under dir, following a
// final symbolic link of dir itself.
func dirSize(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, e os.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() {
			if fi, err := e.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}
