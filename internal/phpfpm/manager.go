// SPDX-License-Identifier: GPL-3.0-or-later

package phpfpm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"text/template"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// Names derived from the product name, so a rename changes them all.
var (
	// UnitTemplate is the systemd template unit of the plugin's PHP-FPM
	// masters; the instance is the version.
	UnitTemplate = product.Name + "-php-fpm@.service"
	// DefaultRoot holds one directory per set-up version: php-fpm.conf,
	// the link to the binary and pool.d/ with one pool per domain.
	DefaultRoot = "/etc/" + product.Name + "/php-fpm"
	// DefaultRunDir holds the pid files and sockets, one directory per
	// version (systemd RuntimeDirectory).
	DefaultRunDir = "/run/" + product.Name + "-php-fpm"
	// DefaultLogDir holds the master logs, one per version.
	DefaultLogDir = "/var/log/" + product.Name
	// DefaultUnitDir is where the template unit is written.
	DefaultUnitDir = "/etc/systemd/system"
	// DefaultLogrotate rotates the master logs.
	DefaultLogrotate = "/etc/logrotate.d/" + product.Name + "-php-fpm"
)

// Unit returns the systemd unit of version v.
func Unit(v Version) string { return product.Name + "-php-fpm@" + v.String() + ".service" }

// Runner runs a command without a shell and returns its standard output;
// a non-zero exit is an error that includes standard error.
// install.Host implements it.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Account is what a pool needs to know about the domain owner.
type Account struct {
	Home  string
	Group string
}

// VersionSource gives the PHP version cPanel's MultiPHP assigns to each
// virtual host, for domains whose settings do not choose a version
// (model.BuiltinPHPVersion). The cpanel adapter is WHMVersions.
type VersionSource interface {
	VhostVersions(ctx context.Context) (map[model.Domain]model.PHPVersion, error)
}

// Config configures a Manager. Paths are absolute paths on the server;
// FSRoot, when set, is prepended to every file path (tests).
type Config struct {
	Root      string
	RunDir    string
	LogDir    string
	UnitDir   string
	Logrotate string
	FSRoot    string
	// ListenGroup gets access to the sockets: the group of nginx's worker
	// processes (render.Server.User, "nobody").
	ListenGroup string
	// Run runs systemctl and php-fpm. Required.
	Run Runner
	// Accounts looks up a domain owner; nil uses the system user database.
	Accounts func(model.User) (Account, error)
	// Versions is cPanel's MultiPHP; nil means domains must choose their
	// version in the settings.
	Versions VersionSource
	// Logger receives what the Manager does; nil discards it.
	Logger *slog.Logger
}

// DefaultConfig returns the production paths.
func DefaultConfig() Config {
	return Config{
		Root: DefaultRoot, RunDir: DefaultRunDir, LogDir: DefaultLogDir, UnitDir: DefaultUnitDir,
		Logrotate: DefaultLogrotate, ListenGroup: "nobody",
	}
}

func (c Config) dir(v Version) string     { return path.Join(c.Root, v.String()) }
func (c Config) poolDir(v Version) string { return path.Join(c.dir(v), "pool.d") }
func (c Config) confFile(v Version) string {
	return path.Join(c.dir(v), "php-fpm.conf")
}
func (c Config) binLink(v Version) string { return path.Join(c.dir(v), "php-fpm") }
func (c Config) logFile(v Version) string {
	return path.Join(c.LogDir, "php-fpm-"+v.String()+".log")
}
func (c Config) unitFile() string     { return path.Join(c.UnitDir, UnitTemplate) }
func (c Config) templateFile() string { return path.Join(c.Root, "pool.conf.tmpl") }
func (c Config) fs(p string) string   { return filepath.Join(c.FSRoot, p) }
func (c Config) poolFile(v Version, d model.Domain) string {
	return path.Join(c.poolDir(v), string(d)+".conf")
}

// Manager sets up PHP versions and keeps the pools of domains in nginx
// mode (section 6 of the requirements). It implements pipeline.Extras and
// pipeline.Services. One Manager serves one operation: it remembers what
// the pipeline asked for between Domain, Prepare and Cleanup.
type Manager struct {
	cfg  Config
	log  *slog.Logger
	tmpl *template.Template
	// tmplErr is a broken pool template: it fails the domains in nginx
	// mode only, so that the other domains are still rebuilt (N-4).
	tmplErr error

	vhosts    map[model.Domain]model.PHPVersion
	vhostsErr error
	vhostsSet bool

	// want holds the pool of every domain Domain was asked for in nginx
	// mode.
	want map[model.Domain]*pool
}

type pool struct {
	version Version
	text    []byte
}

// New checks cfg and loads the pool template: the admin's
// Root/pool.conf.tmpl when it exists, else the built-in one (PHP-4). A
// template that cannot be read or parsed is not an error here: Domain
// returns it for every domain in nginx mode.
func New(cfg Config) (*Manager, error) {
	if cfg.Run == nil {
		return nil, errors.New("phpfpm: runner is not configured")
	}
	for _, p := range []string{cfg.Root, cfg.RunDir, cfg.LogDir, cfg.UnitDir, cfg.Logrotate} {
		if !path.IsAbs(p) {
			return nil, fmt.Errorf("phpfpm: %q is not an absolute path", p)
		}
	}
	if cfg.ListenGroup == "" {
		return nil, errors.New("phpfpm: listen group is not configured")
	}
	if cfg.Accounts == nil {
		cfg.Accounts = systemAccount
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	m := &Manager{cfg: cfg, log: log.With("component", "php-fpm"), want: map[model.Domain]*pool{}}
	name, text := "built-in", builtinPool
	if b, err := os.ReadFile(cfg.fs(cfg.templateFile())); err == nil {
		name, text = cfg.templateFile(), string(b)
	} else if !errors.Is(err, fs.ErrNotExist) {
		m.tmplErr = fmt.Errorf("pool template: %w", err)
		return m, nil
	}
	m.tmpl, m.tmplErr = parseTemplate(name, text)
	return m, nil
}

// SetLogger sends what the Manager does to l, the operation journal
// (N-9).
func (m *Manager) SetLogger(l *slog.Logger) { m.log = l.With("component", "php-fpm") }

// systemAccount reads the owner from the system user database (on cPanel,
// /etc/passwd).
func systemAccount(u model.User) (Account, error) {
	pw, err := user.Lookup(string(u))
	if err != nil {
		return Account{}, err
	}
	g, err := user.LookupGroupId(pw.Gid)
	if err != nil {
		return Account{}, fmt.Errorf("group of %s: %w", u, err)
	}
	return Account{Home: pw.HomeDir, Group: g.Name}, nil
}

// IsSetUp reports whether version v was set up with Setup.
func (m *Manager) IsSetUp(v Version) bool {
	_, err := os.Stat(m.cfg.fs(m.cfg.confFile(v)))
	return err == nil
}

// Setup makes version v available to domains in nginx mode (PHP-2): the
// php-fpm binary of the package must exist. It writes the version's
// php-fpm.conf, the link to the binary and the systemd template unit. The
// master starts when the first pool of the version is created.
func (m *Manager) Setup(ctx context.Context, v Version) error {
	c := m.cfg
	if fi, err := os.Stat(c.fs(v.Binary())); err != nil || fi.IsDir() {
		return fmt.Errorf("%s: php-fpm binary %s not found; install the package first", v, v.Binary())
	}
	if err := os.MkdirAll(c.fs(c.poolDir(v)), 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(c.fs(c.LogDir), 0o750); err != nil {
		return err
	}
	link := c.fs(c.binLink(v))
	if cur, err := os.Readlink(link); err != nil || cur != v.Binary() {
		tmp := link + ".tmp"
		_ = os.Remove(tmp)
		if err := os.Symlink(v.Binary(), tmp); err != nil {
			return err
		}
		if err := os.Rename(tmp, link); err != nil {
			return err
		}
	}
	if _, err := writeIfChanged(c.fs(c.confFile(v)), []byte(mainConf(c, v)), 0o600); err != nil {
		return err
	}
	if _, err := writeIfChanged(c.fs(c.Logrotate), []byte(logrotateText(c)), 0o644); err != nil {
		return err
	}
	changed, err := writeIfChanged(c.fs(c.unitFile()), []byte(unitText(c)), 0o644)
	if err != nil {
		return err
	}
	if changed {
		if _, err := c.Run.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
		// A reload keeps the unit a master was started with; a new unit
		// takes effect on restart.
		if err := m.restartActive(ctx); err != nil {
			return err
		}
	}
	m.log.Info("version set up", "version", v.String())
	// A master that already runs picks up a changed php-fpm.conf.
	return m.applyVersion(ctx, v, false)
}

// ErrInUse is returned by Remove when domains still have pools of the
// version.
var ErrInUse = errors.New("version is in use")

// Remove stops version v and removes its configuration. With pools left it
// fails with ErrInUse unless force is set: their domains then answer 502
// to PHP requests until they get another version.
func (m *Manager) Remove(ctx context.Context, v Version, force bool) error {
	c := m.cfg
	// A version half removed by an earlier failure (php-fpm.conf gone,
	// directory left) can still be removed.
	if _, err := os.Stat(c.fs(c.dir(v))); err != nil {
		return fmt.Errorf("%s is not set up", v)
	}
	pools, err := m.pools(v)
	if err != nil {
		return err
	}
	if len(pools) > 0 && !force {
		return fmt.Errorf("%w: %d domains have pools of %s", ErrInUse, len(pools), v)
	}
	if _, err := c.Run.Run(ctx, "systemctl", "disable", "--now", Unit(v)); err != nil {
		return err
	}
	if err := os.RemoveAll(c.fs(c.dir(v))); err != nil {
		return err
	}
	m.log.Info("version removed", "version", v.String(), "pools", len(pools))
	return nil
}

// VersionStatus describes one version for "php list".
type VersionStatus struct {
	Version   string `json:"version"`
	Installed bool   `json:"installed"`
	SetUp     bool   `json:"set_up"`
	Pools     int    `json:"pools"`
	Active    bool   `json:"active"`
}

// List returns every installed or set-up version.
func (m *Manager) List(ctx context.Context) ([]VersionStatus, error) {
	inst, err := installed(m.cfg.FSRoot)
	if err != nil {
		return nil, err
	}
	byName := map[string]*VersionStatus{}
	var names []string
	add := func(v Version) *VersionStatus {
		s, ok := byName[v.String()]
		if !ok {
			s = &VersionStatus{Version: v.String()}
			byName[v.String()] = s
			names = append(names, v.String())
		}
		return s
	}
	for _, v := range inst {
		add(v).Installed = true
	}
	setUp, err := m.setUp()
	if err != nil {
		return nil, err
	}
	for _, v := range setUp {
		s := add(v)
		s.SetUp = true
		pools, err := m.pools(v)
		if err != nil {
			return nil, err
		}
		s.Pools = len(pools)
		s.Active = m.active(ctx, v)
	}
	slices.Sort(names)
	out := make([]VersionStatus, 0, len(names))
	for _, n := range names {
		out = append(out, *byName[n])
	}
	return out, nil
}

// Installed lists the versions whose package is installed.
func (m *Manager) Installed() ([]Version, error) { return installed(m.cfg.FSRoot) }

// setUp lists the versions with a php-fpm.conf under Root.
func (m *Manager) setUp() ([]Version, error) {
	entries, err := os.ReadDir(m.cfg.fs(m.cfg.Root))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Version
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		v, err := ParseVersion(model.PHPVersion(e.Name()))
		if err != nil || !m.IsSetUp(v) {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

// pools lists the domains with a pool file of version v.
func (m *Manager) pools(v Version) ([]model.Domain, error) {
	entries, err := os.ReadDir(m.cfg.fs(m.cfg.poolDir(v)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []model.Domain
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".conf")
		if !ok || e.IsDir() {
			continue
		}
		if d := model.Domain(name); d.Validate() == nil {
			out = append(out, d)
		}
	}
	return out, nil
}

// restartActive restarts every running master, after the unit changed. A
// version whose configuration fails "php-fpm -t" is not restarted: it
// would not start again, while the running master keeps serving with the
// old unit until it restarts for another reason. Every version is tried.
func (m *Manager) restartActive(ctx context.Context) error {
	versions, err := m.setUp()
	if err != nil {
		return err
	}
	var errs []error
	for _, v := range versions {
		if !m.active(ctx, v) {
			continue
		}
		if err := m.test(ctx, v); err != nil {
			m.log.Warn("master not restarted for the new unit: configuration fails the test", "version", v.String(), "error", err.Error())
			continue
		}
		if _, err := m.cfg.Run.Run(ctx, "systemctl", "restart", Unit(v)); err != nil {
			errs = append(errs, err)
			continue
		}
		m.log.Info("master restarted: unit changed", "version", v.String())
	}
	return errors.Join(errs...)
}

// ErrNoPools is returned by Restart for a version without pools: its
// master is stopped, and php-fpm refuses to start without a pool.
var ErrNoPools = errors.New("no domain uses this version, so its master is stopped")

// Restart restarts the master of v (U-6): the configuration is tested
// with "php-fpm -t" first, so that a broken pool does not stop a running
// master that still serves the other domains. Unlike the reload the
// pipeline does, a restart ends the requests in progress.
func (m *Manager) Restart(ctx context.Context, v Version) error {
	if !m.IsSetUp(v) {
		return fmt.Errorf("%s is not set up; run \"%s php add %s\"", v, product.Name, v)
	}
	pools, err := m.pools(v)
	if err != nil {
		return err
	}
	if len(pools) == 0 {
		return fmt.Errorf("%s: %w", v, ErrNoPools)
	}
	if err := m.test(ctx, v); err != nil {
		return err
	}
	if _, err := m.cfg.Run.Run(ctx, "systemctl", "restart", Unit(v)); err != nil {
		return fmt.Errorf("restart %s: %w", Unit(v), err)
	}
	m.log.Info("master restarted", "version", v.String(), "pools", len(pools))
	return nil
}

// RestartAll restarts the master of every set-up version that has pools
// (U-6); versions without pools are skipped. Every version is tried.
func (m *Manager) RestartAll(ctx context.Context) (restarted []Version, err error) {
	versions, err := m.setUp()
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, v := range versions {
		err := m.Restart(ctx, v)
		switch {
		case errors.Is(err, ErrNoPools):
		case err != nil:
			errs = append(errs, err)
		default:
			restarted = append(restarted, v)
		}
	}
	return restarted, errors.Join(errs...)
}

func (m *Manager) active(ctx context.Context, v Version) bool {
	_, err := m.cfg.Run.Run(ctx, "systemctl", "is-active", "--quiet", Unit(v))
	return err == nil
}

// applyVersion brings the master of v in line with its pool directory:
// stopped without pools (php-fpm refuses to start without one), else
// started, or reloaded when it already runs. The configuration is tested
// first unless the caller just did.
func (m *Manager) applyVersion(ctx context.Context, v Version, tested bool) error {
	pools, err := m.pools(v)
	if err != nil {
		return err
	}
	run := m.cfg.Run.Run
	if len(pools) == 0 {
		if _, err := run(ctx, "systemctl", "disable", "--now", Unit(v)); err != nil {
			return err
		}
		m.log.Info("master stopped: no pools", "version", v.String())
		return nil
	}
	if !tested {
		if err := m.test(ctx, v); err != nil {
			return err
		}
	}
	if m.active(ctx, v) {
		if _, err := run(ctx, "systemctl", "reload", Unit(v)); err != nil {
			return err
		}
		m.log.Info("master reloaded", "version", v.String(), "pools", len(pools))
		return nil
	}
	if _, err := run(ctx, "systemctl", "enable", "--now", Unit(v)); err != nil {
		return err
	}
	m.log.Info("master started", "version", v.String(), "pools", len(pools))
	return nil
}

// test runs "php-fpm -t" on the version's configuration.
func (m *Manager) test(ctx context.Context, v Version) error {
	if _, err := m.cfg.Run.Run(ctx, v.Binary(), "-t", "--fpm-config", m.cfg.confFile(v)); err != nil {
		return fmt.Errorf("php-fpm -t (%s): %w", v, err)
	}
	return nil
}

// writeIfChanged replaces p atomically when its content differs.
// Pools and php-fpm.conf are read by root only (the php-fpm master), so
// they are 0600; the unit and the logrotate file follow their directories'
// convention, 0644.
func writeIfChanged(p string, data []byte, perm fs.FileMode) (bool, error) {
	if cur, err := os.ReadFile(p); err == nil && bytes.Equal(cur, data) { //nolint:gosec // paths built from the configuration and validated names
		// Same content: still correct the mode of a file written by an
		// earlier version.
		if fi, err := os.Stat(p); err == nil && fi.Mode().Perm() != perm {
			return false, os.Chmod(p, perm)
		}
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return false, err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, nil
}

// ExecRunner runs commands on the local server.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed command names; arguments never pass through a shell (N-6)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String() + " " + stdout.String())
		if msg != "" {
			return stdout.Bytes(), fmt.Errorf("%s: %w: %s", name, err, msg)
		}
		return stdout.Bytes(), fmt.Errorf("%s: %w", name, err)
	}
	return stdout.Bytes(), nil
}
