// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/modsec"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

func modsecUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s modsecurity status [DOMAIN] [options]
  %[1]s modsecurity allow on|off [options]
  %[1]s modsecurity set on|off|inherit server|DOMAIN [options]
  %[1]s modsecurity engine on|detection_only|inherit server|DOMAIN [options]
  %[1]s modsecurity rules remove|restore server|DOMAIN ID... [options]
  %[1]s modsecurity crs install [-version X.Y.Z] [-archive FILE -signature FILE] [-sha256 HEX] [options]
  %[1]s modsecurity crs update|rollback|list [options]
  %[1]s modsecurity crs remove VERSION|all [options]

ModSecurity 3 with the OWASP Core Rule Set (S-1 to S-4); docs/modsecurity.md
describes it.

  allow    allows ModSecurity on the server or forbids it; while it is
           forbidden, which it is after installation, nginx does not load
           the module and no domain is inspected
  set      switches ModSecurity on or off for a domain, or sets the server
           default of domains without a choice of their own; inherit removes
           the value
  engine   on blocks what the rules find, detection_only only logs it
  rules    removes rules by ID ("942100" or "942100-942199") for a domain,
           or for every domain with "server", or puts them back
  crs      installs, updates (to %[2]s), rolls back, lists or removes the
           rule set; a release is downloaded from the CRS project's GitHub
           releases and checked against its pinned SHA-256 and PGP signature,
           tested with nginx -t, and only then activated

Every change is applied like "rebuild": the domain, or every domain for a
server-wide change, is tested with nginx -t and nginx reloads; when that
fails, the change is undone. Exit codes: 0 done, 1 error or not applied,
2 usage error, 3 unknown domain.

Options may also come before or between the arguments:
`, product.Name, modsec.DefaultVersion)
}

// modsecOutput is the JSON output of the changing subcommands.
type modsecOutput struct {
	OK       bool                     `json:"ok"`
	Error    string                   `json:"error,omitempty"`
	Warnings []string                 `json:"warnings,omitempty"`
	CRS      *modsec.Result           `json:"crs,omitempty"`
	Change   *pipeline.ChangeResult   `json:"change,omitempty"`
	Status   *modsecStatus            `json:"status,omitempty"`
	List     []modsecInstalledVersion `json:"releases,omitempty"`
}

type modsecInstalledVersion struct {
	modsec.Installed
	Active   bool `json:"active"`
	Previous bool `json:"previous"`
	Pinned   bool `json:"pinned"`
}

// modsecStatus is the output of "status".
type modsecStatus struct {
	Allowed   bool   `json:"allowed"`
	Available bool   `json:"available"`
	Problem   string `json:"problem,omitempty"`
	CRS       string `json:"crs_version,omitempty"`
	Module    string `json:"module"`
	// Server holds the server-only values with built-in values filled in.
	Server   model.ModSecValues `json:"server"`
	Defaults struct {
		On     bool               `json:"modsecurity"`
		Engine model.ModSecEngine `json:"modsecurity_engine"`
	} `json:"defaults"`
	Domain *modsecDomainStatus `json:"domain,omitempty"`
}

type modsecDomainStatus struct {
	Domain model.Domain `json:"domain"`
	User   model.User   `json:"user,omitempty"`
	// Note says when the owner's layer could not be included.
	Note string `json:"note,omitempty"`
	// Generated: ModSecurity is on for the domain and available, so nginx
	// gets it (S-1).
	Generated    bool               `json:"generated"`
	On           bool               `json:"modsecurity"`
	OnFrom       string             `json:"modsecurity_from"`
	Engine       model.ModSecEngine `json:"modsecurity_engine"`
	RemovedRules []model.RuleID     `json:"disabled_rules"`
}

type modsecFlags struct {
	p         paths
	source    string
	templates string
	asJSON    bool
	version   string
	archive   string
	signature string
	sha256    string
	logrotate string
	baseURL   string
}

func runModSec(args []string, stdout, stderr io.Writer) int {
	var f modsecFlags
	fs := newCmdFlags("modsecurity", stderr, modsecUsage)
	f.p.register(fs)
	fs.StringVar(&f.source, "source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	fs.StringVar(&f.templates, "templates", "", "directory with custom <mode>.conf.tmpl templates (T-3); default: the one given to install, \"none\" for the built-in ones")
	fs.BoolVar(&f.asJSON, "json", false, "print the result as JSON")
	fs.StringVar(&f.version, "version", "", "crs install: release X.Y.Z (default "+modsec.DefaultVersion+")")
	fs.StringVar(&f.archive, "archive", "", "crs install: local coreruleset-X.Y.Z-minimal.tar.gz instead of downloading")
	fs.StringVar(&f.signature, "signature", "", "crs install: the archive's .asc signature")
	fs.StringVar(&f.sha256, "sha256", "", "crs install: expected SHA-256 of the archive")
	fs.StringVar(&f.logrotate, "logrotate", modsec.DefaultLogrotate, "logrotate file of the audit log")
	fs.StringVar(&f.baseURL, "crs-url", modsec.DefaultBaseURL, "base URL of the CRS releases")
	pos, code, ok := parseInterleaved(fs, args)
	if !ok {
		return code
	}
	usageErr := func(err error) int {
		fmt.Fprintf(stderr, "%s modsecurity: %v\n", product.Name, err)
		fs.Usage()
		return ExitUsage
	}
	if len(pos) == 0 {
		return usageErr(errors.New("missing command"))
	}
	if err := f.p.check(); err != nil {
		return usageErr(err)
	}
	if !filepath.IsAbs(f.logrotate) {
		return usageErr(fmt.Errorf("-logrotate: %q is not an absolute path", f.logrotate))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var out modsecOutput
	var err error
	switch pos[0] {
	case "status":
		if len(pos) > 2 {
			return usageErr(errors.New(`"status" takes at most one domain`))
		}
		out.Status, err = f.status(ctx, pos[1:])
	case "allow":
		on, perr := parseSwitch(pos, 2, "on", "off")
		if perr != nil {
			return usageErr(perr)
		}
		if on == "on" {
			out.Warnings = append(out.Warnings, f.ensureFiles()...)
		}
		out.Change, err = f.change(ctx, nil, func(s *model.Server, _ *model.Settings) {
			if on == "on" {
				s.ModSecurity.Enabled = ptrTo(true)
			} else {
				s.ModSecurity.Enabled = nil
			}
		})
	case "set", "engine":
		values := []string{"on", "off", "inherit"}
		if pos[0] == "engine" {
			values = []string{string(model.ModSecOn), string(model.ModSecDetectionOnly), "inherit"}
		}
		v, perr := parseSwitch(pos, 3, values...)
		if perr != nil {
			return usageErr(perr)
		}
		d, perr := parseScope(pos[2])
		if perr != nil {
			return usageErr(perr)
		}
		out.Change, err = f.change(ctx, d, func(_ *model.Server, l *model.Settings) {
			m := &l.ModSecSettings
			switch {
			case v == "inherit" && pos[0] == "set":
				m.ModSec = nil
			case v == "inherit":
				m.ModSecEngine = nil
			case pos[0] == "set":
				m.ModSec = ptrTo(v == "on")
			default:
				m.ModSecEngine = ptrTo(model.ModSecEngine(v))
			}
		})
	case "rules":
		if len(pos) < 4 || (pos[1] != "remove" && pos[1] != "restore") {
			return usageErr(errors.New(`"rules" needs remove or restore, server or a domain, and rule IDs`))
		}
		d, perr := parseScope(pos[2])
		if perr != nil {
			return usageErr(perr)
		}
		var ids []model.RuleID
		for _, a := range pos[3:] {
			id := model.RuleID(a)
			if err := id.Validate(); err != nil {
				return usageErr(err)
			}
			ids = append(ids, id)
		}
		remove := pos[1] == "remove"
		out.Change, err = f.change(ctx, d, func(s *model.Server, l *model.Settings) {
			list := &l.ModSecRemovedRules
			if d == nil {
				list = &s.ModSecurity.RemovedRules
			}
			*list = editRules(*list, ids, remove)
		})
	case "crs":
		if len(pos) < 2 {
			return usageErr(errors.New(`"crs" needs install, update, rollback, list or remove`))
		}
		switch pos[1] {
		case "install", "update":
			if len(pos) != 2 {
				return usageErr(fmt.Errorf("%q takes no arguments", pos[1]))
			}
			v := f.version
			if pos[1] == "update" {
				if v != "" || f.archive != "" {
					return usageErr(errors.New(`"update" installs the default release; use "install -version" for another`))
				}
				v = modsec.DefaultVersion
			}
			if v == "" {
				v = modsec.DefaultVersion
			}
			out.CRS, out.Change, out.Warnings, err = f.install(ctx, v, pos[1] == "update")
		case "rollback":
			if len(pos) != 2 {
				return usageErr(errors.New(`"rollback" takes no arguments`))
			}
			out.Change, out.Warnings, err = f.rollback(ctx)
		case "list":
			out.List, err = f.list()
		case "remove":
			if len(pos) != 3 {
				return usageErr(errors.New(`"remove" needs a version or "all"`))
			}
			out.Change, err = f.remove(ctx, pos[2])
		default:
			return usageErr(fmt.Errorf("unknown crs command %q", pos[1]))
		}
	default:
		return usageErr(fmt.Errorf("unknown command %q", pos[0]))
	}

	out.OK = err == nil
	if err != nil {
		out.Error = err.Error()
	}
	if out.Change != nil && out.Change.Rebuild != nil {
		out.Warnings = append(out.Warnings, out.Change.Rebuild.Warnings...)
	}
	if f.asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else {
		printModSec(stdout, stderr, &out)
	}
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, pipeline.ErrUnknownDomain):
		return ExitUnknownDomain
	default:
		return ExitError
	}
}

func ptrTo[T any](v T) *T { return &v }

// newModSecFlags are the options of "modsecurity" with their defaults, for
// the WHM pages and jobs (U-3, decision 66).
func newModSecFlags(p *paths, source string) *modsecFlags {
	return &modsecFlags{p: *p, source: source, logrotate: modsec.DefaultLogrotate, baseURL: modsec.DefaultBaseURL}
}

// crs runs a rule set action of a WHM job (ops.CRSFunc): the same steps as
// "crs install", "crs update" and "crs rollback".
func (f *modsecFlags) crs(ctx context.Context, action string) (*pipeline.ChangeResult, []string, error) {
	var ch *pipeline.ChangeResult
	var warnings []string
	var err error
	switch action {
	case ops.CRSInstall, ops.CRSUpdate:
		_, ch, warnings, err = f.install(ctx, modsec.DefaultVersion, action == ops.CRSUpdate)
	case ops.CRSRollback:
		ch, warnings, err = f.rollback(ctx)
	default:
		err = fmt.Errorf("unknown rule set action %q", action)
	}
	if ch != nil && ch.Rebuild != nil {
		warnings = append(warnings, ch.Rebuild.Warnings...)
	}
	return ch, warnings, err
}

// parseSwitch checks that pos has n words and that pos[1] is one of values.
func parseSwitch(pos []string, n int, values ...string) (string, error) {
	if len(pos) != n {
		return "", fmt.Errorf("%q needs %s", pos[0], strings.Join(values, ", "))
	}
	if !slices.Contains(values, pos[1]) {
		return "", fmt.Errorf("%q: want %s", pos[1], strings.Join(values, ", "))
	}
	return pos[1], nil
}

// parseScope returns nil for "server" and the domain otherwise.
func parseScope(s string) (*model.Domain, error) {
	if s == "server" {
		return nil, nil
	}
	d, err := model.ParseDomain(s)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// editRules adds or removes ids, keeping the list sorted; an empty list
// becomes nil (inherited again).
func editRules(list *[]model.RuleID, ids []model.RuleID, remove bool) *[]model.RuleID {
	var cur []model.RuleID
	if list != nil {
		cur = slices.Clone(*list)
	}
	if remove {
		cur = model.ModSecRemoved(cur, ids)
	} else {
		cur = slices.DeleteFunc(cur, func(id model.RuleID) bool { return slices.Contains(ids, id) })
	}
	if len(cur) == 0 {
		return nil
	}
	return &cur
}

// change edits the server settings or the layer of domain d (nil: the
// server's defaults) and applies it: domain d alone, or every domain.
func (f *modsecFlags) change(ctx context.Context, d *model.Domain, edit func(*model.Server, *model.Settings)) (*pipeline.ChangeResult, error) {
	t := pipeline.Target{All: true}
	if d != nil {
		t = pipeline.Target{Domains: []model.Domain{*d}}
	}
	return f.apply(ctx, t, func(st *store.Store) (func(*store.Store) error, error) {
		srv, err := st.LoadServer()
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("settings: %w", err)
		}
		if d == nil {
			next := cloneServer(srv)
			edit(&next, &next.Defaults)
			if err := next.Validate(); err != nil {
				return nil, err
			}
			if same(srv, next) {
				return nil, nil
			}
			if err := st.SaveServer(next); err != nil {
				return nil, fmt.Errorf("settings: %w", err)
			}
			return func(st *store.Store) error { return st.SaveServer(srv) }, nil
		}
		before, err := st.LoadDomain(*d)
		if err != nil {
			return nil, fmt.Errorf("settings of %s: %w", *d, err)
		}
		next := cloneSettings(before)
		edit(&srv, &next)
		if err := next.Validate(); err != nil {
			return nil, err
		}
		if len(before.Diff(next)) == 0 {
			return nil, nil
		}
		if err := st.SaveDomain(*d, next); err != nil {
			return nil, fmt.Errorf("settings of %s: %w", *d, err)
		}
		return func(st *store.Store) error { return st.SaveDomain(*d, before) }, nil
	})
}

// cloneServer and cloneSettings copy through JSON, so that an edit never
// changes the value the undo restores.
func cloneServer(s model.Server) model.Server {
	var out model.Server
	b, _ := json.Marshal(s)
	_ = json.Unmarshal(b, &out)
	return out
}

func cloneSettings(s model.Settings) model.Settings {
	var out model.Settings
	b, _ := json.Marshal(s)
	_ = json.Unmarshal(b, &out)
	return out
}

func same(a, b model.Server) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// apply runs change with a rebuild of t (pipeline.Change).
func (f *modsecFlags) apply(ctx context.Context, t pipeline.Target, change pipeline.ChangeFunc) (*pipeline.ChangeResult, error) {
	pl, closeLog, err := newPipeline(&f.p, f.source, f.templates)
	if err != nil {
		return nil, err
	}
	defer closeLog()
	return pl.Change(ctx, t, change)
}

// ensureFiles creates the audit log directory and the logrotate file of
// the audit log (decision 44): daily, 14 compressed copies. copytruncate
// keeps the file nginx has open, so no reload is needed. It returns
// warnings; nothing in it fails a command.
func (f *modsecFlags) ensureFiles() []string {
	var warn []string
	dir := filepath.Dir(f.p.modsecLog)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		warn = append(warn, fmt.Sprintf("audit log directory: %v", err))
	}
	text := fmt.Sprintf(`# Generated by %s: ModSecurity audit log (decision 44). Do not edit.
%s {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
`, product.Name, f.p.modsecLog)
	if old, err := os.ReadFile(f.logrotate); err == nil && string(old) == text {
		return warn
	}
	if err := os.MkdirAll(filepath.Dir(f.logrotate), 0o755); err != nil { //nolint:gosec // system directory
		return append(warn, fmt.Sprintf("logrotate: %v", err))
	}
	tmp := f.logrotate + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil { //nolint:gosec // logrotate reads it
		return append(warn, fmt.Sprintf("logrotate: %v", err))
	}
	if err := os.Rename(tmp, f.logrotate); err != nil {
		_ = os.Remove(tmp)
		warn = append(warn, fmt.Sprintf("logrotate: %v", err))
	}
	return warn
}

// install fetches release v, tests it with nginx -t and activates it with
// a rebuild of every domain; a release that fails either step is not
// activated, and one that was downloaded for this is removed again.
// update refuses to replace a newer active release.
func (f *modsecFlags) install(ctx context.Context, v string, update bool) (*modsec.Result, *pipeline.ChangeResult, []string, error) {
	var warnings []string
	st := modsec.Store{Root: f.p.crs}
	if cur, err := st.Active(); update && err == nil && modsec.CompareVersions(cur.Version, v) > 0 {
		return nil, nil, nil, fmt.Errorf("the active rule set %s is newer than %s, the default of this version; use \"crs install -version\" to change it", cur.Version, v)
	}
	fetcher := &modsec.Fetcher{Store: st, BaseURL: f.baseURL, Warn: func(s string) { warnings = append(warnings, s) }}
	res, err := fetcher.Fetch(ctx, modsec.Source{Version: v, Archive: f.archive, Signature: f.signature, SHA256: f.sha256})
	if err != nil {
		return nil, nil, warnings, err
	}
	// A release downloaded for this command goes again when it is not
	// activated, unless the live configuration uses it anyway.
	discard := func() {
		if res.New {
			_ = withPipelineLock(ctx, f.p.settings, func() error { return f.removeRelease(st, v) })
		}
	}
	warnings = append(warnings, f.ensureFiles()...)
	if err := f.check(ctx, res.Installed); err != nil {
		discard()
		return res, nil, warnings, err
	}
	if cur, err := st.Active(); err == nil && cur.Version == v {
		return res, nil, append(warnings, v+" is already the active rule set"), nil
	}
	ch, err := f.apply(ctx, pipeline.Target{All: true}, activate(st, v))
	if err != nil && (ch == nil || ch.Reverted || !ch.Changed) {
		discard()
	}
	return res, ch, warnings, err
}

// activate returns a change that makes v the active release; its undo
// puts both links back as they were.
func activate(st modsec.Store, v string) pipeline.ChangeFunc {
	return func(*store.Store) (func(*store.Store) error, error) {
		links, err := st.Links()
		if err != nil {
			return nil, err
		}
		if links.Current == v {
			return nil, nil
		}
		if err := st.Activate(v); err != nil {
			return nil, err
		}
		return func(*store.Store) error { return st.Restore(links) }, nil
	}
}

// check tests release in with nginx -t in a minimal configuration with the
// module and the server's ModSecurity settings (S-1, A-5).
func (f *modsecFlags) check(ctx context.Context, in modsec.Installed) error {
	st, err := store.Open(f.p.settings)
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	srv, err := st.LoadServer()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("settings: %w", err)
	}
	if _, err := os.Stat(f.p.module()); err != nil {
		return fmt.Errorf("cannot test the rule set: the ModSecurity module is missing (%w)", err)
	}
	dir, err := os.MkdirTemp("", "crs-check-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	rs := render.Server{ModSecurity: srv.ModSecurity, ModSec: &render.ModSecInput{
		Module: f.p.module(), CRS: in.Dir, CRSVersion: in.Version, AuditLog: f.p.modsecLog,
	}}
	conf, err := render.ModSecCheckConfig(&rs, dir)
	if err != nil {
		return err
	}
	cf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(cf, conf, 0o600); err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(tctx, f.p.nginx, "-t", "-p", dir, "-c", cf, "-e", "stderr").CombinedOutput() //nolint:gosec // the admin's nginx binary
	if err != nil {
		return fmt.Errorf("OWASP CRS %s does not load in nginx (%w): %s", in.Version, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (f *modsecFlags) rollback(ctx context.Context) (*pipeline.ChangeResult, []string, error) {
	st := modsec.Store{Root: f.p.crs}
	prev, err := st.Previous()
	if err != nil {
		return nil, nil, err
	}
	if err := modsec.Check(prev.Dir); err != nil {
		return nil, nil, err
	}
	warnings := f.ensureFiles()
	if err := f.check(ctx, prev); err != nil {
		return nil, warnings, err
	}
	ch, err := f.apply(ctx, pipeline.Target{All: true}, activate(st, prev.Version))
	return ch, warnings, err
}

// liveUses reports whether the live configuration includes release v.
func (f *modsecFlags) liveUses(st modsec.Store, v string) bool {
	b, err := os.ReadFile(filepath.Join(f.p.root, "live", "modsecurity", "http.conf"))
	return err == nil && strings.Contains(string(b), filepath.Join(st.Root, v)+"/rules/")
}

// removeRelease deletes release v unless it is active or the live
// configuration still includes it (after an undo that failed, the two can
// differ); the caller holds the pipeline lock.
func (f *modsecFlags) removeRelease(st modsec.Store, v string) error {
	if f.liveUses(st, v) {
		return fmt.Errorf("crs: the live configuration uses %s; rebuild first", v)
	}
	return st.Remove(v)
}

func (f *modsecFlags) remove(ctx context.Context, what string) (*pipeline.ChangeResult, error) {
	st := modsec.Store{Root: f.p.crs}
	if what != "all" {
		if err := modsec.CheckVersion(what); err != nil {
			return nil, err
		}
		return nil, withPipelineLock(ctx, f.p.settings, func() error { return f.removeRelease(st, what) })
	}
	ch, err := f.apply(ctx, pipeline.Target{All: true}, func(*store.Store) (func(*store.Store) error, error) {
		links, err := st.Links()
		if err != nil {
			return nil, err
		}
		if links.Current == "" {
			return nil, nil
		}
		if err := st.Restore(modsec.Links{}); err != nil {
			return nil, err
		}
		return func(*store.Store) error { return st.Restore(links) }, nil
	})
	if err != nil {
		return ch, err
	}
	return ch, withPipelineLock(ctx, f.p.settings, func() error {
		links, err := st.Links()
		if err != nil {
			return err
		}
		if links.Current != "" {
			return fmt.Errorf("crs: %s was activated meanwhile; nothing removed", links.Current)
		}
		if err := st.Restore(modsec.Links{}); err != nil {
			return err
		}
		list, err := st.List()
		if err != nil {
			return err
		}
		for _, in := range list {
			if err := f.removeRelease(st, in.Version); err != nil {
				return err
			}
		}
		return nil
	})
}

func (f *modsecFlags) list() ([]modsecInstalledVersion, error) {
	st := modsec.Store{Root: f.p.crs}
	list, err := st.List()
	if err != nil {
		return nil, err
	}
	cur, _ := st.Active()
	prev, _ := st.Previous()
	out := make([]modsecInstalledVersion, 0, len(list))
	for _, in := range list {
		out = append(out, modsecInstalledVersion{
			Installed: in, Active: in.Version == cur.Version, Previous: in.Version == prev.Version,
			Pinned: modsec.PinnedSHA256(in.Version) != "",
		})
	}
	return out, nil
}

// status reads the settings without changing anything. With a domain, its
// effective values are resolved with its owner's layer when the cPanel
// data names the owner.
func (f *modsecFlags) status(ctx context.Context, args []string) (*modsecStatus, error) {
	st, err := store.Open(f.p.settings)
	if err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	srv, err := st.LoadServer()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("settings: %w", err)
	}
	s := &modsecStatus{Allowed: srv.ModSecurity.Allowed(), Module: f.p.module(), Server: srv.ModSecurity.Values()}
	if in, err := f.p.locateModSec(ctx, false); err != nil {
		s.Problem = err.Error()
	} else {
		s.Available, s.CRS = true, in.CRSVersion
	}
	def := model.Resolve(srv, model.Settings{}, model.Settings{}).ModSecurity
	s.Defaults.On, s.Defaults.Engine = srv.Defaults.ModSec != nil && *srv.Defaults.ModSec, def.Engine.Value
	if len(args) == 0 {
		return s, nil
	}
	d, err := model.ParseDomain(args[0])
	if err != nil {
		return s, err
	}
	ds, err := st.LoadDomain(d)
	if errors.Is(err, fs.ErrNotExist) {
		return s, fmt.Errorf("%w: %s has no settings file (not registered)", pipeline.ErrUnknownDomain, d)
	}
	if err != nil {
		return s, fmt.Errorf("settings: %w", err)
	}
	dst := &modsecDomainStatus{Domain: d}
	var user model.Settings
	dst.Note = "the owner is unknown: the account's own settings are not included"
	if src, _, closeSrc, err := openSource(&f.p, f.source); err == nil {
		if owner, err := src.Owner(ctx, d); err == nil {
			dst.User, dst.Note = owner, ""
			if u, err := st.LoadUser(owner); err == nil {
				user = u
			} else if !errors.Is(err, fs.ErrNotExist) {
				dst.Note = fmt.Sprintf("the settings of %s cannot be read (%v): not included", owner, err)
			}
		}
		closeSrc()
	}
	eff := model.Resolve(srv, user, ds).ModSecurity
	dst.On, dst.OnFrom, dst.Engine = eff.On.Value, eff.On.From.String(), eff.Engine.Value
	dst.Generated = dst.On && s.Available
	dst.RemovedRules = model.ModSecRemoved(s.Server.RemovedRules, eff.RemovedRules.Value)
	s.Domain = dst
	return s, nil
}

func printModSec(stdout, stderr io.Writer, out *modsecOutput) {
	if c := out.Change; c != nil && c.Rebuild != nil {
		printReport(stdout, c.Rebuild)
	}
	if r := out.CRS; r != nil {
		how := "already installed"
		if r.New {
			how = "downloaded"
			if r.SignatureChecked {
				how += ", SHA-256 and PGP signature checked"
			} else {
				how += ", SHA-256 checked"
			}
		}
		fmt.Fprintf(stdout, "OWASP CRS %s: %s (%s)\n", r.Version, r.Dir, how)
	}
	if s := out.Status; s != nil {
		fmt.Fprintf(stdout, "allowed on the server: %s\n", yesNo(s.Allowed))
		if s.Available {
			fmt.Fprintf(stdout, "OWASP CRS: %s\n", s.CRS)
		} else {
			fmt.Fprintf(stdout, "not available: %s\n", s.Problem)
		}
		v := s.Server
		fmt.Fprintf(stdout, "paranoia level %d, anomaly thresholds %d/%d, audit log %s\n",
			v.ParanoiaLevel, v.InboundThreshold, v.OutboundThreshold, onOff(v.AuditLog))
		fmt.Fprintf(stdout, "default for domains: %s, engine %s\n", onOff(s.Defaults.On), s.Defaults.Engine)
		if len(v.RemovedRules) > 0 {
			fmt.Fprintf(stdout, "rules removed for every domain: %s\n", joinRules(v.RemovedRules))
		}
		if d := s.Domain; d != nil {
			gen := ""
			if d.On && !d.Generated {
				gen = ", not generated: ModSecurity is not available"
			}
			fmt.Fprintf(stdout, "%s: %s (from %s)%s, engine %s", d.Domain, onOff(d.On), d.OnFrom, gen, d.Engine)
			if len(d.RemovedRules) > 0 {
				fmt.Fprintf(stdout, ", rules removed: %s", joinRules(d.RemovedRules))
			}
			fmt.Fprintln(stdout)
			if d.Note != "" {
				fmt.Fprintf(stdout, "%s: %s\n", d.Domain, d.Note)
			}
		}
	}
	for _, in := range out.List {
		var marks []string
		if in.Active {
			marks = append(marks, "active")
		}
		if in.Previous {
			marks = append(marks, "previous")
		}
		if !in.Pinned {
			marks = append(marks, "not pinned")
		}
		fmt.Fprintf(stdout, "%s %s %s\n", in.Version, in.Dir, strings.Join(marks, ", "))
	}
	for _, w := range out.Warnings {
		fmt.Fprintf(stderr, "%s modsecurity: warning: %s\n", product.Name, oneLine(w))
	}
	if out.Error != "" {
		fmt.Fprintf(stderr, "%s modsecurity: %s\n", product.Name, oneLine(out.Error))
		if out.Change != nil && out.Change.Reverted {
			fmt.Fprintf(stderr, "%s modsecurity: the change was undone\n", product.Name)
		}
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func joinRules(ids []model.RuleID) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = string(id)
	}
	return strings.Join(s, " ")
}
