// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

// DefaultSettingsRoot is the default directory of the settings store
// (A-3). Proposal of the developer, like the paths of internal/apply.
var DefaultSettingsRoot = "/etc/" + product.Name + "/settings"

// LockName is the lock file inside the settings directory. Every
// operation holds it from reading the settings until nginx has reloaded,
// so that two operations cannot apply settings in the wrong order (A-6).
// The store skips names that start with '.'.
const LockName = ".lock"

// Config configures a Pipeline.
type Config struct {
	// Store holds the settings layers (A-3). Required.
	Store *store.Store
	// Source provides the cPanel data (A-1). Required.
	Source Source
	// Extras provides the remaining generator input; nil means none.
	Extras Extras
	// Renderer generates the configuration. Required.
	Renderer *render.Renderer
	// Reload, when set, makes a new renderer under the lock of each
	// operation, after a change function ran, so that a change of the
	// templates (U-4) is rendered by the operation that makes it. An
	// error fails the operation (and undoes its change).
	Reload func() (*render.Renderer, error)
	// Server is the server input of the generator. Addresses, IPv6,
	// Dedicated and, when the source sets it, Apache are replaced with the source
	// data; AppTemplates with Extras.AppTemplates when Extras is set.
	Server render.Server
	// Engine validates and applies the result (A-5). Required.
	Engine *apply.Engine
	// LockPath overrides the lock file; default Store.Root()/LockName.
	LockPath string
	// Logger receives the operation journal (N-9). Required.
	Logger *slog.Logger
	// ModSecurity locates the ModSecurity module and the active OWASP CRS
	// release (S-1). It is called once per operation, under the lock,
	// while the server settings allow ModSecurity; nil means ModSecurity
	// is not available. When it fails or is nil, the operation warns and
	// generates no ModSecurity, so a missing or broken rule set never
	// fails the domains.
	ModSecurity func(ctx context.Context) (*render.ModSecInput, error)
	// DomainData is the data of a domain kept outside its settings layer
	// that follows the domain when Reconcile finds cPanel renamed it with
	// its account's main domain (NamesFile).
	DomainData []DomainData
	// NamesPath overrides the record of the accounts' main domains;
	// default Store.Root()/NamesFile.
	NamesPath string
}

// Pipeline rebuilds the nginx configuration from the settings, the cPanel
// data and the templates.
type Pipeline struct {
	cfg Config
}

// New checks cfg.
func New(cfg Config) (*Pipeline, error) {
	switch {
	case cfg.Store == nil:
		return nil, errors.New("pipeline: store is not configured")
	case cfg.Source == nil:
		return nil, errors.New("pipeline: source is not configured")
	case cfg.Renderer == nil:
		return nil, errors.New("pipeline: renderer is not configured")
	case cfg.Engine == nil:
		return nil, errors.New("pipeline: engine is not configured")
	case cfg.Logger == nil:
		return nil, errors.New("pipeline: logger is not configured")
	}
	if cfg.LockPath == "" {
		cfg.LockPath = filepath.Join(cfg.Store.Root(), LockName)
	}
	return &Pipeline{cfg: cfg}, nil
}

// Target says what to rebuild. All excludes the other fields; Users and
// Domains may be combined, and everything is applied as one change with
// one reload (A-6).
type Target struct {
	All     bool
	Users   []model.User
	Domains []model.Domain
	// Force lets "all" remove more than half of the live domains; see
	// ErrMassRemoval.
	Force bool
	// SkipUnknown leaves out a domain of Domains that is neither in the
	// cPanel data nor configured, instead of failing it: names that come
	// from cPanel hooks may be names nginx never served (Reconcile).
	SkipUnknown bool
	// retryShared tries the shared templates of RefusedFile again.
	retryShared bool
}

// ErrMassRemoval is returned, and nothing is applied, when "all" would
// remove more than half of the live domains as no longer in cPanel (a
// domain cPanel renamed with its account's main domain is not counted). A
// Source that returns an empty or partial account list without an error
// would otherwise take every site down with a configuration that passes
// nginx -t. Target.Force overrides it. The threshold is a proposal of the
// developer.
var ErrMassRemoval = errors.New("pipeline: refusing to remove more than half of the configured domains")

func (t Target) validate() error {
	if t.All {
		if len(t.Users) > 0 || len(t.Domains) > 0 {
			return errors.New("pipeline: target \"all\" cannot be combined with users or domains")
		}
		return nil
	}
	if len(t.Users) == 0 && len(t.Domains) == 0 {
		return errors.New("pipeline: empty target")
	}
	var errs []error
	for _, u := range t.Users {
		errs = append(errs, u.Validate())
	}
	for _, d := range t.Domains {
		errs = append(errs, d.Validate())
	}
	return errors.Join(errs...)
}

func (t Target) String() string {
	if t.All {
		return "all"
	}
	var parts []string
	if len(t.Users) > 0 {
		s := make([]string, len(t.Users))
		for i, u := range t.Users {
			s[i] = string(u)
		}
		parts = append(parts, "users="+strings.Join(s, ","))
	}
	if len(t.Domains) > 0 {
		s := make([]string, len(t.Domains))
		for i, d := range t.Domains {
			s[i] = string(d)
		}
		parts = append(parts, "domains="+strings.Join(s, ","))
	}
	return strings.Join(parts, " ")
}

// Outcome is what happened to one domain.
type Outcome string

// Outcomes.
const (
	// OutcomeApplied: the domain's configuration is live (it may have
	// been identical to the live one already).
	OutcomeApplied Outcome = "applied"
	// OutcomeFailed: the domain was not changed; its previous
	// configuration, if any, stays live (N-4).
	OutcomeFailed Outcome = "failed"
	// OutcomeRemoved: the domain no longer exists in cPanel and its
	// configuration was removed.
	OutcomeRemoved Outcome = "removed"
	// OutcomeNotApplied: the domain was ready, but the operation as a
	// whole failed, so nothing changed.
	OutcomeNotApplied Outcome = "not-applied"
	// OutcomeUnknown: the reload failed and so did the rollback. Which
	// configuration nginx runs is unknown; Report.Generation is the one
	// live on disk, which nginx loads when it is restarted. Needs the
	// admin.
	OutcomeUnknown Outcome = "unknown"
)

// Stage is where a domain failed.
type Stage string

// Stages.
const (
	StageSource   Stage = "source"   // cPanel data
	StageSettings Stage = "settings" // settings store
	StageExtras   Stage = "extras"   // PHP-FPM socket, admin or client rules
	StageRender   Stage = "render"   // templates and input checks
	StageNginx    Stage = "nginx"    // nginx -t (T-9)
	StageApply    Stage = "apply"    // the whole operation failed
)

// DomainResult is the result for one domain.
type DomainResult struct {
	Domain model.Domain `json:"domain"`
	User   model.User   `json:"user,omitempty"`
	// Mode is the mode the domain is served in: proxy while its account
	// is suspended, whatever its settings say.
	Mode model.Mode `json:"mode,omitempty"`
	// Suspended: the account is suspended in cPanel, so the domain is
	// passed to Apache (customer decision on suspended accounts,
	// docs/hooks.md).
	Suspended bool    `json:"suspended,omitempty"`
	Outcome   Outcome `json:"outcome"`
	Stage     Stage   `json:"stage,omitempty"`
	Error     string  `json:"error,omitempty"`
}

// UserError is an account whose domains could not be listed.
type UserError struct {
	User  model.User `json:"user"`
	Error string     `json:"error"`
}

// Report is the result of a rebuild.
type Report struct {
	// ID identifies the operation in the journal.
	ID     string `json:"id"`
	Target string `json:"target"`
	// Domains holds one result per domain, sorted by name.
	Domains    []DomainResult `json:"domains"`
	UserErrors []UserError    `json:"user_errors,omitempty"`
	Warnings   []string       `json:"warnings,omitempty"`
	// Applied is set when the engine ran and finished without error.
	Applied bool `json:"applied"`
	// Generation is the live generation after the operation.
	Generation string `json:"generation,omitempty"`
	// Unchanged: the result equalled the live set; nginx was not reloaded.
	Unchanged bool `json:"unchanged"`
	// Reloaded: nginx confirmed the reload. False with Applied when nginx
	// is not running; the set is used when it starts.
	Reloaded bool `json:"reloaded"`
	// Tests is the number of "nginx -t" runs.
	Tests int `json:"tests"`
	// Nothing: the target had nothing to apply (for example an account
	// without domains, or only failed domains); the engine did not run.
	Nothing bool `json:"nothing,omitempty"`
	// KeptTemplates are the admin's shared templates that could not be
	// used (decision 95); Warnings names them too.
	KeptTemplates []KeptTemplate `json:"kept_templates,omitempty"`
	// RollbackFailed: see OutcomeUnknown.
	RollbackFailed bool `json:"rollback_failed,omitempty"`
	// Registered are the domains Reconcile gave settings (M-4) before the
	// rebuild.
	Registered []model.Domain `json:"registered,omitempty"`
}

// Count returns how many domains have outcome o.
func (r *Report) Count(o Outcome) int {
	n := 0
	for _, d := range r.Domains {
		if d.Outcome == o {
			n++
		}
	}
	return n
}

// OK reports whether everything that was asked for succeeded.
func (r *Report) OK() bool {
	return (r.Applied || r.Nothing) && len(r.UserErrors) == 0 &&
		r.Count(OutcomeFailed) == 0 && r.Count(OutcomeNotApplied) == 0 && r.Count(OutcomeUnknown) == 0
}

// op is the state of one rebuild.
type op struct {
	p    *Pipeline
	ctx  context.Context
	log  *slog.Logger
	srv  model.Server
	rsrv render.Server
	live map[string]bool
	// liveGen is the live generation, "" if nothing was applied yet.
	liveGen string
	users   map[model.User]*userData

	results map[model.Domain]*DomainResult
	inputs  map[model.Domain]*render.Domain
	// svc holds the domains for Services, by name.
	svc    map[model.Domain]ServiceDomain
	remove []model.Domain
	// complete is cleared when some account could not be listed: the
	// set of existing domains is then unknown, so nothing may be
	// removed as stale.
	complete bool
	userErrs []UserError
	warnings []string
	// skipUnknown is Target.SkipUnknown.
	skipUnknown bool
	// names maps every domain name and alias of every account to its
	// domain; built on first use by serviceNames.
	names    map[model.Domain]model.Domain
	namesErr error
}

type userData struct {
	acct     Account
	acctErr  error
	settings model.Settings
	setErr   error
}

// Rebuild generates the configuration of the target and applies it with
// one test and one reload (A-5, A-6). A domain that fails at any stage
// keeps its live configuration and does not stop the others (N-4).
//
// The error is non-nil only when the operation as a whole failed: bad
// target, unreadable server data or settings, or an error of the engine.
// Per-domain failures are in the report. Every step is written to the
// journal (N-9).
func (p *Pipeline) Rebuild(ctx context.Context, t Target) (*Report, error) {
	t.retryShared = t.All
	return p.run(ctx, t, nil)
}

// run is Rebuild with an optional hook.
func (p *Pipeline) run(ctx context.Context, t Target, h *hook) (rep *Report, err error) {
	rep = &Report{ID: newID(), Target: t.String()}
	log := p.cfg.Logger.With("component", "pipeline", "op", rep.ID)
	start := time.Now()
	log.Info("rebuild start", "target", rep.Target)
	defer func() {
		attrs := []any{
			"duration_ms", time.Since(start).Milliseconds(),
			"applied", rep.Applied, "unchanged", rep.Unchanged, "reloaded", rep.Reloaded,
			"generation", rep.Generation, "tests", rep.Tests,
			"ok", rep.Count(OutcomeApplied), "failed", rep.Count(OutcomeFailed),
			"removed", rep.Count(OutcomeRemoved), "not_applied", rep.Count(OutcomeNotApplied),
			"user_errors", len(rep.UserErrors),
		}
		if err != nil {
			log.Error("rebuild failed", append(attrs, "error", err.Error())...)
		} else {
			log.Info("rebuild done", attrs...)
		}
	}()

	if err := t.validate(); err != nil {
		return rep, err
	}
	unlock, err := apply.Lock(ctx, p.cfg.LockPath)
	if err != nil {
		return rep, fmt.Errorf("pipeline: lock: %w", err)
	}
	defer func() { _ = unlock() }()

	if h != nil {
		if err := h.before(log); err != nil {
			return rep, err
		}
		// Runs before the deferred unlock: the hook finishes under the
		// lock.
		defer func() { err = h.after(rep, err, log) }()
	}
	var renamed map[model.Domain]bool
	if h != nil && h.renamed != nil {
		renamed = h.renamed()
	}
	return p.rebuild(ctx, t, rep, log, renamed)
}

// hook runs code of another operation under the lock of a rebuild, so
// that a settings change and the rebuild that applies it cannot be
// interleaved with another operation (A-6).
type hook struct {
	// before runs after the lock is taken and before anything is read. An
	// error stops the operation.
	before func(log *slog.Logger) error
	// after runs when the rebuild has finished, still under the lock. It
	// returns the error of the operation.
	after func(rep *Report, err error, log *slog.Logger) error
	// renamed, when set, returns the old names of domains cPanel renamed
	// (Reconcile): their removal is a move, not a loss, so ErrMassRemoval
	// does not count them.
	renamed func() map[model.Domain]bool
}

// rebuild is Rebuild after the lock is taken.
//
// renamed holds the old names of domains cPanel renamed; ErrMassRemoval
// does not count their removal.
func (p *Pipeline) rebuild(ctx context.Context, t Target, rep *Report, log *slog.Logger, renamed map[model.Domain]bool) (*Report, error) {
	o := &op{
		p: p, ctx: ctx, log: log, complete: true, skipUnknown: t.SkipUnknown,
		users:   map[model.User]*userData{},
		results: map[model.Domain]*DomainResult{},
		inputs:  map[model.Domain]*render.Domain{},
		svc:     map[model.Domain]ServiceDomain{},
	}
	if err := o.prepareServer(); err != nil {
		return rep, err
	}
	switch {
	case t.All:
		users, err := p.cfg.Source.Users(ctx)
		if err != nil {
			return rep, fmt.Errorf("pipeline: list accounts: %w", err)
		}
		for _, u := range dedup(users) {
			o.addUser(u)
		}
	default:
		for _, u := range dedup(t.Users) {
			o.addUser(u)
		}
		for _, d := range dedup(t.Domains) {
			o.addDomain(d)
		}
	}
	if err := ctx.Err(); err != nil {
		o.abort(err)
		return o.finish(rep), err
	}
	o.prepareServices()

	names := make([]model.Domain, 0, len(o.inputs))
	for n := range o.inputs {
		names = append(names, n)
	}
	slices.Sort(names)
	domains := make([]render.Domain, 0, len(names))
	for _, n := range names {
		domains = append(domains, *o.inputs[n])
	}
	r := p.cfg.Renderer
	if p.cfg.Reload != nil {
		nr, err := p.cfg.Reload()
		if err != nil {
			err = fmt.Errorf("pipeline: templates: %w", err)
			o.abort(err)
			return o.finish(rep), err
		}
		r = nr
	}
	res, err := r.All(&o.rsrv, domains)
	if err != nil {
		o.abort(err)
		return o.finish(rep), fmt.Errorf("pipeline: %w", err)
	}
	for _, f := range res.Failed {
		o.fail(f.Domain, StageRender, f.Err)
	}
	rep.Warnings = append(rep.Warnings, res.Warnings...)
	for _, w := range res.Warnings {
		log.Warn("render warning", "warning", w)
	}

	ch := res.Change
	if t.All {
		o.staleUnits()
		// A full change removes everything not listed, so it is only
		// safe when every domain rendered and every account was listed.
		ch.Full = res.Change.Full && o.complete && o.failed() == 0
		n := 0
		for _, d := range o.remove {
			if !renamed[d] {
				n++
			}
		}
		if n > 0 && 2*n > len(o.live) && !t.Force {
			err := fmt.Errorf("%w: %d of %d would be removed as no longer in cPanel", ErrMassRemoval, n, len(o.live))
			o.abort(err)
			return o.finish(rep), err
		}
	} else {
		ch.Full = false
	}
	if o.liveGen == "" {
		// Nothing is live yet, so there is nothing a full change could
		// remove, and the engine requires the first change to be full.
		ch.Full = true
	}
	if !ch.Full {
		for _, d := range o.remove {
			ch.Remove = append(ch.Remove, string(d))
		}
	}
	if !t.All && len(ch.Units) == 0 && len(ch.Remove) == 0 {
		log.Info("nothing to apply")
		rep.Nothing = true
		return o.finish(rep), nil
	}

	ares, aerr := o.applyShared(r, ch, res.Broken, rep, t.retryShared)
	for _, k := range rep.KeptTemplates {
		o.warn(o.keptWarning(k))
	}
	if ares != nil {
		rep.Tests = ares.Tests
		for _, r := range ares.Rejected {
			o.fail(model.Domain(r.Unit), StageNginx, errors.New(strings.TrimSpace(r.Output)))
		}
	}
	switch {
	case aerr == nil:
		rep.Applied = true
		rep.Generation = ares.Generation
		rep.Unchanged = ares.Unchanged
		rep.Reloaded = ares.Reloaded
	case errors.Is(aerr, apply.ErrNoChange):
		// Every changed domain was rejected; the live set stays as it is.
		aerr = nil
		rep.Applied = true
		if st, serr := p.cfg.Engine.Status(); serr == nil {
			rep.Generation = st.Live
		}
		rep.Unchanged = true
	default:
		var rerr *apply.ReloadError
		if errors.As(aerr, &rerr) && !rerr.RolledBack {
			// Which set nginx runs is unknown; say so instead of
			// "nothing changed", with the set that is live on disk.
			rep.RollbackFailed = true
			if st, serr := p.cfg.Engine.Status(); serr == nil {
				rep.Generation = st.Live
			}
			o.markUnknown(aerr)
		} else {
			o.abort(aerr)
		}
	}
	if rep.Applied {
		o.cleanupServices(t)
	}
	o.finish(rep)
	if aerr != nil {
		return rep, fmt.Errorf("pipeline: %w", aerr)
	}
	return rep, nil
}

// services returns the Services of the Extras, if it has them.
func (o *op) services() Services {
	s, _ := o.p.cfg.Extras.(Services)
	return s
}

// prepareServices lets the Services start what the domains that are
// still going on need, before their configuration is generated.
func (o *op) prepareServices() {
	s := o.services()
	if s == nil {
		return
	}
	names := make([]model.Domain, 0, len(o.inputs))
	for n := range o.inputs {
		names = append(names, n)
	}
	slices.Sort(names)
	domains := make([]ServiceDomain, 0, len(names))
	for _, n := range names {
		domains = append(domains, o.svc[n])
	}
	errs := s.Prepare(o.ctx, domains)
	for _, n := range names {
		if err := errs[n]; err != nil {
			o.fail(n, StageExtras, err)
		}
	}
}

// cleanupServices lets the Services remove what the live configuration no
// longer uses. Its warnings go to the report.
func (o *op) cleanupServices(t Target) {
	s := o.services()
	if s == nil {
		return
	}
	var c Cleanup
	names := make([]model.Domain, 0, len(o.results))
	for n := range o.results {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		sd, ok := o.svc[n]
		switch out := o.results[n].Outcome; {
		case out == OutcomeApplied && ok:
			c.Live = append(c.Live, sd)
		case out == OutcomeRemoved:
			c.Removed = append(c.Removed, n)
		case ok && sd.Off:
			// Blocked, or its account is suspended: it needs no service
			// whichever configuration nginx keeps for it, so a failure
			// elsewhere must not keep its pool running (PHP-8).
			c.Live = append(c.Live, sd)
		default:
			c.Kept = append(c.Kept, n)
		}
	}
	c.All = t.All && o.complete
	for _, w := range s.Cleanup(o.ctx, c) {
		o.warn(w)
	}
}

// prepareServer loads the server settings, the server data and the
// application templates, and reads the live state.
func (o *op) prepareServer() error {
	p := o.p
	srv, err := p.cfg.Store.LoadServer()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		o.log.Info("no server settings file; using built-in defaults")
		srv = model.Server{}
	case err != nil:
		return fmt.Errorf("pipeline: server settings: %w", err)
	}
	o.srv = srv

	sd, err := p.cfg.Source.Server(o.ctx)
	if err != nil {
		return fmt.Errorf("pipeline: server data: %w", err)
	}
	o.rsrv = p.cfg.Server
	o.rsrv.Cache = srv.Cache // server cache switches and values (C-1, C-2, C-7)
	o.rsrv.DomainState = srv.DomainState
	if p := srv.DomainState.BlockedPage; p != "" {
		if err := checkBlockedPage(p); err != nil {
			// A domain stays blocked whatever its page (decision 94).
			// Only the domains of this run get 444: the others keep
			// their configuration until they are rebuilt.
			o.rsrv.DomainState.BlockedPage = ""
			o.warn(fmt.Sprintf("blocked_page: %v; blocked domains answer 444 once rebuilt", err))
		}
	}
	o.rsrv.Firewall = srv.Firewall // server lists, rates and timeouts (S-5, S-6, U-3)
	o.rsrv.Site = srv.Site         // hotlink extensions (U-5)
	// Extensions nginx serves itself in hybrid mode (M-7).
	o.rsrv.StaticExtensions = nil
	for _, e := range srv.Site.Values().StaticExtensions {
		o.rsrv.StaticExtensions = append(o.rsrv.StaticExtensions, string(e))
	}
	o.rsrv.ModSecurity = srv.ModSecurity
	o.rsrv.ModSec = nil
	if srv.ModSecurity.Allowed() {
		// S-1: without a usable rule set ModSecurity stays off everywhere.
		if p.cfg.ModSecurity == nil {
			o.warn("ModSecurity is allowed on the server, but it is not available here; it is off for every domain")
		} else if in, err := p.cfg.ModSecurity(o.ctx); err != nil {
			o.warn(fmt.Sprintf("ModSecurity is allowed on the server, but %v; it is off for every domain", err))
		} else {
			o.rsrv.ModSec = in
		}
	}
	// Body limit and proxy values of the server layer (U-2), and the SSL
	// protocols (M-1). HTTP/3 needs TLSv1.3: without it in the list, the
	// QUIC listeners are left out rather than failing every domain.
	o.rsrv.Tuning = model.Resolve(srv, model.Settings{}, model.Settings{}).Tuning
	o.rsrv.SSLProtocols = nil
	for _, pr := range srv.TLS.ProtocolList() {
		o.rsrv.SSLProtocols = append(o.rsrv.SSLProtocols, string(pr))
	}
	if o.rsrv.HTTP3 && !slices.Contains(srv.TLS.ProtocolList(), model.TLSv13) {
		o.rsrv.HTTP3 = false
		o.log.Warn("HTTP/3 is off: the server's TLS protocols do not include TLSv1.3")
	}
	o.rsrv.Addresses = sd.Addresses
	o.rsrv.IPv6 = sd.IPv6
	o.rsrv.Dedicated = sd.Dedicated
	o.rsrv.Local = sd.Local
	o.rsrv.Cloudflare = sd.Cloudflare
	o.rsrv.Hostname = sd.Hostname // M-2
	for _, w := range sd.Warnings {
		o.warn(w)
	}
	if sd.Apache != nil {
		a := *sd.Apache
		o.rsrv.Apache = &a
	}
	if p.cfg.Extras != nil {
		apps, err := p.cfg.Extras.AppTemplates(o.ctx)
		if err != nil {
			return fmt.Errorf("pipeline: application templates: %w", err)
		}
		o.rsrv.AppTemplates = apps
	}

	// Finish an interrupted operation first, so the live state read below
	// is the one the change will be applied to. Writers of the engine
	// must go through the pipeline (and its lock) for that to hold.
	if err := p.cfg.Engine.Recover(o.ctx); err != nil {
		return fmt.Errorf("pipeline: recover: %w", err)
	}
	st, err := p.cfg.Engine.Status()
	if err != nil {
		return fmt.Errorf("pipeline: live state: %w", err)
	}
	o.liveGen = st.Live
	o.live = make(map[string]bool, len(st.Units))
	for _, u := range st.Units {
		o.live[u] = true
	}
	return nil
}

// user loads an account and its settings layer once per operation.
func (o *op) user(u model.User) *userData {
	if ud, ok := o.users[u]; ok {
		return ud
	}
	ud := &userData{}
	ud.acct, ud.acctErr = o.p.cfg.Source.Account(o.ctx, u)
	if ud.acctErr == nil && ud.acct.User != u {
		ud.acctErr = fmt.Errorf("source returned account %q for %q", ud.acct.User, u)
	}
	ud.settings, ud.setErr = o.p.cfg.Store.LoadUser(u)
	if errors.Is(ud.setErr, fs.ErrNotExist) {
		// No user layer: the user inherits everything from the server.
		ud.settings, ud.setErr = model.Settings{}, nil
	}
	o.users[u] = ud
	return ud
}

func (o *op) addUser(u model.User) {
	ud := o.user(u)
	if ud.acctErr != nil {
		o.complete = false
		msg := ud.acctErr.Error()
		if errors.Is(ud.acctErr, ErrNotFound) {
			msg = "account not found in cPanel data"
		}
		o.userErrs = append(o.userErrs, UserError{User: u, Error: msg})
		o.log.Warn("account failed", "user", u, "error", ud.acctErr.Error())
		return
	}
	for i := range ud.acct.Domains {
		o.prepare(u, ud, &ud.acct.Domains[i])
	}
}

func (o *op) addDomain(d model.Domain) {
	if _, ok := o.results[d]; ok {
		return
	}
	owner, err := o.p.cfg.Source.Owner(o.ctx, d)
	if errors.Is(err, ErrNotFound) {
		if o.live[string(d)] {
			o.removeDomain(d, "")
			return
		}
		if o.skipUnknown {
			o.log.Info("domain skipped: not in cPanel data and not configured", "domain", d)
			return
		}
		o.fail(d, StageSource, errors.New("domain not found in cPanel data and not configured"))
		return
	}
	if err != nil {
		o.fail(d, StageSource, err)
		return
	}
	ud := o.user(owner)
	if ud.acctErr != nil {
		o.result(d).User = owner
		o.fail(d, StageSource, fmt.Errorf("account %q: %w", owner, ud.acctErr))
		return
	}
	for i := range ud.acct.Domains {
		if ud.acct.Domains[i].Name == d {
			o.prepare(owner, ud, &ud.acct.Domains[i])
			return
		}
	}
	o.result(d).User = owner
	o.fail(d, StageSource, fmt.Errorf("account %q does not list the domain", owner))
}

func (o *op) removeDomain(d model.Domain, u model.User) {
	r := o.result(d)
	r.User, r.Outcome = u, OutcomeRemoved
	o.remove = append(o.remove, d)
	o.log.Info("domain removed", "domain", d)
}

func (o *op) result(d model.Domain) *DomainResult {
	r, ok := o.results[d]
	if !ok {
		r = &DomainResult{Domain: d, Outcome: OutcomeApplied}
		o.results[d] = r
	}
	return r
}

func (o *op) fail(d model.Domain, stage Stage, err error) {
	r := o.result(d)
	if r.Outcome == OutcomeFailed {
		return // keep the first, most specific error
	}
	r.Outcome, r.Stage, r.Error = OutcomeFailed, stage, err.Error()
	delete(o.inputs, d)
	o.log.Warn("domain failed", "domain", d, "user", r.User, "stage", stage, "error", r.Error)
}

func (o *op) failed() int {
	n := 0
	for _, r := range o.results {
		if r.Outcome == OutcomeFailed {
			n++
		}
	}
	return n
}

// prepare builds the generator input of one domain.
func (o *op) prepare(u model.User, ud *userData, sd *Domain) {
	d := sd.Name
	if r, ok := o.results[d]; ok {
		if r.User != u {
			// Two accounts claim the same domain; neither may win by
			// accident of order.
			o.fail(d, StageSource, fmt.Errorf("domain is listed by accounts %q and %q", r.User, u))
		}
		return
	}
	if err := d.Validate(); err != nil {
		o.fail(d, StageSource, err)
		return
	}
	r := o.result(d)
	r.User = u
	if sd.Err != nil && sd.DocRoot == "" {
		// The source could not read this domain; it keeps its live
		// configuration and the other domains go on (N-4).
		o.fail(d, StageSource, sd.Err)
		return
	}
	ds, err := o.p.cfg.Store.LoadDomain(d)
	if sd.Err != nil && err == nil && ds.Blocked != nil && *ds.Blocked {
		// Only part of the data is missing (an address or the
		// certificate); blocking needs only the names, and must not wait
		// for the rest (U-16).
		o.warn(fmt.Sprintf("domain %q is blocked with incomplete cPanel data: %v", d, sd.Err))
	} else if sd.Err != nil {
		o.fail(d, StageSource, sd.Err)
		return
	}
	if errors.Is(err, fs.ErrNotExist) {
		// An unregistered domain must not silently get the default mode
		// (M-4, M-5): it is registered when it is created or at the first
		// installation.
		o.fail(d, StageSettings, errors.New("domain has no settings file (not registered)"))
		return
	}
	if err != nil {
		o.fail(d, StageSettings, err)
		return
	}
	user := ud.settings
	if ud.setErr != nil {
		if ds.Blocked == nil || !*ds.Blocked {
			o.fail(d, StageSettings, fmt.Errorf("user settings: %w", ud.setErr))
			return
		}
		// A blocked domain uses nothing of the user layer (U-16).
		o.warn(fmt.Sprintf("domain %q is blocked although its user settings are broken: %v", d, ud.setErr))
		user = model.Settings{}
	}
	eff := model.Resolve(o.srv, user, ds)
	r.Mode = eff.Mode.Value
	o.svc[d] = ServiceDomain{Domain: d, User: u, Mode: eff.Mode.Value, Off: eff.State.Blocked || ud.acct.Suspended}
	in := &render.Domain{
		Name:     d,
		Aliases:  sd.Aliases,
		Kind:     sd.Kind,
		User:     u,
		DocRoot:  sd.DocRoot,
		UserDir:  userDir(sd.HomeDir),
		IPs:      sd.IPs,
		ApacheIP: sd.ApacheIP,
		TLS:      sd.TLS,
		Settings: eff,
		// The requests nginx answers itself go to cPanel's access logs
		// (N-8).
		AccessLog: sd.AccessLog,
		BytesLog:  sd.BytesLog,
		// cPanel's service subdomains go to Apache in every mode (M-2).
		ServiceSubdomains: sd.ServiceSubdomains,
	}
	if eff.State.Blocked {
		// A blocked domain needs neither PHP-FPM nor rules, so a broken
		// extra input cannot keep it from being blocked (U-16).
		in.ServiceNames = append(o.serviceNames(u, sd), sd.OtherServiceNames...)
		o.inputs[d] = in
		return
	}
	if ud.acct.Suspended {
		// While cPanel has the account suspended, Apache answers its
		// domains with cPanel's suspension page, so every domain is passed
		// to Apache, uncached, whatever its mode (customer decision on
		// suspended accounts, docs/hooks.md).
		// The settings are not changed: unsuspending brings the mode back.
		// Rules and PHP-FPM belong to the mode and are left out; a blocked
		// domain stays blocked (above).
		in.Settings.Mode.Value = model.ModeProxy
		in.Settings.Cache.Value = false
		r.Mode, r.Suspended = model.ModeProxy, true
		o.inputs[d] = in
		return
	}
	if o.p.cfg.Extras != nil {
		ex, err := o.p.cfg.Extras.Domain(o.ctx, u, *sd, eff)
		if err != nil {
			o.fail(d, StageExtras, err)
			return
		}
		in.PHPSocket, in.Admin, in.Client = ex.PHPSocket, ex.Admin, ex.Client
		for _, w := range ex.Warnings {
			o.warn(w)
		}
	}
	o.inputs[d] = in
}

// staleUnits marks live domains that are no longer in the cPanel data for
// removal. Only for "all", and only when every account was listed.
func (o *op) staleUnits() {
	if !o.complete {
		if len(o.live) > 0 {
			o.log.Warn("not removing stale domains: some accounts could not be listed")
		}
		return
	}
	ids := make([]string, 0, len(o.live))
	for id := range o.live {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if _, ok := o.results[model.Domain(id)]; !ok {
			o.removeDomain(model.Domain(id), "")
		}
	}
}

// abort marks every domain that was waiting for the engine as not applied.
func (o *op) abort(err error) {
	for _, r := range o.results {
		if r.Outcome == OutcomeApplied || r.Outcome == OutcomeRemoved {
			r.Outcome, r.Stage, r.Error = OutcomeNotApplied, StageApply, err.Error()
		}
	}
}

func (o *op) markUnknown(err error) {
	for _, r := range o.results {
		if r.Outcome == OutcomeApplied || r.Outcome == OutcomeRemoved {
			r.Outcome, r.Stage, r.Error = OutcomeUnknown, StageApply, err.Error()
		}
	}
}

func (o *op) finish(rep *Report) *Report {
	if rep.Domains != nil {
		return rep
	}
	names := make([]model.Domain, 0, len(o.results))
	for n := range o.results {
		names = append(names, n)
	}
	slices.Sort(names)
	rep.Domains = make([]DomainResult, 0, len(names))
	for _, n := range names {
		rep.Domains = append(rep.Domains, *o.results[n])
	}
	rep.UserErrors = o.userErrs
	rep.Warnings = append(rep.Warnings, o.warnings...)
	return rep
}

func dedup[T comparable](in []T) []T {
	seen := make(map[T]bool, len(in))
	out := make([]T, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// userDir is the directory cPanel's Apache serves under /~<user>/: the
// public_html of the home directory (UserDir public_html, as cPanel sets
// it up). Empty when the home directory is not known.
func userDir(home string) string {
	if home == "" {
		return ""
	}
	return path.Join(home, "public_html")
}
