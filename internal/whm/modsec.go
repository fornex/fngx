// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/logs"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/modsec"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
)

// ModSecInfo tells the ModSecurity page about the module and the rule set
// (S-1); the command line supplies it.
type ModSecInfo interface {
	Status(ctx context.Context) ModSecStatus
}

// ModSecStatus is what the ModSecurity page shows of the module and the
// rule set.
type ModSecStatus struct {
	// Available: the module and an active rule set are there, so a domain
	// with ModSecurity on gets it; Problem says why not.
	Available bool
	Problem   string
	// Active and Previous are the versions of the rule set that is used
	// and of the one a rollback returns to; Default the release this
	// version of the program installs and updates to.
	Active, Previous, Default string
	// AuditLog is the audit log file (decision 44).
	AuditLog string
	// NoModule: nginx is built without the module, so a rule set cannot
	// be tested or installed.
	NoModule bool
}

// modsecView is the part of the ModSecurity page outside the settings.
type modsecView struct {
	ModSecStatus
	// Actions are the rule set actions the page offers.
	Actions []crsAction
}

type crsAction struct {
	Action, Label string
}

// modsecPage shows and saves the server's ModSecurity settings (S-2,
// S-4, customer decisions 41 to 43) and installs, updates or rolls back
// the rule set as a background job (decision 66).
func (h *Handler) modsecPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("modsec.title"), "modsecurity"
	if r.Method == http.MethodPost && r.PostForm.Get("crs") != "" {
		if err := h.checkPost(r, p.id); err != nil {
			h.fail(w, http.StatusForbidden, p, err)
			return
		}
		job, err := h.Jobs.CreateCRS(p.id.User, r.PostForm.Get("crs"))
		if err == nil {
			if err = h.StartJob(job.ID); err != nil {
				if ferr := h.Jobs.Fail(job.ID, err); ferr != nil {
					h.logger().Error("jobs", "error", ferr.Error())
				}
			}
		}
		if err == nil {
			h.logger().Info("rule set change queued", "user", p.id.User, "job", job.ID, "action", job.Action)
			http.Redirect(w, r, p.URL("job", "id", job.ID), http.StatusSeeOther)
			return
		}
		p.Flash = append(p.Flash, flash{Kind: "danger", Text: err.Error()})
		// The settings are shown as on a GET.
		r = r.Clone(r.Context())
		r.Method = http.MethodGet
	}
	v := &serverView{Page: "modsecurity", Section: "modsecurity", Intro: p.T("modsec.intro")}
	if h.ModSec != nil {
		st := h.ModSec.Status(r.Context())
		mv := &modsecView{ModSecStatus: st}
		switch {
		case st.NoModule:
		case st.Active == "":
			mv.Actions = append(mv.Actions, crsAction{ops.CRSInstall, p.T("modsec.button_install", st.Default)})
		case st.Default != "" && modsec.CompareVersions(st.Active, st.Default) < 0:
			mv.Actions = append(mv.Actions, crsAction{ops.CRSUpdate, p.T("modsec.button_update", st.Default)})
		}
		if st.Previous != "" && !st.NoModule {
			mv.Actions = append(mv.Actions, crsAction{ops.CRSRollback, p.T("modsec.button_rollback", st.Previous)})
		}
		v.ModSec = mv
	}
	h.serverSettings(w, r, p, v, ops.ModSecPage())
}

// auditLineBytes bounds a line of the audit log; a message of part H
// with every tag of a CRS rule is well below it.
const auditLineBytes = 64 << 10

// AuditPageSize is the number of audit log entries a page shows.
const AuditPageSize = 200

// auditView is the data of the audit log page (decision 67).
type auditView struct {
	// Domain is set for the entries of one domain.
	Domain model.Domain
	Search string
	// Entries are the newest entries, newest first; Missing: no log yet;
	// Partial: only the end of a large log was read; More: entries left
	// out beyond AuditPageSize.
	Entries          []auditRow
	Missing, Partial bool
	More             int
	Error            string
	// Locked: the server locks the removed rules of domains.
	Locked bool
}

type auditRow struct {
	modsec.AuditEntry
	// Domain is the domain the entry's host belongs to, "" when unknown.
	Domain model.Domain
	Rules  []auditRule
}

type auditRule struct {
	modsec.AuditRule
	// Removed: the rule is removed for the domain already, for it or
	// for every domain; the page says so instead of offering it.
	Removed bool
	// Removable: the page offers to remove the rule for the domain.
	// Not for an unsure ID, nor for the rules that decide the blocking
	// (anomaly evaluation 949xxx, 959xxx, 980xxx, set-up and local rules,
	// model.ClientMayRemove): removing those stops ModSecurity blocking
	// anything for the domain.
	Removable bool
	// Protected: one of those rules.
	Protected bool
}

// auditPage shows the newest entries of the audit log, of every domain or
// of one, and removes a rule of an entry for its domain (decision 67).
func (h *Handler) auditPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("audit.title"), "modsecurity"
	q := r.URL.Query()
	v := &auditView{Search: strings.TrimSpace(q.Get("q"))}
	if name := q.Get("domain"); name != "" {
		d, err := model.ParseDomain(name)
		if err != nil {
			h.fail(w, http.StatusBadRequest, p, err)
			return
		}
		v.Domain, p.Nav = d, "domains"
		p.Title = p.T("audit.domain_title", string(d))
	}
	if h.ModSec == nil {
		h.fail(w, http.StatusNotFound, p, errors.New(p.T("audit.none")))
		return
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := h.checkPost(r, p.id); err != nil {
			h.fail(w, http.StatusForbidden, p, err)
			return
		}
		status = h.disableRule(r, p, v)
	}
	if st, err := h.Core.Store(); err == nil {
		if srv, err := ops.LoadServer(st); err == nil {
			v.Locked = srv.AccessFor(model.FieldModSecRemoveRule) == model.AccessLocked
		}
	}
	if v.Domain != "" {
		if _, err := ops.LoadDomain(r.Context(), h.Core, v.Domain); err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, pipeline.ErrUnknownDomain) {
				code = http.StatusNotFound
			}
			h.fail(w, code, p, err)
			return
		}
	}
	res, err := logs.Log{ID: "modsecurity-audit", Path: h.ModSec.Status(r.Context()).AuditLog}.Tail(logs.Query{Lines: 1 << 30, LineBytes: auditLineBytes})
	if err != nil {
		h.fail(w, http.StatusInternalServerError, p, err)
		return
	}
	v.Missing, v.Partial = res.Missing, res.Partial
	entries := modsec.ParseAudit(res.Lines)
	var names []string
	for _, e := range entries {
		names = append(names, e.Host)
	}
	slices.Sort(names)
	hosts, err := ops.HostDomains(r.Context(), h.Core, slices.Compact(names))
	if err != nil {
		h.fail(w, http.StatusInternalServerError, p, err)
		return
	}
	search := strings.ToLower(v.Search)
	removed := removedRules(r.Context(), h.Core, h.logger())
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		d := hosts[e.Host]
		if v.Domain != "" && d != v.Domain {
			continue
		}
		if search != "" && !auditMatches(e, search) {
			continue
		}
		if len(v.Entries) == AuditPageSize {
			v.More++
			continue
		}
		row := auditRow{AuditEntry: e, Domain: d}
		for _, ru := range e.Rules {
			protected := model.ClientMayRemove(ru.ID) != nil
			rule := auditRule{AuditRule: ru, Protected: protected}
			// An unsure ID may come from the request itself: say
			// nothing about it.
			if d != "" && !ru.Unsure && removed(d, ru.ID) {
				rule.Removed = true
			} else {
				rule.Removable = d != "" && !v.Locked && !protected && !ru.Unsure
			}
			row.Rules = append(row.Rules, rule)
		}
		v.Entries = append(v.Entries, row)
	}
	p.Data = v
	h.render(w, status, "audit", p)
}

// auditMatches reports whether an entry has text s (lower case) in its
// host, client, request, status or rules.
func auditMatches(e modsec.AuditEntry, s string) bool {
	parts := []string{e.Host, e.Client, e.Request, strconv.Itoa(e.Status)}
	for _, r := range e.Rules {
		parts = append(parts, string(r.ID), r.Msg)
	}
	return strings.Contains(strings.ToLower(strings.Join(parts, "\n")), s)
}

// disableRule removes the posted rule for the posted domain and returns
// the status of the page.
func (h *Handler) disableRule(r *http.Request, p *page, v *auditView) int {
	d, err := model.ParseDomain(r.PostForm.Get("for"))
	id := model.RuleID(r.PostForm.Get("rule"))
	if err == nil {
		err = id.Validate()
	}
	if err != nil {
		v.Error = err.Error()
		return http.StatusBadRequest
	}
	res, err := ops.DisableRule(r.Context(), h.Core, d, id, h.LockWait)
	switch {
	case err == nil:
		h.logger().Info("modsecurity rule removed", "user", p.id.User, "domain", string(d), "rule", string(id), "changed", res.Changed)
		if res.Changed {
			p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("audit.disabled", string(id), string(d))})
		} else {
			p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("audit.already", string(id), string(d))})
		}
		return http.StatusOK
	case errors.Is(err, ops.ErrBusy):
		v.Error = p.T("error.busy")
		return http.StatusServiceUnavailable
	case errors.Is(err, ops.ErrConflict), errors.Is(err, ops.ErrRulesLocked):
		v.Error = err.Error()
		return http.StatusConflict
	case errors.Is(err, pipeline.ErrUnknownDomain):
		v.Error = err.Error()
		return http.StatusNotFound
	case errors.Is(err, pipeline.ErrNotApplied):
		v.Error = p.T("domain.not_applied", err.Error())
	default:
		v.Error = err.Error()
	}
	return http.StatusUnprocessableEntity
}

// removedRules returns a check of whether a rule is removed for a domain
// already, by the domain's list or the server's, reading the server's list
// once and each domain's settings once. A domain whose settings cannot be
// read counts as not removed: the page then offers the button, and
// removing the rule reports what happened.
func removedRules(ctx context.Context, c ops.Core, log *slog.Logger) func(model.Domain, model.RuleID) bool {
	checks := map[model.Domain]func(model.RuleID) bool{}
	var server []model.RuleID
	serverRead := false
	return func(d model.Domain, id model.RuleID) bool {
		if !serverRead {
			serverRead = true
			var err error
			if server, err = ops.ServerRemovedRules(c); err != nil {
				log.Warn("audit log: removed rules of the server not read", "error", err.Error())
			}
		}
		check, ok := checks[d]
		if !ok {
			var err error
			if check, err = ops.RuleRemoved(ctx, c, d, server); err != nil {
				log.Warn("audit log: removed rules not read", "domain", string(d), "error", err.Error())
				check = func(model.RuleID) bool { return false }
			}
			checks[d] = check
		}
		return check(id)
	}
}
