// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fornex/fngx/internal/logs"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/modsec"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
)

// AuditPageSize is the number of audit log entries the client's page
// shows (customer decision 74).
const AuditPageSize = 200

// auditLineBytes bounds a line of the audit log, as on the WHM page.
const auditLineBytes = 64 << 10

// auditView is the data of the client's audit log page (decision 74).
type auditView struct {
	// Domain is set for the entries of one domain.
	Domain model.Domain
	Search string
	// Entries are the newest entries of the account's domains, newest
	// first; Missing: no log yet; Partial: only the end of a large log was
	// read; More: entries left out beyond AuditPageSize.
	Entries          []auditRow
	Missing, Partial bool
	More             int
	Error            string
	// CanRemove: the client may remove rules for their domains.
	CanRemove bool
}

type auditRow struct {
	modsec.AuditEntry
	Domain model.Domain
	Rules  []auditRule
}

type auditRule struct {
	modsec.AuditRule
	// Protected: the client may not remove the rule (decision 43).
	Protected bool
	// Removed: the rule is removed for the domain already; the page says
	// so instead of offering it.
	Removed   bool
	Removable bool
}

// auditPage shows the ModSecurity audit log entries of the account's
// domains (U-9, customer decision 74): the table of the WHM page, only for
// hosts of the account's own domains, the newest 200. A rule can be
// removed for the entry's domain unless the admin keeps the list.
func (h *Handler) auditPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title = p.T("cp.audit.title")
	q := r.URL.Query()
	v := &auditView{Search: strings.TrimSpace(q.Get("q"))}
	if utf8.RuneCountInString(v.Search) > logs.MaxFilter || !utf8.ValidString(v.Search) {
		h.fail(w, http.StatusBadRequest, p, errors.New(p.T("error.bad_form")))
		return
	}
	st, err := h.Core.Store()
	if err != nil {
		h.internal(w, p, "settings", err)
		return
	}
	srv, err := ops.LoadServer(st)
	if err != nil {
		h.internal(w, p, "server settings", err)
		return
	}
	if h.AuditLog == "" || !srv.ModSecurity.Allowed() {
		h.fail(w, http.StatusNotFound, p, errors.New(p.T("cp.not_found")))
		return
	}
	v.CanRemove = ops.ClientRulesAllowed(srv)
	hosts, err := ops.ClientHosts(r.Context(), h.Core, p.id.User)
	if err != nil {
		h.internal(w, p, "account hosts", err)
		return
	}
	if name := q.Get("name"); name != "" {
		d, err := model.ParseDomain(name)
		if err != nil || !slices.Contains(hostDomains(hosts), d) {
			h.fail(w, http.StatusNotFound, p, errors.New(p.T("cp.domain.not_found")))
			return
		}
		v.Domain = d
		p.Title = p.T("cp.audit.domain_title", string(d))
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = h.removeRule(r, p, v, hosts)
		if status == http.StatusNotFound {
			h.fail(w, status, p, errors.New(p.T("cp.domain.not_found")))
			return
		}
	}
	res, err := logs.Log{ID: "modsecurity-audit", Path: h.AuditLog}.Tail(logs.Query{Lines: 1 << 30, LineBytes: auditLineBytes})
	if err != nil {
		h.internal(w, p, "audit log", err)
		return
	}
	v.Missing, v.Partial = res.Missing, res.Partial
	entries := modsec.ParseAudit(res.Lines)
	search := strings.ToLower(v.Search)
	removed := h.removedRules(r.Context())
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		d, ok := hosts[e.Host]
		if !ok || (v.Domain != "" && d != v.Domain) {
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
			if !ru.Unsure && removed(d, ru.ID) {
				rule.Removed = true
			} else {
				rule.Removable = v.CanRemove && !protected && !ru.Unsure
			}
			row.Rules = append(row.Rules, rule)
		}
		v.Entries = append(v.Entries, row)
	}
	p.Data = v
	h.render(w, status, "audit", p)
}

// hostDomains returns the domains of a host map, sorted, without
// duplicates.
func hostDomains(hosts map[string]model.Domain) []model.Domain {
	var out []model.Domain
	for _, d := range hosts {
		out = append(out, d)
	}
	slices.Sort(out)
	return slices.Compact(out)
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

// removeRule removes the posted rule for the posted domain, one of the
// account's, and returns the status of the page.
func (h *Handler) removeRule(r *http.Request, p *page, v *auditView, hosts map[string]model.Domain) int {
	d, err := model.ParseDomain(r.PostForm.Get("for"))
	if err != nil || !slices.Contains(hostDomains(hosts), d) {
		h.logger().Warn("client rule removal refused", "user", p.User(), "domain", r.PostForm.Get("for"))
		return http.StatusNotFound
	}
	id := model.RuleID(r.PostForm.Get("rule"))
	if err := id.Validate(); err != nil {
		v.Error = p.T("error.bad_form")
		return http.StatusBadRequest
	}
	if model.ClientMayRemove(id) != nil {
		v.Error = p.T("cp.audit.protected", string(id))
		return http.StatusUnprocessableEntity
	}
	log := h.logger().With("user", p.User(), "domain", string(d), "rule", string(id))
	res, err := ops.ClientDisableRule(r.Context(), h.Core, p.id.User, d, id, h.LockWait)
	switch {
	case err == nil:
		log.Info("client removed modsecurity rule", "changed", res.Changed)
		if res.Changed {
			p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("audit.disabled", string(id), string(d))})
		} else {
			p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("audit.already", string(id), string(d))})
		}
		return http.StatusOK
	case errors.Is(err, ops.ErrNoDomain):
		log.Warn("client rule removal refused", "error", err.Error())
		return http.StatusNotFound
	case errors.Is(err, ops.ErrBusy):
		v.Error = p.T("cp.busy")
		return http.StatusServiceUnavailable
	case errors.Is(err, ops.ErrConflict):
		v.Error = p.T("cp.domain.conflict")
		return http.StatusConflict
	case errors.Is(err, ops.ErrSuspended):
		v.Error = p.T("cp.domain.suspended")
		return http.StatusForbidden
	case errors.Is(err, ops.ErrRulesNotClient), errors.Is(err, model.ErrNotPermitted):
		log.Warn("client rule removal refused", "error", err.Error())
		v.Error = p.T("cp.audit.not_permitted")
		return http.StatusForbidden
	case errors.Is(err, pipeline.ErrNotApplied):
		log.Warn("client rule removal not applied", "error", err.Error())
		v.Error = p.T("cp.domain.not_applied")
		return http.StatusUnprocessableEntity
	case errors.Is(err, model.ErrInvalid), errors.As(err, new(*ops.EditError)):
		// About the layer as a whole (the list is full, say): the client
		// reads a generic text.
		log.Warn("client rule removal refused", "error", err.Error())
		v.Error = p.T("cp.domain.invalid")
		return http.StatusUnprocessableEntity
	}
	log.Error("client rule removal failed", "error", err.Error())
	v.Error = p.T("cp.error.internal")
	return http.StatusInternalServerError
}

// removedRules returns a check of whether a rule is removed for one of the
// account's domains already, reading each domain's settings once. Only the
// domain's own (effective) list counts: the client is not told which rules
// the admin removed for every domain. A domain whose settings cannot be
// read counts as not removed: removing the rule then reports what
// happened.
func (h *Handler) removedRules(ctx context.Context) func(model.Domain, model.RuleID) bool {
	checks := map[model.Domain]func(model.RuleID) bool{}
	return func(d model.Domain, id model.RuleID) bool {
		check, ok := checks[d]
		if !ok {
			var err error
			if check, err = ops.RuleRemoved(ctx, h.Core, d, nil); err != nil {
				h.logger().Warn("audit log: removed rules not read", "domain", string(d), "error", err.Error())
				check = func(model.RuleID) bool { return false }
			}
			checks[d] = check
		}
		return check(id)
	}
}
