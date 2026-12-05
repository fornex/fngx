// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
)

// domainView is the data of the client's domain page (U-8).
type domainView struct {
	Tab     string
	Tabs    []tabLink
	State   *ops.DomainState
	Groups  []groupView
	Error   string
	Invalid []errorLink
	// Reverted: the change was not applied and was undone.
	Reverted bool
	// Version identifies the settings the form shows (formVersion).
	Version string
	// INI is the php.ini table of the php tab (customer decision 71).
	INI []iniRow
	// Audit links the ModSecurity log of the domain on its tab.
	Audit bool
	// Rules is the rules tab (T-7).
	Rules *rulesView
}

// iniRow is a row of the php.ini table with its form key.
type iniRow struct {
	ops.INIRow
	Key   string
	Error string
}

// formVersion is the version of a domain's settings as the form carries
// it. ops.Version is a hash of the whole domain layer, the admin's and
// locked fields included; given to the client it would let them confirm
// guesses of those values offline. The form gets a keyed hash of it,
// bound to the account and the domain.
func formVersion(secret []byte, u model.User, d model.Domain, version string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("cpanel-version\x00"))
	m.Write([]byte(u))
	m.Write([]byte{0})
	m.Write([]byte(d))
	m.Write([]byte{0})
	m.Write([]byte(version))
	return hex.EncodeToString(m.Sum(nil))
}

// postedVersion returns the ops.Version the posted form version stands
// for: cur, the version of the settings read for this request, if the
// form was made from them. Otherwise it returns a value no layer has, so
// the change reports a conflict; a change between this read and the lock
// is caught there.
func (h *Handler) postedVersion(p *page, d model.Domain, cur, posted string) string {
	if len(h.Secret) > 0 && hmac.Equal([]byte(posted), []byte(formVersion(h.Secret, p.id.User, d, cur))) {
		return cur
	}
	return "stale"
}

// tabLink is a tab of the domain page.
type tabLink struct {
	ID, Label, URL string
	Current        bool
}

// domainPage shows and changes the settings of one of the account's
// domains (U-8), one tab at a time as in WHM (customer decision 64): the
// main settings and the cache, the firewall, the modules. Only the fields
// the admin left to clients are shown and accepted (customer decision
// 73); a change is applied at once and rebuilds only this domain.
func (h *Handler) domainPage(w http.ResponseWriter, r *http.Request, p *page) {
	q := r.URL.Query()
	tab := q.Get("tab")
	if tab == "" {
		tab = ops.TabGeneral
	}
	p.Title = p.T("cp.domain.title_unknown")
	d, err := model.ParseDomain(q.Get("name"))
	if err != nil {
		h.fail(w, http.StatusNotFound, p, errors.New(p.T("cp.domain.not_found")))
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
	groups, ok := h.clientTab(srv, tab)
	if !ok {
		h.fail(w, http.StatusNotFound, p, errors.New(p.T("cp.not_found")))
		return
	}
	v := &domainView{Tab: tab}
	choices := h.choices(r.Context())
	var submitted url.Values
	errs := map[string]string{}
	status := http.StatusOK
	if r.Method == http.MethodPost && tab == ops.TabRules {
		status = h.postRules(r, p, v, d, len(groups) > 0)
		if status == http.StatusNotFound {
			h.fail(w, status, p, errors.New(p.T("cp.domain.not_found")))
			return
		}
	} else if r.Method == http.MethodPost {
		submitted = r.PostForm
		cur, err := ops.LoadClientDomain(r.Context(), h.Core, p.id.User, d)
		if errors.Is(err, ops.ErrNoDomain) {
			h.logger().Warn("client change refused", "user", p.User(), "domain", string(d), "error", err.Error())
			h.fail(w, http.StatusNotFound, p, errors.New(p.T("cp.domain.not_found")))
			return
		}
		if err != nil {
			h.internal(w, p, "domain", err)
			return
		}
		edits, ferrs := ops.LayerEdits(submitted, groups)
		switch {
		case tab == ops.TabPHP:
			edits, ferrs = nil, nil
			if len(groups) > 0 {
				var e ops.Edit
				e, ferrs = ops.ClientINIEdit(srv, cur.Layer, submitted)
				edits = []ops.Edit{e}
			}
		case len(ferrs) == 0:
			ferrs = ops.ClientRuleErrors(cur, edits)
		}
		for k, e := range ferrs {
			errs[k] = e.Error()
		}
		if len(errs) > 0 {
			status = http.StatusUnprocessableEntity
		} else {
			version := h.postedVersion(p, d, cur.Version, submitted.Get("version"))
			res, err := ops.ChangeClientDomain(r.Context(), h.Core, p.id.User, d, version, edits, choices, h.LockWait)
			changed := false
			if res != nil {
				changed, v.Reverted = res.Changed, res.Reverted
			}
			status = h.changeOutcome(p, v, d, err, changed, errs, groupKeys(groups))
			if errs[string(model.FieldPHPINI)] != "" && tab == ops.TabPHP {
				// The table has no row for the list as a whole, and the
				// error may be about the whole layer.
				v.Error = p.T("cp.domain.invalid")
			}
			if err == nil {
				submitted = nil
			}
		}
		if status == http.StatusNotFound {
			h.fail(w, status, p, errors.New(p.T("cp.domain.not_found")))
			return
		}
	}
	state, err := ops.LoadClientDomain(r.Context(), h.Core, p.id.User, d)
	if errors.Is(err, ops.ErrNoDomain) {
		h.fail(w, http.StatusNotFound, p, errors.New(p.T("cp.domain.not_found")))
		return
	}
	if err != nil {
		h.internal(w, p, "domain", err)
		return
	}
	p.Title = p.T("cp.domain.title", string(d))
	v.State = state
	v.Version = formVersion(h.Secret, p.id.User, d, state.Version)
	for _, t := range ops.ClientTabs {
		if g, _ := h.clientTab(srv, t); len(g) > 0 {
			v.Tabs = append(v.Tabs, tabLink{ID: t, Label: p.T("tab." + t), URL: p.URL("domain", "name", string(d), "tab", t), Current: t == tab})
		}
	}
	v.Audit = tab == ops.TabModSec && len(groups) > 0 && h.AuditLog != ""
	if tab == ops.TabRules {
		if len(groups) > 0 {
			if err := h.rulesView(r, p, v, d); err != nil {
				h.internal(w, p, "client rules", err)
				return
			}
		}
		groups = nil
	}
	if tab == ops.TabPHP {
		if len(groups) > 0 {
			for _, row := range ops.ClientINIRows(srv, state.Layer, state.Effective) {
				key := ops.INIFormKey(row.Name)
				ir := iniRow{INIRow: row, Key: key, Error: errs[key]}
				if submitted != nil {
					ir.Value = submitted.Get(key)
				}
				v.INI = append(v.INI, ir)
				if ir.Error != "" {
					v.Invalid = append(v.Invalid, errorLink{ID: "f-" + key, Label: string(row.Name)})
				}
			}
		}
		groups = nil
	}
	for _, g := range groups {
		gv := groupView{ID: g.ID, Title: p.T("group." + g.ID)}
		for _, f := range g.Fields {
			raw := ops.SettingsValue(state.Layer, f.Key)
			row := fieldRow{
				Key: f.Key, Kind: f.Kind, Label: p.label(f), Help: p.help(f),
				Values: f.Decode(raw), Error: errs[f.Key], Custom: raw != nil,
				NoInherit: f.Key == string(model.FieldMode) && state.Layer.Mode != nil,
				Inherit:   p.T("value.inherit"),
			}
			if submitted != nil {
				row.Values = submitted[f.Key]
				row.Custom = submitted.Get(ops.CustomKey(f.Key)) == ops.On
			}
			row.Options = p.options(f, choices, row.Values)
			if ev, from, ok := f.Effective(state.Effective); ok {
				row.Effective, row.From = p.display(f, ev), p.layerName(from)
			}
			gv.Rows = append(gv.Rows, row)
		}
		v.Groups = append(v.Groups, gv)
	}
	v.Invalid = append(v.Invalid, errorLinks(v.Groups)...)
	p.Data = v
	h.render(w, status, "domain", p)
}

// changeOutcome turns the result of a client's change into the page's
// message and status. The client sees what is about its own form; what is
// about the server (an nginx test, a file) goes to the journal only, and
// the client reads that the change was not applied.
func (h *Handler) changeOutcome(p *page, v *domainView, d model.Domain, err error, changed bool, errs map[string]string, formKeys map[string]bool) int {
	log := h.logger().With("user", p.User(), "domain", string(d))
	var ee *ops.EditError
	switch {
	case err == nil:
		log.Info("client changed domain", "changed", changed)
		if changed {
			p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("cp.domain.applied")})
		} else {
			p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("cp.domain.unchanged")})
		}
		return http.StatusOK
	case errors.Is(err, ops.ErrNoDomain):
		log.Warn("client change refused", "error", err.Error())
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
	case errors.Is(err, pipeline.ErrNotApplied):
		log.Warn("client change not applied", "error", err.Error())
		v.Error = p.T("cp.domain.not_applied")
		return http.StatusUnprocessableEntity
	case errors.As(err, &ee):
		// Errors of the fields on the form are about the client's own
		// values. Anything else may be about the whole layer, the admin's
		// fields included: the client reads a generic text.
		other := ee.Err != nil
		for k, e := range ee.Fields {
			if formKeys[k] && errors.Is(e, ops.ErrRulesHaveLocation) {
				errs[k] = p.T("cp.rules.mode_location")
			} else if formKeys[k] {
				errs[k] = e.Error()
			} else {
				other = true
			}
		}
		if other {
			log.Warn("client change refused", "error", err.Error())
			v.Error = p.T("cp.domain.invalid")
		}
		return http.StatusUnprocessableEntity
	case errors.Is(err, model.ErrNotPermitted):
		// The admin changed the access levels since the page was shown,
		// or the form was forged.
		log.Warn("client change refused", "error", err.Error())
		v.Error = p.T("cp.domain.not_permitted")
		return http.StatusForbidden
	case errors.Is(err, model.ErrInvalid):
		log.Warn("client change refused", "error", err.Error())
		v.Error = p.T("cp.domain.invalid")
		return http.StatusUnprocessableEntity
	case errors.Is(err, ops.ErrBadValue):
		log.Warn("client change refused", "error", err.Error())
		v.Error = p.T("error.bad_form")
		return http.StatusBadRequest
	}
	log.Error("client change failed", "error", err.Error())
	v.Error = p.T("cp.error.internal")
	return http.StatusInternalServerError
}

// internal writes the generic error page for an error that is not about
// the request; the details go to the journal.
func (h *Handler) internal(w http.ResponseWriter, p *page, what string, err error) {
	h.logger().Error(what, "user", p.User(), "error", err.Error())
	h.fail(w, http.StatusInternalServerError, p, errInternal(p))
}

// groupKeys returns the keys of the fields of groups.
func groupKeys(groups []ops.Group) map[string]bool {
	out := map[string]bool{}
	for _, g := range groups {
		for _, f := range g.Fields {
			out[f.Key] = true
		}
	}
	return out
}
