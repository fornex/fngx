// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// PageSize is the number of domains a page of the list shows.
const PageSize = 50

// domainsView is the data of the domain list (U-2).
type domainsView struct {
	Rows               []ops.DomainRow
	Query, Kind, Mode  string
	Page, Pages, Total int
	Kinds, Modes       []option
	PrevURL, NextURL   string
}

// domainsPage lists every domain, subdomain and addon domain with its
// parked domains (U-2).
func (h *Handler) domainsPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("domains.title"), "domains"
	q := r.URL.Query()
	v := &domainsView{Query: q.Get("q"), Kind: q.Get("kind"), Mode: q.Get("mode")}
	f := ops.DomainFilter{Query: v.Query}
	switch render.Kind(v.Kind) {
	case render.KindMain, render.KindSub, render.KindAddon:
		f.Kind = render.Kind(v.Kind)
	default:
		v.Kind = ""
	}
	if m, err := model.ParseMode(v.Mode); err == nil {
		f.Mode = m
	} else {
		v.Mode = ""
	}
	for _, k := range []render.Kind{render.KindMain, render.KindSub, render.KindAddon} {
		v.Kinds = append(v.Kinds, option{Value: string(k), Label: p.T("kind." + string(k))})
	}
	for _, m := range []model.Mode{model.ModeProxy, model.ModeHybrid, model.ModeNginx} {
		v.Modes = append(v.Modes, option{Value: string(m), Label: p.optionLabel(string(model.FieldMode), string(m))})
	}
	rows, err := ops.ListDomains(r.Context(), h.Core)
	if err != nil {
		h.fail(w, http.StatusInternalServerError, p, err)
		return
	}
	n, _ := strconv.Atoi(q.Get("p"))
	v.Rows, v.Page, v.Total, v.Pages = ops.Page(rows, f, n, PageSize)
	link := func(n int) string {
		return p.URL("domains", "q", v.Query, "kind", v.Kind, "mode", v.Mode, "p", strconv.Itoa(n))
	}
	if v.Page > 1 {
		v.PrevURL = link(v.Page - 1)
	}
	if v.Page < v.Pages {
		v.NextURL = link(v.Page + 1)
	}
	p.Data = v
	h.render(w, http.StatusOK, "domains", p)
}

// domainView is the data of the domain page (U-2).
type domainView struct {
	// Tab is the tab shown (customer decision 64); Tabs link to each.
	Tab   string
	Tabs  []tabLink
	State *ops.DomainState
	// Rules are the admin's rules (modules tab, T-6, U-5); nil hides them.
	Rules []rulePart
	// RulesVersion is the Version of the rules the form shows.
	RulesVersion string
	Groups       []groupView
	Error        string
	Invalid      []errorLink
	Result       *ops.Summary
	Changed      bool
	// Reverted: the change was not applied and was undone.
	Reverted bool
}

// tabLink is a tab of the domain page.
type tabLink struct {
	ID, Label, URL string
	Current        bool
}

// rulePart is one part of the admin's rules of a domain.
type rulePart struct {
	Name, Label, Help, Text string
}

// domainPage shows and changes the settings of one domain (U-2), one tab
// at a time (customer decision 64): the main settings, the firewall
// (U-3) and the modules with the admin's rules (U-5). A change is applied
// at once: it rebuilds only this domain.
func (h *Handler) domainPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Nav = "domains"
	tab := r.URL.Query().Get("tab")
	if tab == "" {
		tab = ops.TabGeneral
	}
	groups, ok := ops.DomainTab(tab)
	if !ok {
		p.Title = p.T("domain.title_unknown")
		h.fail(w, http.StatusNotFound, p, errors.New("no such tab"))
		return
	}
	d, err := model.ParseDomain(r.URL.Query().Get("name"))
	if err != nil {
		p.Title = p.T("domain.title_unknown")
		h.fail(w, http.StatusBadRequest, p, err)
		return
	}
	p.Title = p.T("domain.title", string(d))
	v := &domainView{Tab: tab}
	for _, t := range ops.DomainTabs {
		v.Tabs = append(v.Tabs, tabLink{ID: t, Label: p.T("tab." + t), URL: p.URL("domain", "name", string(d), "tab", t), Current: t == tab})
	}
	v.Tabs = append(v.Tabs, tabLink{ID: "logs", Label: p.T("tab.logs"), URL: p.URL("logs", "domain", string(d))})
	var rulesText map[string]string
	var submitted url.Values
	errs := map[string]string{}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := h.checkPost(r, p.id); err != nil {
			h.fail(w, http.StatusForbidden, p, err)
			return
		}
		if r.PostForm.Get("form") == "rules" {
			if tab != ops.TabModules || h.Rules == nil {
				h.fail(w, http.StatusBadRequest, p, errors.New("the admin's rules are on the modules tab"))
				return
			}
			status, rulesText = h.saveRules(r, p, v, d)
		} else {
			submitted = r.PostForm
			edits, ferrs := ops.LayerEdits(submitted, groups)
			for k, e := range ferrs {
				errs[k] = e.Error()
			}
			if len(errs) == 0 {
				res, err := ops.ChangeDomain(r.Context(), h.Core, d, r.PostForm.Get("version"), edits, h.LockWait)
				if res != nil {
					v.Changed, v.Reverted, v.Result = res.Changed, res.Reverted, ops.Summarize(res.Rebuild)
				}
				switch {
				case err == nil:
					h.logger().Info("domain changed", "user", p.id.User, "domain", string(d), "changed", v.Changed)
					submitted = nil
					if v.Changed {
						p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("domain.applied")})
					} else {
						p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("domain.unchanged")})
					}
				case errors.Is(err, ops.ErrBusy):
					v.Error = p.T("error.busy")
					status = http.StatusServiceUnavailable
				case errors.Is(err, pipeline.ErrNotApplied):
					v.Error = p.T("domain.not_applied", err.Error())
					status = http.StatusUnprocessableEntity
				default:
					errs, v.Error = fieldErrors(err)
					status = http.StatusUnprocessableEntity
					if errors.Is(err, ops.ErrConflict) {
						status = http.StatusConflict
					}
					if errors.Is(err, pipeline.ErrUnknownDomain) {
						status = http.StatusNotFound
					}
				}
			} else {
				status = http.StatusUnprocessableEntity
			}
		}
	}
	state, err := ops.LoadDomain(r.Context(), h.Core, d)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, pipeline.ErrUnknownDomain) {
			code = http.StatusNotFound
		}
		h.fail(w, code, p, err)
		return
	}
	v.State = state
	php := p.phpVersions(r.Context())
	// The template list is read only for a tab that offers it: it loads
	// the admin's templates, and a failure warns on that tab alone.
	var apps []model.TemplateName
	if slices.ContainsFunc(groups, func(g ops.Group) bool {
		return slices.ContainsFunc(g.Fields, func(f ops.Field) bool { return f.AppTemplates })
	}) {
		apps = p.appTemplates()
	}
	for _, g := range groups {
		gv := groupView{ID: g.ID, Title: p.T("group." + g.ID), Help: p.Opt("group." + g.ID + ".domain_help")}
		for _, f := range g.Fields {
			raw := ops.SettingsValue(state.Layer, f.Key)
			row := fieldRow{
				Key: f.Key, Kind: f.Kind, Label: p.label(f), Help: p.help(f),
				Values: decode(f, raw), Error: errs[f.Key], Custom: raw != nil,
				NoInherit: f.Key == string(model.FieldMode) && state.Layer.Mode != nil,
			}
			if submitted != nil {
				row.Values = submitted[f.Key]
				row.Custom = submitted.Get(ops.CustomKey(f.Key)) == ops.On
			}
			row.Options = p.options(f, php, apps, row.Values)
			if ev, from, ok := f.Effective(state.Effective); ok {
				row.Effective, row.From = p.display(f, ev), p.layerName(from)
			}
			row.Inherit = p.T("value.inherit")
			gv.Rows = append(gv.Rows, row)
		}
		v.Groups = append(v.Groups, gv)
	}
	v.Invalid = errorLinks(v.Groups)
	if tab == ops.TabModules && h.Rules != nil {
		cur, err := h.Rules.Load(d)
		if err != nil {
			h.fail(w, http.StatusInternalServerError, p, err)
			return
		}
		v.RulesVersion = ops.Version(cur)
		for _, name := range ops.RuleParts {
			text, _ := ops.RulePart(&cur, name)
			part := rulePart{Name: name, Label: p.T("rules." + name), Help: p.Opt("rules." + name + ".help"), Text: *text}
			if t, ok := rulesText[name]; ok {
				part.Text = t
			}
			v.Rules = append(v.Rules, part)
		}
	}
	p.Data = v
	h.render(w, status, "domain", p)
}

// saveRules replaces the admin's rules of d from the form (T-6, U-5) and
// returns the status of the page and, when the rules were not saved, the
// submitted text to show again.
func (h *Handler) saveRules(r *http.Request, p *page, v *domainView, d model.Domain) (int, map[string]string) {
	var after render.AdminRules
	submitted := map[string]string{}
	for _, name := range ops.RuleParts {
		// Browsers send CR LF in a text area; the files use LF.
		text := strings.ReplaceAll(strings.ReplaceAll(r.PostForm.Get("rules."+name), "\r\n", "\n"), "\r", "\n")
		submitted[name] = text
		part, _ := ops.RulePart(&after, name)
		*part = text
	}
	res, err := ops.ChangeAdminRules(r.Context(), h.Core, h.Rules, d, r.PostForm.Get("rules_version"), after, h.LockWait)
	if res != nil {
		v.Changed, v.Reverted, v.Result = res.Changed, res.Reverted, ops.Summarize(res.Rebuild)
	}
	switch {
	case err == nil:
		h.logger().Info("admin rules changed", "user", p.id.User, "domain", string(d), "changed", v.Changed)
		if v.Changed {
			p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("domain.applied")})
		} else {
			p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("domain.unchanged")})
		}
		return http.StatusOK, nil
	case errors.Is(err, ops.ErrBusy):
		v.Error = p.T("error.busy")
		return http.StatusServiceUnavailable, submitted
	case errors.Is(err, ops.ErrConflict):
		v.Error = err.Error()
		return http.StatusConflict, submitted
	case errors.Is(err, pipeline.ErrUnknownDomain):
		v.Error = err.Error()
		return http.StatusNotFound, submitted
	case errors.Is(err, pipeline.ErrNotApplied):
		v.Error = p.T("domain.not_applied", err.Error())
	default:
		v.Error = err.Error()
	}
	return http.StatusUnprocessableEntity, submitted
}
