// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
)

// serverView is the data of the server settings page (U-1).
type serverView struct {
	// Page is the page the form posts to; Intro its introduction.
	Page, Intro string
	// Section is the Job.Section of a change made here.
	Section string
	// Deny links to the blocked addresses (the firewall page).
	Deny bool
	// ModSec is the rule set and the audit log (the ModSecurity page).
	ModSec  *modsecView
	Version string
	Groups  []groupView
	// Active is the job still applying an earlier change; the form is
	// read-only meanwhile. Last is the newest finished job.
	Active *ops.Job
	Last   *ops.Job
	Error  string
	// Invalid lists the fields with an error.
	Invalid []errorLink
}

// serverPage shows and saves the server settings (U-1).
func (h *Handler) serverPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("server.title"), "server"
	h.serverSettings(w, r, p, &serverView{Page: "server", Intro: p.T("server.intro")}, ops.ServerPage())
}

// firewallPage shows and saves the server's firewall settings (U-3): the
// defaults of the per-domain switches with their access levels, and the
// values nginx takes once for the server.
func (h *Handler) firewallPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("firewall.title"), "firewall"
	h.serverSettings(w, r, p, &serverView{Page: "firewall", Section: "firewall", Intro: p.T("firewall.intro"), Deny: true}, ops.FirewallPage())
}

// serverSettings shows and saves groups of the server layer. A change is
// checked at once and then applied by a background job (customer
// decision W3), which rebuilds every domain.
func (h *Handler) serverSettings(w http.ResponseWriter, r *http.Request, p *page, v *serverView, groups []ops.Group) {
	st, err := h.Core.Store()
	if err != nil {
		h.fail(w, http.StatusInternalServerError, p, err)
		return
	}
	srv, err := ops.LoadServer(st)
	if err != nil {
		h.fail(w, http.StatusInternalServerError, p, err)
		return
	}
	v.Version = ops.Version(srv)
	if v.Active, err = h.Jobs.Active(); err != nil {
		h.logger().Warn("jobs", "error", err.Error())
	}
	if last, err := h.Jobs.Latest(); err == nil && last != nil && (v.Active == nil || last.ID != v.Active.ID) {
		v.Last = last
	}
	var submitted url.Values
	errs := map[string]string{}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := h.checkPost(r, p.id); err != nil {
			h.fail(w, http.StatusForbidden, p, err)
			return
		}
		submitted = r.PostForm
		version := r.PostForm.Get("version")
		edits, ferrs := ops.ServerEdits(submitted, groups)
		edits = ops.Changes(srv, edits)
		for k, e := range ferrs {
			errs[k] = e.Error()
		}
		changed, conflict := false, false
		if len(errs) == 0 {
			changed, err = ops.CheckServer(h.Core, version, edits)
			if err != nil {
				errs, v.Error = fieldErrors(err)
				conflict = errors.Is(err, ops.ErrConflict)
			}
		}
		if len(errs) == 0 && v.Error == "" {
			if !changed {
				p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("server.unchanged")})
				submitted = nil
			} else {
				job, err := h.Jobs.CreateIn(v.Section, p.id.User, version, edits)
				if err == nil {
					if err = h.StartJob(job.ID); err != nil {
						if ferr := h.Jobs.Fail(job.ID, err); ferr != nil {
							h.logger().Error("jobs", "error", ferr.Error())
						}
					}
				}
				if err != nil {
					v.Error = err.Error()
				} else {
					h.logger().Info("server settings change queued", "user", p.id.User, "job", job.ID, "edits", len(edits))
					http.Redirect(w, r, p.URL("job", "id", job.ID), http.StatusSeeOther)
					return
				}
			}
		}
		if len(errs) > 0 || v.Error != "" {
			status = http.StatusUnprocessableEntity
			if conflict {
				status = http.StatusConflict
			}
		}
	}
	php := p.phpVersions(r.Context())
	builtin := model.Resolve(model.Server{}, model.Settings{}, model.Settings{})
	for _, g := range groups {
		gv := groupView{ID: g.ID, Title: p.T("group." + g.ID), Help: p.Opt("group." + g.ID + ".help")}
		for _, f := range g.Fields {
			raw := ops.ServerValue(srv, f)
			row := fieldRow{
				Key: f.Key, Kind: f.Kind, Label: p.label(f), Help: p.help(f),
				Values: decode(f, raw), Error: errs[f.Key], Custom: raw != nil,
			}
			if submitted != nil {
				row.Values = submitted[f.Key]
				row.Custom = submitted.Get(ops.CustomKey(f.Key)) == ops.On
			}
			row.Options = p.options(f, php, nil, row.Values)
			if mf, ok := f.Setting(); ok {
				row.PerDomain = true
				if bv, _, ok := f.Effective(builtin); ok {
					row.Inherit = p.T("value.builtin", p.display(f, bv))
				}
				row.Access = string(srv.AccessFor(mf))
				if submitted != nil {
					row.Access = submitted.Get(ops.AccessKey(mf))
				}
				row.AccessError = errs[ops.AccessKey(mf)]
				for _, a := range ops.Access {
					row.AccessOptions = append(row.AccessOptions, option{Value: string(a), Label: p.T("access." + string(a))})
				}
			} else if bv, ok := ops.ServerBuiltin(f.Key); ok {
				row.Inherit = p.T("value.builtin", p.displayShort(f, bv))
			} else {
				row.Inherit = p.T("value.builtin_server")
			}
			gv.Rows = append(gv.Rows, row)
		}
		v.Groups = append(v.Groups, gv)
	}
	v.Invalid = errorLinks(v.Groups)
	p.Data = v
	h.render(w, status, "server", p)
}
