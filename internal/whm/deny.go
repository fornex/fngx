// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
)

// DenyPageSize is the number of entries a page of the blocked addresses
// lists.
const DenyPageSize = 500

// denyView is the data of the page of blocked addresses (U-3).
type denyView struct {
	// Domain is set for a domain's own list.
	Domain  model.Domain
	Version string
	Search  string
	// List is the entries shown; Found the number that match the
	// search; Total the size of the whole list.
	List         []model.IPBlock
	Found, Total int
	// Page and Pages number the pages of the list.
	Page, Pages      int
	PrevURL, NextURL string
	// From is where the list in effect comes from, when not the domain's
	// own; Locked: the server locks the domain lists.
	From   string
	Locked bool
	// Inherited: the domain has no list of its own; Effective is the one
	// it inherits.
	Inherited bool
	Effective []model.IPBlock
	Add       string
	// Limit is the largest size of the list.
	Limit    int
	Error    string
	Active   *ops.Job
	Result   *ops.Summary
	Reverted bool
}

// denyPage lists, searches, adds and removes blocked addresses (row 26,
// U-3, customer decision 65). The server's list blocks on every domain;
// a change is applied by a background job, as on the server page. A
// domain's own list is changed at once and rebuilds only that domain.
func (h *Handler) denyPage(w http.ResponseWriter, r *http.Request, p *page) {
	q := r.URL.Query()
	v := &denyView{Search: q.Get("q")}
	v.Page, _ = strconv.Atoi(q.Get("p"))
	p.Title, p.Nav = p.T("deny.title"), "firewall"
	if name := q.Get("domain"); name != "" {
		d, err := model.ParseDomain(name)
		if err != nil {
			h.fail(w, http.StatusBadRequest, p, err)
			return
		}
		v.Domain, p.Nav = d, "domains"
		p.Title = p.T("deny.domain_title", string(d))
	}
	var err error
	if v.Active, err = h.Jobs.Active(); err != nil {
		h.logger().Warn("jobs", "error", err.Error())
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := h.checkPost(r, p.id); err != nil {
			h.fail(w, http.StatusForbidden, p, err)
			return
		}
		var add, remove []model.IPBlock
		switch r.PostForm.Get("action") {
		case "add":
			v.Add = r.PostForm.Get("add")
			add, err = ops.ParseBlocks(v.Add)
			if err == nil && len(add) == 0 {
				err = errors.New(p.T("deny.none_given"))
			}
		case "remove":
			for _, s := range r.PostForm["entry"] {
				b, perr := model.ParseIPBlock(s)
				if perr != nil {
					err = perr
					break
				}
				remove = append(remove, b)
			}
			if err == nil && len(remove) == 0 {
				err = errors.New(p.T("deny.none_chosen"))
			}
		default:
			h.fail(w, http.StatusBadRequest, p, errors.New("unknown action"))
			return
		}
		if err != nil {
			v.Error, status = err.Error(), http.StatusUnprocessableEntity
		} else if v.Domain == "" {
			var done bool
			if done, status = h.denyServer(w, r, p, v, add, remove); done {
				return
			}
		} else {
			status = h.denyDomain(r, p, v, add, remove)
		}
	}
	if !h.loadDeny(w, r, p, v) {
		return
	}
	p.Data = v
	h.render(w, status, "deny", p)
}

// denyServer queues the change of the server's list; done is true when
// the response (a redirect to the job) is written, else status is the
// status of the page.
func (h *Handler) denyServer(w http.ResponseWriter, r *http.Request, p *page, v *denyView, add, remove []model.IPBlock) (done bool, status int) {
	version := r.PostForm.Get("version")
	st, err := h.Core.Store()
	var srv model.Server
	if err == nil {
		srv, err = ops.LoadServer(st)
	}
	if err == nil && ops.Version(srv) != version {
		err = ops.ErrConflict
	}
	var edits []ops.Edit
	if err == nil {
		edits, err = ops.ServerDenyEdits(srv, add, remove)
	}
	if err == nil && edits == nil {
		p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("server.unchanged")})
		v.Add = ""
		return false, http.StatusOK
	}
	var job *ops.Job
	if err == nil {
		job, err = h.Jobs.CreateIn("deny", p.id.User, version, edits)
	}
	if err == nil {
		if err = h.StartJob(job.ID); err != nil {
			if ferr := h.Jobs.Fail(job.ID, err); ferr != nil {
				h.logger().Error("jobs", "error", ferr.Error())
			}
		}
	}
	if err != nil {
		v.Error = err.Error()
		switch {
		case errors.Is(err, ops.ErrConflict), errors.Is(err, ops.ErrJobActive):
			return false, http.StatusConflict
		}
		return false, http.StatusUnprocessableEntity
	}
	h.logger().Info("server deny list change queued", "user", p.id.User, "job", job.ID, "add", len(add), "remove", len(remove))
	http.Redirect(w, r, p.URL("job", "id", job.ID), http.StatusSeeOther)
	return true, 0
}

// denyDomain changes a domain's own list and returns the status of the
// page.
func (h *Handler) denyDomain(r *http.Request, p *page, v *denyView, add, remove []model.IPBlock) int {
	res, err := ops.ChangeDomainDeny(r.Context(), h.Core, v.Domain, r.PostForm.Get("version"), add, remove, h.LockWait)
	if res != nil {
		v.Result, v.Reverted = ops.Summarize(res.Rebuild), res.Reverted
	}
	switch {
	case err == nil:
		h.logger().Info("domain deny list changed", "user", p.id.User, "domain", string(v.Domain), "changed", res.Changed)
		v.Add = ""
		if res.Changed {
			p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("domain.applied")})
		} else {
			p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("domain.unchanged")})
		}
		return http.StatusOK
	case errors.Is(err, ops.ErrBusy):
		v.Error = p.T("error.busy")
		return http.StatusServiceUnavailable
	case errors.Is(err, ops.ErrConflict), errors.Is(err, ops.ErrDenyLocked):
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

// loadDeny reads the current list into v; false means the response (an
// error page) is written.
func (h *Handler) loadDeny(w http.ResponseWriter, r *http.Request, p *page, v *denyView) bool {
	var list []model.IPBlock
	if v.Domain == "" {
		st, err := h.Core.Store()
		var srv model.Server
		if err == nil {
			srv, err = ops.LoadServer(st)
		}
		if err != nil {
			h.fail(w, http.StatusInternalServerError, p, err)
			return false
		}
		v.Version, list, v.Limit = ops.Version(srv), ops.ServerDeny(srv), model.MaxServerList
	} else {
		state, err := ops.LoadDomain(r.Context(), h.Core, v.Domain)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, pipeline.ErrUnknownDomain) {
				code = http.StatusNotFound
			}
			h.fail(w, code, p, err)
			return false
		}
		v.Version, v.Limit = state.Version, model.MaxDomainDeny
		var own bool
		list, own = ops.DomainDeny(state.Layer)
		eff := state.Effective.Firewall.Deny
		if !own {
			v.Inherited, v.Effective = true, eff.Value
		}
		if eff.From != model.LayerDomain {
			v.From = p.layerName(eff.From)
		}
		if st, err := h.Core.Store(); err == nil {
			if srv, err := ops.LoadServer(st); err == nil {
				v.Locked = srv.AccessFor(model.FieldFwDeny) == model.AccessLocked
			}
		}
	}
	v.Total = len(list)
	found := ops.SearchBlocks(list, v.Search)
	v.Found = len(found)
	v.Pages = max(1, (len(found)+DenyPageSize-1)/DenyPageSize)
	v.Page = min(max(v.Page, 1), v.Pages)
	v.List = found[(v.Page-1)*DenyPageSize : min(v.Page*DenyPageSize, len(found))]
	link := func(n int) string {
		return p.URL("deny", "domain", string(v.Domain), "q", v.Search, "p", strconv.Itoa(n))
	}
	if v.Page > 1 {
		v.PrevURL = link(v.Page - 1)
	}
	if v.Page < v.Pages {
		v.NextURL = link(v.Page + 1)
	}
	return true
}
