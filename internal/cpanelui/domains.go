// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"net/http"

	"github.com/fornex/fngx/internal/ops"
)

// domainsView is the data of the client's domain list (U-8).
type domainsView struct {
	Rows []ops.DomainRow
}

// domainsPage lists the account's domains with their modes (U-8,
// customer decision 73: the list shows the mode as text).
func (h *Handler) domainsPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title = p.T("cp.domains.title")
	rows, err := ops.ClientDomains(r.Context(), h.Core, p.id.User)
	if err != nil {
		h.logger().Error("domain list", "user", p.User(), "error", err.Error())
		h.fail(w, http.StatusInternalServerError, p, errInternal(p))
		return
	}
	p.Data = &domainsView{Rows: rows}
	h.render(w, http.StatusOK, "domains", p)
}

// errInternal is what the client sees of an error that is not about the
// request: the details go to the operation journal only.
func errInternal(p *page) error { return internalError(p.T("cp.error.internal")) }

type internalError string

func (e internalError) Error() string { return string(e) }
