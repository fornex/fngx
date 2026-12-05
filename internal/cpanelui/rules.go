// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"crypto/hmac"
	"errors"
	"net/http"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/userrules"
)

// rulesView is the rules tab of the domain page (T-7).
type rulesView struct {
	Text    string
	Version string
	// Nginx: the domain is in nginx mode, where location blocks work.
	Nginx      bool
	Directives []string
	Limits     userrules.Config
	// Problem is the position and reason of a problem in the text.
	Problem string
}

// clientTab is ops.ClientTab with the rules tab only when the handler has
// the rules store.
func (h *Handler) clientTab(srv model.Server, tab string) ([]ops.Group, bool) {
	groups, ok := ops.ClientTab(srv, tab)
	if tab == ops.TabRules && h.ClientRules == nil {
		groups = nil
	}
	return groups, ok
}

// rulesVersion is the version of the rules as the form carries it, bound
// to the account and the domain.
func (h *Handler) rulesVersion(u model.User, d model.Domain, version string) string {
	return formVersion(h.Secret, u, d, "rules\x00"+version)
}

// rulesView fills the rules tab from the stored rules; a text the client
// sent back with a problem stays on the form.
func (h *Handler) rulesView(r *http.Request, p *page, v *domainView, d model.Domain) error {
	state, err := ops.LoadClientRules(r.Context(), h.Core, h.ClientRules, p.id.User, d)
	if err != nil {
		return err
	}
	rv := v.Rules
	if rv == nil {
		rv = &rulesView{Text: state.Text}
		v.Rules = rv
	}
	rv.Version = h.rulesVersion(p.id.User, d, state.Version)
	rv.Nginx = state.Mode == model.ModeNginx
	rv.Directives, rv.Limits = state.Directives, state.Limits
	return nil
}

// postRules saves the posted rules and returns the page's status. A
// problem in the text keeps it on the form with its position.
func (h *Handler) postRules(r *http.Request, p *page, v *domainView, d model.Domain, offered bool) int {
	log := h.logger().With("user", p.User(), "domain", string(d))
	if !offered {
		log.Warn("client rules refused: not offered")
		v.Error = p.T("cp.rules.off")
		return http.StatusForbidden
	}
	// The field is always in the form, empty to remove the rules; a form
	// without it, or with it twice, was not made by the page.
	texts := r.PostForm["rules"]
	if len(texts) != 1 {
		v.Error = p.T("error.bad_form")
		return http.StatusBadRequest
	}
	// Browsers send CRLF line ends; the rules are stored with LF.
	text := strings.ReplaceAll(texts[0], "\r\n", "\n")
	cur, err := ops.LoadClientRules(r.Context(), h.Core, h.ClientRules, p.id.User, d)
	if errors.Is(err, ops.ErrNoDomain) {
		log.Warn("client rules refused", "error", err.Error())
		return http.StatusNotFound
	}
	if errors.Is(err, ops.ErrClientRulesOff) {
		v.Error = p.T("cp.rules.off")
		return http.StatusForbidden
	}
	if err != nil {
		log.Error("client rules", "error", err.Error())
		v.Error = p.T("cp.error.internal")
		return http.StatusInternalServerError
	}
	version := "stale"
	if len(h.Secret) > 0 && hmac.Equal([]byte(r.PostForm.Get("version")), []byte(h.rulesVersion(p.id.User, d, cur.Version))) {
		version = cur.Version
	}
	res, err := ops.ChangeClientRules(r.Context(), h.Core, h.ClientRules, p.id.User, d, version, text, h.LockWait)
	var ue *userrules.Error
	switch {
	case err == nil:
		log.Info("client changed rules", "changed", res.Changed)
		if res.Changed {
			p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("cp.domain.applied")})
		} else {
			p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("cp.domain.unchanged")})
		}
		return http.StatusOK
	case errors.As(err, &ue):
		v.Rules = &rulesView{Text: text, Problem: ue.Error()}
		return http.StatusUnprocessableEntity
	case errors.Is(err, ops.ErrClientRulesOff):
		log.Warn("client rules refused", "error", err.Error())
		v.Error = p.T("cp.rules.off")
		return http.StatusForbidden
	}
	// The text stays on the form whatever went wrong.
	v.Rules = &rulesView{Text: text}
	if errors.Is(err, pipeline.ErrNotApplied) {
		log.Warn("client rules not applied", "error", err.Error())
		v.Error = p.T("cp.rules.not_applied")
		v.Reverted = res != nil && res.Reverted
		return http.StatusUnprocessableEntity
	}
	return h.changeOutcome(p, v, d, err, false, map[string]string{}, nil)
}
