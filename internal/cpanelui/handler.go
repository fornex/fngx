// SPDX-License-Identifier: GPL-3.0-or-later

// Package cpanelui serves the client's pages of the plugin in cPanel (U-8,
// U-9, U-10; docs/cpanel.md). The page in Jupiter passes each request,
// through cPanel's admin module mechanism, to "fngx cpanel serve" running
// as root for the cPanel account of the session (A-7, package
// cpanelui/plugin). The account sees and changes only its own domains and
// only the fields the administrator left to clients (package ops).
package cpanelui

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/i18n"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/product"
)

//go:embed templates/*.html
var templateFS embed.FS

var (
	// Script is the URL path of the page below the session token: the
	// live.cgi in the plugin's directory of the Jupiter theme
	// (https://api.docs.cpanel.net/guides/guide-to-cpanel-plugins).
	Script = "/frontend/jupiter/" + product.Name + "/index.live.cgi"
	// TitleHeader carries the page title to live.cgi, which gives it to
	// cPanel's header.
	TitleHeader = http.CanonicalHeaderKey("X-" + product.Name + "-Title")
)

// Handler serves the client's pages (U-8, U-9). One process serves one
// request for the account the admin module names; the account is the only
// value it trusts (A-7).
type Handler struct {
	Core ops.Core
	// Secret is the key of the form tokens; it is not the WHM pages' key.
	Secret []byte
	// LocaleDir holds the admin's language files; may be empty.
	LocaleDir string
	// LockWait is how long a change waits for another operation (A-6).
	LockWait time.Duration
	// Templates lists the application templates the server offers (T-4);
	// nil offers none but "none".
	Templates func() ([]model.TemplateName, error)
	// Acquire, when set, takes a place for a request of the account and
	// returns its release; false means too many requests run already.
	Acquire func(model.User) (release func(), ok bool)
	// AuditLog is the ModSecurity audit log (decision 44); empty shows
	// none.
	AuditLog string
	// ClientRules is the store of the clients' own rules (T-7); nil
	// offers no rules tab.
	ClientRules *clientrules.Store
	Log         *slog.Logger
}

func (h *Handler) logger() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.New(slog.DiscardHandler)
}

// page is the data of a rendered page.
type page struct {
	h     *Handler
	cat   *i18n.Catalog
	id    Identity
	Title string
	CSRF  string
	Flash []flash
	Data  any
}

type flash struct {
	Kind string // success, info, warning, danger
	Text string
}

// maxForm limits the size of a submitted form (MaxBody of the bridge).
const maxForm = MaxBody

// ServeRequest serves one request of account id.User.
func (h *Handler) ServeRequest(w http.ResponseWriter, r *http.Request, id Identity) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	cat, warns := i18n.Load(id.Lang, h.LocaleDir)
	for _, err := range warns {
		h.logger().Warn("language file", "error", err.Error())
	}
	p := &page{h: h, cat: cat, id: id, CSRF: csrfToken(h.Secret, string(id.User), id.Session)}
	if err := id.User.Validate(); err != nil {
		h.fail(w, http.StatusForbidden, p, err)
		return
	}
	if h.Acquire != nil {
		release, ok := h.Acquire(id.User)
		if !ok {
			h.logger().Warn("busy", "user", string(id.User))
			p.Title = p.T("error.title")
			h.fail(w, http.StatusServiceUnavailable, p, errors.New(p.T("cp.busy")))
			return
		}
		defer release()
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
		if err := r.ParseForm(); err != nil {
			h.fail(w, http.StatusBadRequest, p, errors.New(p.T("error.bad_form")))
			return
		}
		if err := p.checkPost(r); err != nil {
			h.fail(w, http.StatusForbidden, p, err)
			return
		}
	}
	switch r.URL.Query().Get("page") {
	case "", "domains":
		h.domainsPage(w, r, p)
	case "domain":
		h.domainPage(w, r, p)
	case "audit":
		h.auditPage(w, r, p)
	default:
		p.Title = p.T("error.title")
		h.fail(w, http.StatusNotFound, p, errors.New(p.T("cp.not_found")))
	}
}

// URL returns the URL of a page with its parameters, below the session
// token.
func (p *page) URL(name string, kv ...string) string {
	v := url.Values{}
	if name != "" {
		v.Set("page", name)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			v.Set(kv[i], kv[i+1])
		}
	}
	u := p.id.Session + Script
	if len(v) > 0 {
		u += "?" + v.Encode()
	}
	return u
}

func (p *page) T(key string, args ...any) string { return p.cat.T(key, args...) }

// Opt returns the text of key if it exists, else "".
func (p *page) Opt(key string) string {
	if p.cat.Has(key) {
		return p.cat.T(key)
	}
	return ""
}

func (p *page) Lang() string { return p.cat.Lang() }

// User is the account the page is for.
func (p *page) User() string { return string(p.id.User) }

// csrfToken is the form token of a cPanel session: an HMAC of the account
// and of cPanel's session token, so it is bound to one login and unknown
// to other sites. A prefix keeps it apart from the WHM pages' tokens.
func csrfToken(secret []byte, user, session string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("cpanel\x00"))
	m.Write([]byte(user))
	m.Write([]byte{0})
	m.Write([]byte(session))
	return hex.EncodeToString(m.Sum(nil))
}

// checkPost checks the form token of a request that changes something.
// The token protects the client from other sites; it is not what limits
// the client: whatever the client sends, the operations check the account
// and the access levels.
func (p *page) checkPost(r *http.Request) error {
	got := r.PostForm.Get("csrf")
	if len(p.h.Secret) == 0 || !hmac.Equal([]byte(got), []byte(p.CSRF)) {
		return errors.New(p.T("cp.error.csrf"))
	}
	return nil
}

var templates = template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html"))

// render writes the page made by the template name: a fragment that
// live.cgi puts between cPanel's header and footer.
func (h *Handler) render(w http.ResponseWriter, status int, name string, p *page) {
	var body bytes.Buffer
	if err := templates.ExecuteTemplate(&body, name, p); err != nil {
		h.logger().Error("template", "name", name, "error", err.Error())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(p.T("cp.error.internal")))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set(TitleHeader, p.Title)
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

// fail writes an error page.
func (h *Handler) fail(w http.ResponseWriter, status int, p *page, err error) {
	h.logger().Warn("request failed", "user", p.User(), "status", status, "error", err.Error())
	if p.Title == "" {
		p.Title = p.T("error.title")
	}
	p.Flash = append(p.Flash, flash{Kind: "danger", Text: err.Error()})
	h.render(w, status, "error", p)
}
