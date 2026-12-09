// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"bytes"
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/i18n"
	"github.com/fornex/fngx/internal/logs"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/product"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed assets
var assetFS embed.FS

// Environment variables of a request. cPanel sets REMOTE_USER and
// cp_security_token for every WHM CGI (docs/whm.md); the wrapper sets the
// others.
const (
	EnvUser    = "REMOTE_USER"
	EnvSession = "cp_security_token"
)

var (
	envPrefix = strings.ToUpper(product.Name) + "_"
	// EnvLang is the language of the WHM user, from the wrapper.
	EnvLang = envPrefix + "WHM_LANG"
	// EnvWrap says the wrapper puts the page into WHM's own header and
	// footer; without it the handler writes a whole HTML page.
	EnvWrap = envPrefix + "WHM_WRAP"
	// TitleHeader is the response header that carries the page title to
	// the wrapper, percent-encoded. A response without it is passed on as
	// it is.
	TitleHeader = http.CanonicalHeaderKey("X-" + product.Name + "-Title")
)

// Handler serves the WHM pages (U-1 to U-7). One CGI process serves one
// request.
type Handler struct {
	Core ops.Core
	Jobs ops.Jobs
	ACL  ACL
	// Services controls nginx and PHP-FPM (U-6).
	Services Services
	// Templates lists the application templates a domain may select
	// (T-2, T-4); nil offers only "none" and the current value.
	Templates func() ([]model.TemplateName, error)
	// Logs are the locations of the logs (U-7).
	Logs logs.Paths
	// Rules is the store of the admin's rules of each domain (T-6, U-5);
	// nil hides them.
	Rules *adminrules.Store
	// ModSec tells about the ModSecurity module and rule set (S-1); nil
	// hides the rule set and the audit log.
	ModSec ModSecInfo
	// Secret is the key of the form tokens (LoadSecret).
	Secret []byte
	// Script is the URL path of the CGI below the session token,
	// "/cgi/fngx/index.cgi".
	Script string
	// LocaleDir holds the admin's language files; may be empty.
	LocaleDir string
	// StartJob starts the process that runs a job (ops.Jobs.Run).
	StartJob func(id string) error
	// LockWait is how long a domain change waits for another operation
	// to finish (A-6).
	LockWait time.Duration
	// Getenv reads the request's environment; nil means os.Getenv.
	Getenv func(string) string
	Log    *slog.Logger
}

// identity is who sent the request.
type identity struct {
	User    string
	Session string // "/cpsessNNNNNNNNNN"
}

func (h *Handler) getenv(k string) string {
	if h.Getenv != nil {
		return h.Getenv(k)
	}
	return os.Getenv(k)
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
	id    identity
	Title string
	// Nav is the page the navigation marks as current.
	Nav   string
	CSRF  string
	Flash []flash
	Data  any
}

type flash struct {
	Kind string // success, info, warning, danger
	Text string
}

// ServeHTTP checks the user and dispatches by the "page" parameter.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	cat, warns := i18n.Load(h.getenv(EnvLang), h.LocaleDir)
	for _, err := range warns {
		h.logger().Warn("language file", "error", err.Error())
	}
	q := r.URL.Query()
	if q.Get("page") == "asset" {
		// Assets carry no data; they still need a logged-in WHM user,
		// which cPanel checks before running the CGI.
		h.asset(w, q.Get("name"))
		return
	}
	id := identity{User: h.getenv(EnvUser), Session: h.getenv(EnvSession)}
	ok, err := h.ACL.Allowed(id.User)
	if err != nil {
		h.logger().Error("acl", "error", err.Error())
	}
	if !ok {
		http.Error(w, cat.T("error.forbidden"), http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
		if err := r.ParseForm(); err != nil {
			http.Error(w, cat.T("error.bad_form"), http.StatusBadRequest)
			return
		}
	}
	p := &page{h: h, cat: cat, id: id, CSRF: csrfToken(h.Secret, id.User, id.Session)}
	switch q.Get("page") {
	case "", "server":
		h.serverPage(w, r, p)
	case "firewall":
		h.firewallPage(w, r, p)
	case "deny":
		h.denyPage(w, r, p)
	case "domains":
		h.domainsPage(w, r, p)
	case "domain":
		h.domainPage(w, r, p)
	case "job":
		h.jobPage(w, r, p)
	case "services":
		h.servicesPage(w, r, p)
	case "logs":
		h.logsPage(w, r, p)
	case "templates":
		h.templatesPage(w, r, p)
	case "modsecurity":
		h.modsecPage(w, r, p)
	case "audit":
		h.auditPage(w, r, p)
	default:
		http.NotFound(w, r)
	}
}

// maxForm limits the size of a submitted form: the four parts of the
// admin's rules (adminrules.MaxSize each, percent-encoded) fit.
const maxForm = 4 << 20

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
	u := p.id.Session + p.h.Script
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

// Build names the program's build, so a browser fetches the assets again
// after an upgrade.
func (p *page) Build() string { return product.Version + "-" + product.Commit }

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"join": strings.Join,
	"seq": func(n int) []int {
		out := make([]int, n)
		for i := range out {
			out[i] = i + 1
		}
		return out
	},
	"add": func(a, b int) int { return a + b },
	"contains": func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	},
	"first": func(list []string) string {
		if len(list) == 0 {
			return ""
		}
		return list[0]
	},
	"lines": func(list []string) string { return strings.Join(list, "\n") },
	"args":  func(p *page, r fieldRow) fieldArgs { return fieldArgs{P: p, R: r} },
	"sargs": func(p *page, s *ops.Summary) summaryArgs { return summaryArgs{P: p, S: s} },
	"iargs": func(p *page, l []errorLink) invalidArgs { return invalidArgs{P: p, L: l} },
	"time": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
}).ParseFS(templateFS, "templates/*.html"))

// fieldArgs and summaryArgs are the data of the "field" and "summary"
// templates.
type (
	fieldArgs struct {
		P *page
		R fieldRow
	}
	summaryArgs struct {
		P *page
		S *ops.Summary
	}
	invalidArgs struct {
		P *page
		L []errorLink
	}
)

// render writes the page made by the template name. With the wrapper the
// body is a fragment and the title goes in TitleHeader.
func (h *Handler) render(w http.ResponseWriter, status int, name string, p *page) {
	var body bytes.Buffer
	if err := templates.ExecuteTemplate(&body, name, p); err != nil {
		h.logger().Error("template", "name", name, "error", err.Error())
		http.Error(w, p.T("error.internal"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if h.getenv(EnvWrap) != "" {
		w.Header().Set(TitleHeader, url.PathEscape(p.Title))
		w.WriteHeader(status)
		_, _ = w.Write(body.Bytes())
		return
	}
	var full bytes.Buffer
	if err := templates.ExecuteTemplate(&full, "standalone", struct {
		*page
		Body template.HTML
	}{p, template.HTML(body.String())}); err != nil { //nolint:gosec // body is the output of html/template
		http.Error(w, p.T("error.internal"), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(full.Bytes())
}

// fail writes an error page.
func (h *Handler) fail(w http.ResponseWriter, status int, p *page, err error) {
	h.logger().Warn("request failed", "user", p.id.User, "status", status, "error", err.Error())
	p.Title = p.T("error.title")
	p.Flash = append(p.Flash, flash{Kind: "danger", Text: err.Error()})
	h.render(w, status, "error", p)
}

func (h *Handler) asset(w http.ResponseWriter, name string) {
	types := map[string]string{"app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8"}
	ct, ok := types[name]
	if !ok {
		http.NotFound(w, nil)
		return
	}
	data, err := fs.ReadFile(assetFS, "assets/"+name)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	_, _ = w.Write(data) //nolint:gosec // G705: an embedded file of the program, not request data
}
