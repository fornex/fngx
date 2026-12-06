// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/cpanelui/plugin"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/pipeline/fixture"
)

const session = "/cpsess0123456789"

const fixtureJSON = `{
  "accounts": [
    {"user": "alice", "domains": [
      {"name": "alice.example", "kind": "main", "aliases": ["www.alice.example", "parked.example", "www.parked.example"]},
      {"name": "blog.alice.example", "kind": "sub"},
      {"name": "new.alice.example", "kind": "sub"}
    ]},
    {"user": "bob", "suspended": true, "domains": [{"name": "bob.example", "kind": "main"}]},
    {"user": "carol", "domains": [{"name": "carol.example", "kind": "main"}]}
  ]
}`

// fakeCore is an ops.Core on a settings directory and a fixture; its
// rebuild applies unless fail is set, and undoes a failed change.
type fakeCore struct {
	st      *store.Store
	fixture string
	fail    error
	changes int
}

func (c *fakeCore) Store() (*store.Store, error) { return c.st, nil }

func (c *fakeCore) Source() (pipeline.Source, func(), error) {
	src, err := fixture.Load(c.fixture)
	return src, func() {}, err
}

func (c *fakeCore) PHPVersions(context.Context) ([]model.PHPVersion, error) {
	return []model.PHPVersion{"ea-php82", "ea-php83"}, nil
}

func (c *fakeCore) Change(_ context.Context, t pipeline.Target, change pipeline.ChangeFunc) (*pipeline.ChangeResult, error) {
	c.changes++
	res := &pipeline.ChangeResult{}
	undo, err := change(c.st)
	if err != nil {
		return res, err
	}
	res.Changed = undo != nil
	res.Rebuild = &pipeline.Report{ID: "20261205-120000-abcd", Applied: c.fail == nil, Reloaded: c.fail == nil, Tests: 1}
	for _, d := range t.Domains {
		r := pipeline.DomainResult{Domain: d, Outcome: pipeline.OutcomeApplied}
		if c.fail != nil {
			r.Outcome, r.Stage, r.Error = pipeline.OutcomeFailed, pipeline.StageNginx, c.fail.Error()
		}
		res.Rebuild.Domains = append(res.Rebuild.Domains, r)
	}
	if c.fail != nil {
		if res.Changed {
			_ = undo(c.st)
			res.Reverted = true
		}
		return res, fmt.Errorf("%w: %w", pipeline.ErrNotApplied, c.fail)
	}
	return res, nil
}

type rig struct {
	t    *testing.T
	core *fakeCore
	h    *Handler
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	fx := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(fx, []byte(fixtureJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy, nginx := model.ModeProxy, model.ModeNginx
	for d, m := range map[model.Domain]*model.Mode{"alice.example": &proxy, "blog.alice.example": &nginx, "bob.example": &proxy, "carol.example": &nginx} {
		if err := st.SaveDomain(d, model.Settings{Mode: m}); err != nil {
			t.Fatal(err)
		}
	}
	r := &rig{t: t, core: &fakeCore{st: st, fixture: fx}}
	r.h = &Handler{Core: r.core, Secret: bytes.Repeat([]byte{7}, 32), LockWait: time.Second}
	return r
}

// encode makes the wire form of a request.
func encode(t *testing.T, req any) string {
	t.Helper()
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(data)
}

// serve sends req for user through the bridge and decodes the response.
func (r *rig) serve(user model.User, req Request) *Response {
	r.t.Helper()
	var out bytes.Buffer
	if err := Serve(r.h, user, strings.NewReader(encode(r.t, req)+"\n"), &out); err != nil {
		r.t.Fatal(err)
	}
	return decodeResponse(r.t, out.Bytes())
}

func decodeResponse(t *testing.T, out []byte) *Response {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("response not base64: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(data, &resp); err != nil {
		t.Fatal(err)
	}
	return &resp
}

func get(query string) Request {
	return Request{Method: http.MethodGet, Query: query, Session: session, Lang: "en"}
}

// post sends a form of alice's to the domain list with her form token
// unless it has one.
func (r *rig) post(form url.Values) *Response {
	r.t.Helper()
	if form.Get("csrf") == "" {
		form.Set("csrf", csrfToken(r.h.Secret, "alice", session))
	}
	return r.serve("alice", Request{Method: http.MethodPost, Query: "page=domains", Body: form.Encode(), Session: session, Lang: "en"})
}

// A request that does not have the expected shape gets 400 and reaches
// no page (N-6).
func TestReadRequestShape(t *testing.T) {
	good := Request{Method: "GET", Session: session}
	big := strings.Repeat("a", MaxBody+1)
	for name, in := range map[string]string{
		"empty":           "",
		"not base64":      "!!!",
		"base64 url form": "e30-_w==",
		"no padding":      strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(`{"method":"GET"}`)), "="),
		"not JSON":        base64.StdEncoding.EncodeToString([]byte("hello")),
		"unknown field":   encode(t, map[string]string{"method": "GET", "session": session, "user": "root"}),
		"two values":      base64.StdEncoding.EncodeToString([]byte(`{"method":"GET","session":"/cpsess1"} {}`)),
		"wrong type":      encode(t, map[string]any{"method": "GET", "session": session, "query": 1}),
		"method":          encode(t, Request{Method: "DELETE", Session: session}),
		"lower method":    encode(t, Request{Method: "get", Session: session}),
		"no session":      encode(t, Request{Method: "GET"}),
		"session path":    encode(t, Request{Method: "GET", Session: "/cpsess1/../../x"}),
		"session text":    encode(t, Request{Method: "GET", Session: "/cpsessabc"}),
		"language":        encode(t, Request{Method: "GET", Session: session, Lang: "../ru"}),
		"get with form":   encode(t, Request{Method: "GET", Session: session, Body: "a=b"}),
		"bad query":       encode(t, Request{Method: "GET", Session: session, Query: "a=%zz"}),
		"long query":      encode(t, Request{Method: "GET", Session: session, Query: strings.Repeat("a", maxQuery+1)}),
		"large form":      encode(t, Request{Method: "POST", Session: session, Body: big}),
		"too large":       strings.Repeat("A", plugin.MaxRequest+4),
	} {
		_, err := ReadRequest(strings.NewReader(in))
		if !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: %v, want ErrBadRequest", name, err)
		}
	}
	req, err := ReadRequest(strings.NewReader(encode(t, good) + "\n"))
	if err != nil || req.Method != "GET" {
		t.Fatalf("good request: %+v, %v", req, err)
	}
}

// The bridge answers a request of the wrong shape with 400 and does not
// fail; it refuses an invalid account outright.
func TestServeBadRequest(t *testing.T) {
	r := newRig(t)
	var out bytes.Buffer
	if err := Serve(r.h, "alice", strings.NewReader("%%%"), &out); err != nil {
		t.Fatal(err)
	}
	if resp := decodeResponse(t, out.Bytes()); resp.Status != http.StatusBadRequest {
		t.Errorf("status = %d", resp.Status)
	}
	for _, u := range []model.User{"", "root/../bob", "-settings", "Alice"} {
		if err := Serve(r.h, u, strings.NewReader(encode(t, get(""))), &out); err == nil {
			t.Errorf("account %q accepted", u)
		}
	}
}

// U-8, A-7: the domain list shows the account's own domains and nothing
// of other accounts.
func TestDomainsPage(t *testing.T) {
	r := newRig(t)
	resp := r.serve("alice", get(""))
	if resp.Status != http.StatusOK || !strings.Contains(resp.Type, "text/html") {
		t.Fatalf("status %d, type %q: %s", resp.Status, resp.Type, resp.Body)
	}
	if resp.Title != "nginx: your domains" {
		t.Errorf("title = %q", resp.Title)
	}
	// cPanel's header shows the title; the page does not repeat it.
	if strings.Contains(resp.Body, "<h1") {
		t.Errorf("page repeats the title: %s", resp.Body)
	}
	for _, s := range []string{"alice.example", "blog.alice.example", "parked.example", "proxy", "nginx (standalone)", "not set up yet"} {
		if !strings.Contains(resp.Body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
	for _, s := range []string{"bob.example", "carol.example"} {
		if strings.Contains(resp.Body, s) {
			t.Errorf("alice's page shows %q", s)
		}
	}
	// Russian (U-13, decision 59).
	req := get("page=domains")
	req.Lang = "ru"
	if resp := r.serve("alice", req); resp.Title != "nginx: ваши домены" {
		t.Errorf("ru title = %q", resp.Title)
	}
	// An account that cPanel does not know sees an error, not a list.
	if resp := r.serve("nobody", get("")); resp.Status != http.StatusInternalServerError || strings.Contains(resp.Body, "alice.example") {
		t.Errorf("unknown account: %d", resp.Status)
	}
	if resp := r.serve("alice", get("page=server")); resp.Status != http.StatusNotFound {
		t.Errorf("unknown page: %d", resp.Status)
	}
}

// A POST without the form token of the session is refused before any
// page runs; the token of another account or session does not do.
func TestPostToken(t *testing.T) {
	r := newRig(t)
	for name, token := range map[string]string{
		"none":          "-",
		"other account": csrfToken(r.h.Secret, "bob", session),
		"other session": csrfToken(r.h.Secret, "alice", "/cpsess999"),
		"other key":     csrfToken([]byte("x"), "alice", session),
		"WHM token":     whmToken(r.h.Secret, "alice", session),
	} {
		form := url.Values{"csrf": {token}}
		if resp := r.post(form); resp.Status != http.StatusForbidden {
			t.Errorf("%s: status %d", name, resp.Status)
		}
	}
	if resp := r.post(url.Values{}); resp.Status != http.StatusOK {
		t.Errorf("right token: %d", resp.Status)
	}
	if r.core.changes != 0 {
		t.Errorf("changes = %d", r.core.changes)
	}
	// Without a key no token is valid.
	r.h.Secret = nil
	if resp := r.post(url.Values{"csrf": {csrfToken(nil, "alice", session)}}); resp.Status != http.StatusForbidden {
		t.Errorf("no key: %d", resp.Status)
	}
}

// The response keeps every byte of a Russian page through base64.
func TestResponseRoundTrip(t *testing.T) {
	var out bytes.Buffer
	in := &Response{Status: 200, Title: "Домены", Body: "<p>Привет, \"мир\" & <b>x</b></p>\x00"}
	if err := WriteResponse(&out, in); err != nil {
		t.Fatal(err)
	}
	got := decodeResponse(t, out.Bytes())
	if *got != *in {
		t.Errorf("got %+v", got)
	}
	if err := WriteResponse(&out, &Response{Body: strings.Repeat("x", plugin.MaxResponse)}); err == nil {
		t.Error("oversized response written")
	}
}

// whmToken is a form token as the WHM pages make it (package whm): with
// the same key it must not pass here.
func whmToken(secret []byte, user, session string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(user))
	m.Write([]byte{0})
	m.Write([]byte(session))
	return hex.EncodeToString(m.Sum(nil))
}

// A page answers only with what live.cgi expects; anything else becomes an
// internal error and is not passed on.
func TestCheckResponse(t *testing.T) {
	html := "text/html; charset=utf-8"
	loc := session + Script
	good := []Response{
		{Status: 200, Type: html, Title: "Домены"},
		{Status: 303, Type: html, Location: loc},
		{Status: 303, Type: html, Location: loc + "?page=domain&domain=alice.example"},
	}
	for _, r := range good {
		if err := checkResponse(&r, session); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	bad := []Response{
		{Status: 302, Type: html, Location: loc},
		{Status: 999, Type: html},
		{Status: 200, Type: "text/html"},
		{Status: 200, Type: "application/javascript; charset=utf-8"},
		{Status: 200, Type: html, Title: "a\r\nSet-Cookie: x=y"},
		{Status: 200, Type: html, Title: strings.Repeat("a", 513)},
		{Status: 200, Type: html, Location: loc},
		{Status: 303, Type: html},
		{Status: 303, Type: html, Location: "https://evil.example/"},
		{Status: 303, Type: html, Location: "//evil.example" + loc},
		{Status: 303, Type: html, Location: "/cpsess1" + Script},
		{Status: 303, Type: html, Location: loc + "\r\nX: y"},
		{Status: 303, Type: html, Location: loc + " x"},
		{Status: 303, Type: html, Location: loc + "/../../x"},
	}
	for _, r := range bad {
		if err := checkResponse(&r, session); err == nil {
			t.Errorf("%+v accepted", r)
		}
	}
}

// A page of markup up to the recorder's limit fits the response.
func TestResponseOfLargestPage(t *testing.T) {
	var out bytes.Buffer
	body := strings.Repeat("<a href=\"x\">&amp;</a>", maxPage/22)
	if err := WriteResponse(&out, &Response{Status: 200, Type: "text/html; charset=utf-8", Body: body}); err != nil {
		t.Fatal(err)
	}
	if got := decodeResponse(t, out.Bytes()); got.Body != body {
		t.Error("body changed")
	}
}

// A request that finds no free place is answered "busy" and reaches no
// page; a request that gets one releases it.
func TestBusy(t *testing.T) {
	r := newRig(t)
	free, released := false, 0
	r.h.Acquire = func(model.User) (func(), bool) {
		if !free {
			return nil, false
		}
		return func() { released++ }, true
	}
	resp := r.post(url.Values{})
	if resp.Status != http.StatusServiceUnavailable || strings.Contains(resp.Body, "alice.example") {
		t.Errorf("busy: %d", resp.Status)
	}
	free = true
	if resp := r.serve("alice", get("")); resp.Status != http.StatusOK || released != 1 {
		t.Errorf("free: %d, released %d", resp.Status, released)
	}
}

// setServer saves a server layer made of edits.
func (r *rig) setServer(edits ...ops.Edit) {
	r.t.Helper()
	srv, err := ops.EditServer(model.Server{}, edits)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.core.st.SaveServer(srv); err != nil {
		r.t.Fatal(err)
	}
}

// postDomain sends the form of the general tab of the domain page as alice, with
// the version of the domain's settings now.
func (r *rig) postDomain(d model.Domain, form url.Values) *Response {
	r.t.Helper()
	if layer, err := r.core.st.LoadDomain(d); err == nil && form.Get("version") == "" {
		form.Set("version", formVersion(r.h.Secret, "alice", d, ops.Version(layer)))
	}
	if form.Get("csrf") == "" {
		form.Set("csrf", csrfToken(r.h.Secret, "alice", session))
	}
	q := url.Values{"page": {"domain"}, "name": {string(d)}, "tab": {"general"}}
	return r.serve("alice", Request{Method: http.MethodPost, Query: q.Encode(), Body: form.Encode(), Session: session, Lang: "en"})
}

func modeOf(t *testing.T, st *store.Store, d model.Domain) model.Mode {
	t.Helper()
	layer, err := st.LoadDomain(d)
	if err != nil || layer.Mode == nil {
		t.Fatalf("%s: %v", d, err)
	}
	return *layer.Mode
}

// U-8: the domain page shows the account's own domain with the fields
// the client may change and the choices the server offers.
func TestDomainPageShow(t *testing.T) {
	r := newRig(t)
	r.h.Templates = func() ([]model.TemplateName, error) { return []model.TemplateName{"wordpress"}, nil }
	resp := r.serve("alice", get("page=domain&name=alice.example"))
	if resp.Status != http.StatusOK || resp.Title != "nginx: alice.example" {
		t.Fatalf("status %d, title %q: %s", resp.Status, resp.Title, resp.Body)
	}
	for _, s := range []string{`name="mode"`, `value="ea-php83"`, `value="wordpress"`, `name="version"`, `name="csrf"`, "parked.example", "tab=firewall", "tab=modules"} {
		if !strings.Contains(resp.Body, s) {
			t.Errorf("page lacks %s", s)
		}
	}
	// Fields of the admin by default (U-2) are not shown.
	for _, s := range []string{`name="proxy_read_timeout"`, `name="cache_valid"`, `name="state_blocked"`, `name="access.`} {
		if strings.Contains(resp.Body, s) {
			t.Errorf("page shows %s", s)
		}
	}
	if resp := r.serve("alice", get("page=domain&name=alice.example&tab=modules")); resp.Status != http.StatusOK || !strings.Contains(resp.Body, `name="hotlink"`) || strings.Contains(resp.Body, `name="mode"`) {
		t.Errorf("modules tab: %d", resp.Status)
	}
}

// A-7: another account's domain, a missing one, an alias and names that
// are not domains all get the same "not found", with nothing of the
// domain on the page.
func TestDomainPageOtherAccount(t *testing.T) {
	r := newRig(t)
	for _, name := range []string{"carol.example", "bob.example", "missing.example", "parked.example", "www.alice.example", "new.alice.example", "CAROL.EXAMPLE", "../carol.example", "", "a%00b"} {
		resp := r.serve("alice", get("page=domain&name="+url.QueryEscape(name)))
		if resp.Status != http.StatusNotFound || strings.Contains(resp.Body, `name="mode"`) || !strings.Contains(resp.Body, "no such domain") {
			t.Errorf("%q: %d %s", name, resp.Status, resp.Body)
		}
	}
	if resp := r.serve("alice", get("page=domain&name=alice.example&tab=server")); resp.Status != http.StatusNotFound {
		t.Errorf("unknown tab: %d", resp.Status)
	}
	// A change of another account's domain is refused before anything
	// runs.
	resp := r.postDomain("carol.example", url.Values{"mode": {"proxy"}})
	if resp.Status != http.StatusNotFound || modeOf(t, r.core.st, "carol.example") != model.ModeNginx || r.core.changes != 0 {
		t.Errorf("carol's domain: %d, changes %d", resp.Status, r.core.changes)
	}
}

// U-8: a change of an own domain is applied; a stale form, a forged
// token and a failed rebuild change nothing, and the client does not see
// the server's error.
func TestDomainPageChange(t *testing.T) {
	r := newRig(t)
	resp := r.postDomain("alice.example", url.Values{"mode": {"nginx"}, "php_version": {"ea-php83"}})
	if resp.Status != http.StatusOK || !strings.Contains(resp.Body, "Saved and applied.") || modeOf(t, r.core.st, "alice.example") != model.ModeNginx {
		t.Fatalf("change: %d %s", resp.Status, resp.Body)
	}
	resp = r.postDomain("alice.example", url.Values{"mode": {"proxy"}, "version": {"stale"}})
	if resp.Status != http.StatusConflict || modeOf(t, r.core.st, "alice.example") != model.ModeNginx {
		t.Errorf("stale form: %d", resp.Status)
	}
	// A PHP version the server does not offer.
	resp = r.postDomain("alice.example", url.Values{"mode": {"nginx"}, "php_version": {"ea-php99"}})
	if resp.Status != http.StatusUnprocessableEntity {
		t.Errorf("php not offered: %d", resp.Status)
	}
	r.core.fail = errors.New("nginx: [emerg] in /etc/nginx/secret/path.conf:1")
	resp = r.postDomain("alice.example", url.Values{"mode": {"proxy"}})
	if resp.Status != http.StatusUnprocessableEntity || strings.Contains(resp.Body, "/etc/nginx") || !strings.Contains(resp.Body, "could not be applied") || modeOf(t, r.core.st, "alice.example") != model.ModeNginx {
		t.Errorf("failed rebuild: %d %s", resp.Status, resp.Body)
	}
}

// U-1, decision 73: a field the admin locks is not shown, and a form that
// sends it anyway does not change it.
func TestDomainPageLocked(t *testing.T) {
	r := newRig(t)
	r.setServer(ops.Edit{Key: "access.mode", Value: json.RawMessage(`"locked"`)})
	resp := r.serve("alice", get("page=domain&name=alice.example"))
	if resp.Status != http.StatusOK || strings.Contains(resp.Body, `name="mode"`) {
		t.Errorf("locked mode shown: %d", resp.Status)
	}
	r.postDomain("alice.example", url.Values{"mode": {"nginx"}})
	if modeOf(t, r.core.st, "alice.example") != model.ModeProxy {
		t.Error("locked mode changed")
	}
}

// The form's version does not reveal the hash of the whole layer, which
// covers the admin's fields; a version of another domain or account is
// stale.
func TestDomainPageVersion(t *testing.T) {
	r := newRig(t)
	layer, _ := r.core.st.LoadDomain("alice.example")
	resp := r.serve("alice", get("page=domain&name=alice.example"))
	if strings.Contains(resp.Body, ops.Version(layer)) || !strings.Contains(resp.Body, formVersion(r.h.Secret, "alice", "alice.example", ops.Version(layer))) {
		t.Error("form version is the plain layer hash")
	}
	for _, v := range []string{ops.Version(layer), formVersion(r.h.Secret, "alice", "blog.alice.example", ops.Version(layer)), formVersion(r.h.Secret, "bob", "alice.example", ops.Version(layer))} {
		resp := r.postDomain("alice.example", url.Values{"mode": {"nginx"}, "version": {v}})
		if resp.Status != http.StatusConflict || modeOf(t, r.core.st, "alice.example") != model.ModeProxy {
			t.Errorf("version %s: %d", v, resp.Status)
		}
	}
}

// A form of the domain page without the session's token changes nothing.
func TestDomainPageToken(t *testing.T) {
	r := newRig(t)
	for _, tok := range []string{"-", csrfToken(r.h.Secret, "bob", session), whmToken(r.h.Secret, "alice", session)} {
		resp := r.postDomain("alice.example", url.Values{"mode": {"nginx"}, "csrf": {tok}})
		if resp.Status != http.StatusForbidden || modeOf(t, r.core.st, "alice.example") != model.ModeProxy || r.core.changes != 0 {
			t.Errorf("token %s: %d", tok, resp.Status)
		}
	}
}

// Fields of another tab and fields of the admin sent with a form are
// ignored; values come back escaped when the form is shown again.
func TestDomainPageForgedForm(t *testing.T) {
	r := newRig(t)
	resp := r.postDomain("alice.example", url.Values{"mode": {"nginx"}, "hotlink": {"on"}, "proxy_read_timeout": {"5"}, "access.mode": {"locked"}})
	if resp.Status != http.StatusOK {
		t.Fatalf("change: %d %s", resp.Status, resp.Body)
	}
	layer, _ := r.core.st.LoadDomain("alice.example")
	if layer.Hotlink != nil || layer.ProxyReadTimeout != nil || *layer.Mode != model.ModeNginx {
		t.Errorf("layer: %+v", layer)
	}
	srv, _ := r.core.st.LoadServer()
	if srv.AccessFor(model.FieldMode) != model.AccessClient {
		t.Error("server layer changed")
	}
	resp = r.postDomain("alice.example", url.Values{"mode": {"<script>x</script>"}})
	if resp.Status != http.StatusUnprocessableEntity || strings.Contains(resp.Body, "<script>x") {
		t.Errorf("escaped: %d", resp.Status)
	}
}

// postTab sends the form of a tab of alice.example as alice.
func (r *rig) postTab(tab string, form url.Values) *Response {
	r.t.Helper()
	return r.postTabOf("alice.example", tab, form)
}

// postTabOf sends the form of a tab of the domain as alice, with the
// version of the domain's settings now.
func (r *rig) postTabOf(d model.Domain, tab string, form url.Values) *Response {
	r.t.Helper()
	layer, _ := r.core.st.LoadDomain(d)
	form.Set("version", formVersion(r.h.Secret, "alice", d, ops.Version(layer)))
	form.Set("csrf", csrfToken(r.h.Secret, "alice", session))
	q := url.Values{"page": {"domain"}, "name": {string(d)}, "tab": {tab}}
	return r.serve("alice", Request{Method: http.MethodPost, Query: q.Encode(), Body: form.Encode(), Session: session, Lang: "en"})
}

// U-9, decision 42: the ModSecurity tab is offered only while the server
// allows ModSecurity.
func TestDomainPageModSec(t *testing.T) {
	r := newRig(t)
	if resp := r.serve("alice", get("page=domain&name=alice.example")); strings.Contains(resp.Body, "tab=modsecurity") {
		t.Error("modsecurity tab offered without the server's permission")
	}
	if resp := r.serve("alice", get("page=domain&name=alice.example&tab=modsecurity")); strings.Contains(resp.Body, `name="modsecurity"`) {
		t.Error("modsecurity field shown without the server's permission")
	}
	r.setServer(ops.Edit{Key: "modsecurity.enabled", Value: json.RawMessage("true")})
	resp := r.serve("alice", get("page=domain&name=alice.example&tab=modsecurity"))
	if !strings.Contains(resp.Body, `name="modsecurity"`) || !strings.Contains(resp.Body, `name="modsecurity_disabled_rules"`) || strings.Contains(resp.Body, `name="modsecurity_engine"`) {
		t.Errorf("modsecurity tab: %s", resp.Body)
	}
	resp = r.postTab("modsecurity", url.Values{"modsecurity": {"on"}, "modsecurity_disabled_rules.custom": {"on"}, "modsecurity_disabled_rules": {"942100"}})
	layer, _ := r.core.st.LoadDomain("alice.example")
	if resp.Status != http.StatusOK || layer.ModSec == nil || !*layer.ModSec || layer.ModSecRemovedRules == nil {
		t.Errorf("modsecurity change: %d %+v", resp.Status, layer)
	}
	// A protected rule or a range cannot be removed (decision 43); the
	// form says which field, and nothing changes.
	for _, id := range []string{"949110", "942100-942199", "1000"} {
		resp := r.postTab("modsecurity", url.Values{"modsecurity": {"on"}, "modsecurity_disabled_rules.custom": {"on"}, "modsecurity_disabled_rules": {"942100\n" + id}})
		after, _ := r.core.st.LoadDomain("alice.example")
		if resp.Status != http.StatusUnprocessableEntity || !strings.Contains(resp.Body, `id="e-modsecurity_disabled_rules"`) || ops.Version(after) != ops.Version(layer) {
			t.Errorf("protected rule %s: %d %v", id, resp.Status, after.ModSecRemovedRules)
		}
	}
	// Another account's domain gets "not found" on this tab too.
	resp = r.postTabOf("carol.example", "modsecurity", url.Values{"modsecurity": {"on"}})
	if carol, _ := r.core.st.LoadDomain("carol.example"); resp.Status != http.StatusNotFound || carol.ModSec != nil {
		t.Errorf("carol's domain: %d %+v", resp.Status, carol)
	}
	// Once the server no longer allows ModSecurity, a forged form changes
	// nothing.
	r.setServer()
	before, _ := r.core.st.LoadDomain("alice.example")
	r.postTab("modsecurity", url.Values{"modsecurity": {"off"}, "modsecurity_disabled_rules.custom": {"on"}, "modsecurity_disabled_rules": {"942101"}})
	if after, _ := r.core.st.LoadDomain("alice.example"); ops.Version(after) != ops.Version(before) {
		t.Errorf("forged modsecurity form changed the layer: %+v", after)
	}
}

// U-9, decision 71: the php.ini table shows the directives the server
// allows; values are set, inherited when empty, and refused when invalid.
func TestDomainPagePHP(t *testing.T) {
	r := newRig(t)
	r.setServer(ops.Edit{Key: "php.client_ini", Value: json.RawMessage(`["memory_limit","upload_max_filesize"]`)})
	resp := r.serve("alice", get("page=domain&name=alice.example&tab=php"))
	if resp.Status != http.StatusOK || !strings.Contains(resp.Body, `name="ini.memory_limit"`) || strings.Contains(resp.Body, `name="ini.max_execution_time"`) || !strings.Contains(resp.Body, "tab=php") {
		t.Fatalf("php tab: %d %s", resp.Status, resp.Body)
	}
	resp = r.postTab("php", url.Values{"ini.memory_limit": {"256M"}, "ini.disable_functions": {"exec"}})
	layer, _ := r.core.st.LoadDomain("alice.example")
	if resp.Status != http.StatusOK || layer.INI == nil || len(*layer.INI) != 1 || (*layer.INI)[0] != "memory_limit=256M" {
		t.Fatalf("php change: %d %+v", resp.Status, layer.INI)
	}
	if !strings.Contains(resp.Body, `value="256M"`) {
		t.Error("saved value not shown")
	}
	resp = r.postTab("php", url.Values{"ini.memory_limit": {`1"; x`}})
	if resp.Status != http.StatusUnprocessableEntity || !strings.Contains(resp.Body, `id="e-ini.memory_limit"`) {
		t.Errorf("invalid value: %d", resp.Status)
	}
	if resp := r.postTab("php", url.Values{}); resp.Status != http.StatusOK {
		t.Errorf("clear: %d", resp.Status)
	}
	if layer, _ := r.core.st.LoadDomain("alice.example"); layer.INI != nil {
		t.Errorf("list not unset: %v", *layer.INI)
	}
	// Forged keys: the raw lists and a directive off the table change
	// nothing; odd and oversized values are refused.
	r.postTab("php", url.Values{"php_ini": {"disable_functions=x"}, "php_admin_ini": {"memory_limit=9G"}, "ini.disable_functions": {"x"}})
	if layer, _ := r.core.st.LoadDomain("alice.example"); layer.INI != nil || layer.AdminINI != nil {
		t.Errorf("forged keys: %v %v", layer.INI, layer.AdminINI)
	}
	for _, v := range []string{strings.Repeat("9", 1025), "1\r2", "1\t2", "1\x002", "1Г"} {
		if resp := r.postTab("php", url.Values{"ini.memory_limit": {v}}); resp.Status != http.StatusUnprocessableEntity {
			t.Errorf("value %q: %d", v, resp.Status)
		}
	}
	if layer, _ := r.core.st.LoadDomain("alice.example"); layer.INI != nil {
		t.Errorf("odd value stored: %v", *layer.INI)
	}
	// Another account's domain gets "not found".
	resp = r.postTabOf("carol.example", "php", url.Values{"ini.memory_limit": {"1G"}})
	if carol, _ := r.core.st.LoadDomain("carol.example"); resp.Status != http.StatusNotFound || carol.INI != nil {
		t.Errorf("carol's domain: %d %v", resp.Status, carol.INI)
	}
	// An entry off the client's list stays when the client saves.
	layer, _ = r.core.st.LoadDomain("alice.example")
	layer.INI = &[]model.INIEntry{"memory_limit=1G", "opcache.enable=0"}
	if err := r.core.st.SaveDomain("alice.example", layer); err != nil {
		t.Fatal(err)
	}
	if resp := r.postTab("php", url.Values{}); resp.Status != http.StatusOK {
		t.Errorf("save: %d %s", resp.Status, resp.Body)
	}
	if layer, _ := r.core.st.LoadDomain("alice.example"); layer.INI == nil || len(*layer.INI) != 1 || (*layer.INI)[0] != "opcache.enable=0" {
		t.Errorf("hidden entry: %v", layer.INI)
	}
	// With php_ini locked the tab is not offered and its form changes
	// nothing.
	r.setServer(ops.Edit{Key: "access.php_ini", Value: json.RawMessage(`"locked"`)})
	if resp := r.serve("alice", get("page=domain&name=alice.example")); strings.Contains(resp.Body, "tab=php") {
		t.Error("php tab offered while locked")
	}
	r.postTab("php", url.Values{"ini.memory_limit": {"1G"}})
	if layer, _ := r.core.st.LoadDomain("alice.example"); layer.INI == nil || len(*layer.INI) != 1 || (*layer.INI)[0] != "opcache.enable=0" {
		t.Error("locked php_ini changed")
	}
}
