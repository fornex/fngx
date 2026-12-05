// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/fornex/fngx/internal/cpanelui/plugin"
	"github.com/fornex/fngx/internal/model"
)

// Request is a request of the client's page as live.cgi sends it: the
// parts of the CGI request the pages need. It reaches the program as
// base64 of its JSON, through the UAPI module and the admin module
// (package plugin). Everything in it comes from the client.
type Request struct {
	// Method is GET or POST.
	Method string `json:"method"`
	// Query is the query string of the page URL.
	Query string `json:"query"`
	// Body is the form of a POST, application/x-www-form-urlencoded.
	Body string `json:"body"`
	// Session is cPanel's session token, "/cpsess" and digits; the links
	// of the page start with it, and the form token is bound to it.
	Session string `json:"session"`
	// Lang is the language of the cPanel user, e.g. "en" or "ru".
	Lang string `json:"lang"`
}

// Response is the page the program returns to live.cgi, as base64 of its
// JSON.
type Response struct {
	Status int    `json:"status"`
	Title  string `json:"title,omitempty"`
	Type   string `json:"type,omitempty"`
	// Location is set for a redirect (status 303).
	Location string `json:"location,omitempty"`
	Body     string `json:"body"`
}

// Limits of the parts of a request.
const (
	maxQuery = 8 << 10
	// MaxBody bounds the form of a POST. The largest form is the client's
	// rules, which userrules bounds below 1 MiB, percent-encoded.
	MaxBody = 3 << 20
)

var (
	sessionPattern = regexp.MustCompile(`^/cpsess[0-9]{1,20}$`)
	langPattern    = regexp.MustCompile(`^[a-z]{2,3}(?:[_-][A-Za-z0-9]{1,8}){0,3}$`)
)

// ErrBadRequest is wrapped by the errors of a request that does not have
// the expected shape.
var ErrBadRequest = errors.New("bad request")

func badRequest(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrBadRequest, fmt.Sprintf(format, args...))
}

// ReadRequest reads a request: base64 text of its JSON, at most
// plugin.MaxRequest bytes, with a final line feed allowed.
func ReadRequest(r io.Reader) (*Request, error) {
	data, err := io.ReadAll(io.LimitReader(r, plugin.MaxRequest+2))
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	if len(data) > plugin.MaxRequest {
		return nil, badRequest("larger than %d bytes", plugin.MaxRequest)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(data))
	if err != nil {
		return nil, badRequest("not base64")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return nil, badRequest("not a request: %v", err)
	}
	if dec.More() {
		return nil, badRequest("data after the request")
	}
	if err := req.check(); err != nil {
		return nil, err
	}
	return &req, nil
}

func (r *Request) check() error {
	switch r.Method {
	case http.MethodGet, http.MethodPost:
	default:
		return badRequest("method %q", r.Method)
	}
	if len(r.Query) > maxQuery {
		return badRequest("query larger than %d bytes", maxQuery)
	}
	if len(r.Body) > MaxBody {
		return badRequest("form larger than %d bytes", MaxBody)
	}
	if r.Method == http.MethodGet && r.Body != "" {
		return badRequest("a GET with a form")
	}
	if !sessionPattern.MatchString(r.Session) {
		return badRequest("session token")
	}
	if r.Lang != "" && !langPattern.MatchString(r.Lang) {
		return badRequest("language %q", r.Lang)
	}
	if _, err := url.ParseQuery(r.Query); err != nil {
		return badRequest("query: %v", err)
	}
	return nil
}

// HTTP returns the request as an http.Request for the pages. Its URL has
// only the query: the path is the plugin's own.
func (r *Request) HTTP() (*http.Request, error) {
	u := &url.URL{Path: "/", RawQuery: r.Query}
	req, err := http.NewRequest(r.Method, u.String(), strings.NewReader(r.Body))
	if err != nil {
		return nil, badRequest("%v", err)
	}
	if r.Method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return req, nil
}

// WriteResponse writes resp as base64 of its JSON and a line feed. HTML
// characters are not escaped in the JSON: the page is mostly markup, and
// the escapes would make it up to six times larger.
func WriteResponse(w io.Writer, resp *Response) error {
	var b bytes.Buffer
	je := json.NewEncoder(&b)
	je.SetEscapeHTML(false)
	if err := je.Encode(resp); err != nil {
		return err
	}
	data := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	enc := base64.StdEncoding.EncodeToString(data)
	if len(enc) > plugin.MaxResponse {
		return fmt.Errorf("response larger than %d bytes", plugin.MaxResponse)
	}
	_, err := io.WriteString(w, enc+"\n")
	return err
}

// Identity is who sent a request: the account from cPanel and the
// session's values from the request.
type Identity struct {
	// User is the cPanel account, from the admin module's
	// get_caller_username; the only value of a request the pages trust.
	User    model.User
	Session string
	Lang    string
}

// recorder is the http.ResponseWriter of one request.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newRecorder() *recorder { return &recorder{header: http.Header{}} }

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *recorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if r.body.Len()+len(p) > maxPage {
		return 0, errors.New("page too large")
	}
	return r.body.Write(p)
}

// maxPage bounds the page a handler writes: with JSON's escapes of quotes
// and backslashes (at most twice the size for markup) and base64 (4/3) it
// stays below plugin.MaxResponse.
const maxPage = plugin.MaxResponse / 4

// ServeTimeout bounds the work of one request (plugin.ServeTimeout); a
// change cut short is undone by the pipeline.
const ServeTimeout = plugin.ServeTimeout

// Statuses and types a page may answer with; live.cgi relies on them.
var (
	okStatus = map[int]bool{
		http.StatusOK: true, http.StatusSeeOther: true, http.StatusBadRequest: true,
		http.StatusForbidden: true, http.StatusNotFound: true, http.StatusConflict: true,
		http.StatusRequestEntityTooLarge: true, http.StatusInternalServerError: true,
		http.StatusServiceUnavailable: true,
	}
	okType = map[string]bool{"text/html; charset=utf-8": true, "text/plain; charset=utf-8": true}
)

// checkResponse makes sure the response of a page has the shape live.cgi
// expects: a known status and type, a title of plain text and a redirect
// only to a page of the section in the same session.
func checkResponse(resp *Response, session string) error {
	if !okStatus[resp.Status] {
		return fmt.Errorf("status %d", resp.Status)
	}
	if !okType[resp.Type] {
		return fmt.Errorf("type %q", resp.Type)
	}
	if strings.IndexFunc(resp.Title, unicode.IsControl) >= 0 || len(resp.Title) > 512 {
		return errors.New("title is not one line of text")
	}
	if (resp.Status == http.StatusSeeOther) != (resp.Location != "") {
		return errors.New("redirect without location or location without redirect")
	}
	if l := resp.Location; l != "" {
		if !strings.HasPrefix(l, session+Script) || strings.IndexFunc(l, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
			return fmt.Errorf("location %q", l)
		}
		rest := strings.TrimPrefix(l, session+Script)
		if rest != "" && rest[0] != '?' {
			return fmt.Errorf("location %q", l)
		}
	}
	return nil
}

// plainResponse is a response of plain text.
func plainResponse(status int, text string) *Response {
	return &Response{Status: status, Type: "text/plain; charset=utf-8", Body: text + "\n"}
}

// Serve answers one request with h for the account user: it reads the
// request from in and writes the response to out. A request of the wrong
// shape gets a plain error page; only a failure to read or write is an
// error.
func Serve(h *Handler, user model.User, in io.Reader, out io.Writer) error {
	if err := user.Validate(); err != nil {
		return err
	}
	req, err := ReadRequest(in)
	if errors.Is(err, ErrBadRequest) {
		h.logger().Warn("bad request", "user", string(user), "error", err.Error())
		return WriteResponse(out, plainResponse(http.StatusBadRequest, "Bad request."))
	}
	if err != nil {
		return err
	}
	hr, err := req.HTTP()
	if err != nil {
		return WriteResponse(out, plainResponse(http.StatusBadRequest, "Bad request."))
	}
	ctx, cancel := context.WithTimeout(context.Background(), ServeTimeout)
	defer cancel()
	rec := newRecorder()
	h.ServeRequest(rec, hr.WithContext(ctx), Identity{User: user, Session: req.Session, Lang: req.Lang})
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	resp := &Response{
		Status:   rec.status,
		Title:    rec.header.Get(TitleHeader),
		Type:     rec.header.Get("Content-Type"),
		Location: rec.header.Get("Location"),
		Body:     rec.body.String(),
	}
	if err := checkResponse(resp, req.Session); err != nil {
		h.logger().Error("page response", "user", string(user), "error", err.Error())
		resp = plainResponse(http.StatusInternalServerError, "Internal error.")
	}
	return WriteResponse(out, resp)
}
