// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/tmplstore"
)

func withTemplates(t *testing.T, r *rig) tmplstore.Store {
	t.Helper()
	ts := tmplstore.Store{Dir: t.TempDir()}
	r.h.Jobs.Templates = ts
	return ts
}

// upload posts a file to the templates page.
func (r *rig) upload(form url.Values, data string) *httptest.ResponseRecorder {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, vs := range form {
		for _, v := range vs {
			_ = mw.WriteField(k, v)
		}
	}
	fw, _ := mw.CreateFormFile("file", "proxy.conf.tmpl")
	_, _ = fw.Write([]byte(data))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "http://whm.test:2087"+session+"/cgi/fngx/index.cgi?page=templates", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	return w
}

// U-4, decision 60: the page lists the templates, shows the built-in
// text in the editor, saves an edited and an uploaded text as a job that
// rebuilds every domain, and removes the admin's text after a
// confirmation.
func TestTemplatesPage_U4(t *testing.T) {
	r := newRig(t)
	ts := withTemplates(t, r)
	w := r.get("page=templates")
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	mustContain(t, w.Body.String(), "<title>Templates</title>", "<code>proxy.conf.tmpl</code>", "<code>apps/wordpress.conf</code>",
		`href="`+session+`/cgi/fngx/index.cgi?page=templates" aria-current="page"`, "Built-in", `<option value="apps/wordpress.conf">`)
	builtin, _ := tmplstore.Builtin("proxy.conf.tmpl")
	w = r.get("page=templates&name=proxy.conf.tmpl")
	body := w.Body.String()
	mustContain(t, body, "<title>Template proxy.conf.tmpl</title>", "The editor holds a copy of the built-in proxy.conf.tmpl")
	if !strings.Contains(body, htmlEscape(builtin)) {
		t.Error("built-in text not in the editor")
	}
	version := attr(body, `name="version" value="`)
	text := "# mine\r\n" + strings.ReplaceAll(builtin, "\n", "\r\n")
	w = r.post("page=templates", url.Values{"csrf": {r.csrf()}, "name": {"proxy.conf.tmpl"}, "version": {version}, "action": {"save"}, "text": {text}})
	if w.Code != http.StatusSeeOther || len(r.jobs) != 1 {
		t.Fatalf("save: %d %v\n%s", w.Code, r.jobs, w.Body)
	}
	w = r.get("page=job&id=" + r.jobs[0])
	mustContain(t, w.Body.String(), "<title>Change of a template</title>", "Back to the template", "<td>proxy.conf.tmpl</td>", "new text,",
		`href="`+session+`/cgi/fngx/index.cgi?page=templates" aria-current="page"`)
	if err := r.h.Jobs.Run(context.Background(), r.core, r.jobs[0]); err != nil {
		t.Fatal(err)
	}
	if got, ok, _ := ts.Custom("proxy.conf.tmpl"); !ok || got != "# mine\n"+builtin {
		t.Fatalf("saved %v %.40q", ok, got)
	}
	w = r.get("page=templates&name=proxy.conf.tmpl")
	body = w.Body.String()
	mustContain(t, body, "The admin&#39;s, replaces the built-in one", "The built-in text", "Remove the admin&#39;s text")
	version = attr(body, `name="version" value="`)
	// The editor keeps a text that starts with an empty line.
	mustContain(t, body, "aria-describedby=\"tpl-help\">\n# mine\n")
	// A stale form is refused at once; an unchanged one queues nothing.
	w = r.post("page=templates", url.Values{"csrf": {r.csrf()}, "name": {"proxy.conf.tmpl"}, "version": {"stale"}, "action": {"save"}, "text": {builtin}})
	if w.Code != http.StatusConflict || len(r.jobs) != 1 {
		t.Fatalf("stale: %d %v", w.Code, r.jobs)
	}
	w = r.post("page=templates", url.Values{"csrf": {r.csrf()}, "name": {"proxy.conf.tmpl"}, "version": {version}, "action": {"save"}, "text": {"# mine\n" + builtin}})
	if w.Code != http.StatusOK || len(r.jobs) != 1 || !strings.Contains(w.Body.String(), "Nothing changed.") {
		t.Fatalf("unchanged: %d %v", w.Code, r.jobs)
	}
	// Upload.
	w = r.upload(url.Values{"csrf": {r.csrf()}, "name": {"proxy.conf.tmpl"}, "version": {version}, "action": {"upload"}}, "# uploaded\n"+builtin)
	if w.Code != http.StatusSeeOther || len(r.jobs) != 2 {
		t.Fatalf("upload: %d %v\n%s", w.Code, r.jobs, w.Body)
	}
	if err := r.h.Jobs.Run(context.Background(), r.core, r.jobs[1]); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := ts.Custom("proxy.conf.tmpl"); !strings.HasPrefix(got, "# uploaded\n") {
		t.Errorf("uploaded %.40q", got)
	}
	version = ops.TemplateVersion("# uploaded\n"+builtin, true)
	// A text the generator refuses is not queued; the editor keeps it.
	w = r.post("page=templates", url.Values{"csrf": {r.csrf()}, "name": {"proxy.conf.tmpl"}, "version": {version}, "action": {"save"}, "text": {"{{ broken"}})
	if w.Code != http.StatusUnprocessableEntity || len(r.jobs) != 2 || !strings.Contains(w.Body.String(), "{{ broken</textarea>") {
		t.Errorf("broken: %d %v", w.Code, r.jobs)
	}
	// Remove: only with the confirmation.
	form := url.Values{"csrf": {r.csrf()}, "name": {"proxy.conf.tmpl"}, "version": {version}, "action": {"remove"}}
	if w = r.post("page=templates", form); w.Code != http.StatusUnprocessableEntity || len(r.jobs) != 2 {
		t.Errorf("unconfirmed: %d", w.Code)
	}
	form.Set("confirm", "yes")
	if w = r.post("page=templates", form); w.Code != http.StatusSeeOther || len(r.jobs) != 3 {
		t.Fatalf("remove: %d\n%s", w.Code, w.Body)
	}
	mustContain(t, r.get("page=job&id="+r.jobs[2]).Body.String(), "removed, the built-in text applies")
	if err := r.h.Jobs.Run(context.Background(), r.core, r.jobs[2]); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := ts.Custom("proxy.conf.tmpl"); ok {
		t.Error("not removed")
	}
	// A new application template starts from a copy or an empty text.
	w = r.get("page=templates&new=shop&from=apps%2Fwordpress.conf")
	mustContain(t, w.Body.String(), "<title>Template apps/shop.conf</title>", "The editor holds a copy of the built-in apps/wordpress.conf")
	if strings.Contains(r.get("page=templates").Body.String(), `<option value="proxy.conf.tmpl">`) {
		t.Error("a mode template offered as the start of an application template")
	}
	// An existing admin's template is not replaced by a copy.
	if err := ts.Save("apps/shop.conf", "# shop\n"); err != nil {
		t.Fatal(err)
	}
	w = r.get("page=templates&new=shop&from=apps%2Fwordpress.conf")
	mustContain(t, w.Body.String(), "The admin already has a template of this name", "\n# shop\n</textarea>")
	// Removing the admin's own application template: the job says it is
	// removed and leads back to the list; its page is gone.
	version = attr(r.get("page=templates&name=apps%2Fshop.conf").Body.String(), `name="version" value="`)
	w = r.post("page=templates", url.Values{"csrf": {r.csrf()}, "name": {"apps/shop.conf"}, "version": {version}, "action": {"remove"}, "confirm": {"yes"}})
	if w.Code != http.StatusSeeOther || len(r.jobs) != 4 {
		t.Fatalf("remove own: %d %v\n%s", w.Code, r.jobs, w.Body)
	}
	body = r.get("page=job&id=" + r.jobs[3]).Body.String()
	// Until the job runs the template is still there.
	mustContain(t, body, "<code>removed</code>", `<a href="`+session+`/cgi/fngx/index.cgi?name=apps%2Fshop.conf&amp;page=templates">Back to the template<`)
	if strings.Contains(body, "built-in text applies") {
		t.Error("a built-in text claimed for an own template")
	}
	if err := r.h.Jobs.Run(context.Background(), r.core, r.jobs[3]); err != nil {
		t.Fatal(err)
	}
	mustContain(t, r.get("page=job&id="+r.jobs[3]).Body.String(), `<a href="`+session+`/cgi/fngx/index.cgi?page=templates">Back to the templates<`)
	if w = r.get("page=templates&name=apps%2Fshop.conf"); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "There is no template apps/shop.conf.") {
		t.Errorf("removed template page: %d", w.Code)
	}
	if w = r.get("page=templates&new=Bad%20Name"); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad name: %d", w.Code)
	}
	for _, q := range []string{"page=templates&name=..%2Fx", "page=templates&name=proxy.conf.tmpl&from=nope"} {
		if w = r.get(q); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	if w = r.post("page=templates", url.Values{"csrf": {"x"}, "name": {"proxy.conf.tmpl"}, "action": {"remove"}, "confirm": {"yes"}}); w.Code != http.StatusForbidden {
		t.Errorf("csrf: %d", w.Code)
	}
}

// htmlEscape escapes s as html/template does in a text area.
func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;", "+", "&#43;").Replace(s)
}

// Without a templates directory the page only shows them.
func TestTemplatesNoDir_U4(t *testing.T) {
	r := newRig(t)
	w := r.get("page=templates&name=proxy.conf.tmpl")
	mustContain(t, w.Body.String(), "No directory for the admin", "disabled>Save and rebuild every domain")
	w = r.post("page=templates", url.Values{"csrf": {r.csrf()}, "name": {"proxy.conf.tmpl"}, "version": {ops.TemplateVersion("", false)}, "action": {"save"}, "text": {"x"}})
	if w.Code != http.StatusUnprocessableEntity || len(r.jobs) != 0 {
		t.Errorf("saved without a directory: %d", w.Code)
	}
	r.env[EnvUser] = "helper"
	if w := r.get("page=templates"); w.Code != http.StatusForbidden {
		t.Errorf("acl: %d", w.Code)
	}
}

// Decision 95: the page lists the shared templates and makes a new
// http-level file.
func TestSharedTemplatesPage(t *testing.T) {
	r := newRig(t)
	ts := withTemplates(t, r)
	if err := ts.Save("http/limits.conf", "# mine\n"); err != nil {
		t.Fatal(err)
	}
	mustContain(t, r.get("page=templates").Body.String(), "<code>default.conf.tmpl</code>", "<code>hostname.conf.tmpl</code>", "<code>http/limits.conf</code>")
	mustContain(t, r.get("page=templates&name=http/limits.conf").Body.String(), "# mine", "nginx no longer includes it")
	mustContain(t, r.get("page=templates&new=maps&kind=http").Body.String(), `value="http/maps.conf"`)
	mustContain(t, r.get("page=templates&new=shop&kind=app").Body.String(), `value="apps/shop.conf"`)
}
