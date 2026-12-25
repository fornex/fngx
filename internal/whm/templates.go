// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/render"
	"github.com/fornex/fngx/internal/tmplstore"
)

// templatesView is the data of the templates page (U-4).
type templatesView struct {
	// NoDir: no custom template directory is set; nothing can be saved.
	NoDir  bool
	Active *ops.Job
	Error  string
	// List is the list of templates; Builtins the built-in ones a new
	// application template may start from.
	List     []tmplstore.Template
	Builtins []string
	// Name is the template the page edits, with its kind; the rest
	// describe it.
	Name, Kind string
	// Custom: the admin has a text of their own; Builtin is the program's
	// text, "" when it has none.
	Custom  bool
	Builtin string
	// Text is the text in the editor; From the template it was copied
	// from, when not the template's own.
	Text, From string
	Version    string
	MaxSize    int
}

// templatesPage lists the templates and edits one (U-4, customer decision
// 60): it shows the built-in and the admin's text, copies a built-in one
// into the editor, saves an edited or uploaded text and removes the
// admin's text (back to the built-in one). A change rebuilds every domain
// and runs as a background job; a text nginx refuses is put back.
func (h *Handler) templatesPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("templates.title"), "templates"
	ts := h.Jobs.Templates
	v := &templatesView{NoDir: ts.Dir == "", MaxSize: tmplstore.MaxSize}
	var err error
	if v.Active, err = h.Jobs.Active(); err != nil {
		h.logger().Warn("jobs", "error", err.Error())
	}
	q := r.URL.Query()
	status := http.StatusOK
	isNew := false
	if r.Method == http.MethodPost {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			if err := r.ParseMultipartForm(maxForm); err != nil {
				h.fail(w, http.StatusBadRequest, p, errors.New(p.T("error.bad_form")))
				return
			}
		}
		if err := h.checkPost(r, p.id); err != nil {
			h.fail(w, http.StatusForbidden, p, err)
			return
		}
		var done bool
		if done, status = h.changeTemplate(w, r, p, v); done {
			return
		}
	} else if n := q.Get("new"); n != "" {
		isNew = true
		// A new application template or http-level file from the list's
		// form.
		if v.Name = newTemplate(q.Get("kind"), n); v.Name == "" {
			v.Error, status = p.T("templates.bad_name", n), http.StatusUnprocessableEntity
		}
	} else {
		v.Name = q.Get("name")
	}
	if v.Name == "" {
		h.listTemplates(w, status, p, v)
		return
	}
	kind, err := tmplstore.ParseName(v.Name)
	if err != nil {
		h.fail(w, http.StatusBadRequest, p, err)
		return
	}
	v.Kind = kind
	p.Title = p.T("templates.edit_title", v.Name)
	own, custom, err := ts.Custom(v.Name)
	if err != nil {
		h.fail(w, http.StatusInternalServerError, p, err)
		return
	}
	v.Custom, v.Version = custom, ops.TemplateVersion(own, custom)
	v.Builtin, _ = tmplstore.Builtin(v.Name)
	if r.Method != http.MethodPost && !isNew && !custom && v.Builtin == "" {
		// An application template of the admin's that was removed (the
		// link back from its job): there is nothing to edit.
		h.fail(w, http.StatusNotFound, p, errors.New(p.T("templates.not_found", v.Name)))
		return
	}
	if r.Method != http.MethodPost || (v.Text == "" && r.PostForm.Get("action") != "save") {
		switch from := q.Get("from"); {
		case from != "" && custom:
			// The admin's text is kept; the editor never replaces it
			// with a copy unasked.
			v.Text = own
			p.Flash = append(p.Flash, flash{Kind: "warning", Text: p.T("templates.exists")})
		case from != "":
			text, ok := tmplstore.Builtin(from)
			if !ok {
				h.fail(w, http.StatusBadRequest, p, fmt.Errorf("%s has no built-in template", from))
				return
			}
			v.Text, v.From = text, from
		case custom:
			v.Text = own
		case v.Builtin != "":
			v.Text, v.From = v.Builtin, v.Name
		}
	}
	p.Data = v
	h.render(w, status, "templates", p)
}

// listTemplates renders the list.
func (h *Handler) listTemplates(w http.ResponseWriter, status int, p *page, v *templatesView) {
	list, err := h.Jobs.Templates.List()
	if err != nil {
		h.fail(w, http.StatusInternalServerError, p, err)
		return
	}
	v.List = list
	for _, t := range list {
		if t.Builtin && t.Kind == tmplstore.KindApp {
			v.Builtins = append(v.Builtins, t.Name)
		}
	}
	p.Data = v
	h.render(w, status, "templates", p)
}

// changeTemplate queues the change of the posted form; done is true when
// the response (a redirect to the job) is written, else status is the
// status of the page, which edits v.Name with the posted text.
func (h *Handler) changeTemplate(w http.ResponseWriter, r *http.Request, p *page, v *templatesView) (done bool, status int) {
	f := r.PostForm
	v.Name = f.Get("name")
	if _, err := tmplstore.ParseName(v.Name); err != nil {
		return false, http.StatusBadRequest
	}
	var text *string
	var err error
	switch f.Get("action") {
	case "save":
		// Browsers send the lines of a text area with CRLF.
		s := strings.ReplaceAll(f.Get("text"), "\r\n", "\n")
		v.Text, text = s, &s
	case "upload":
		var s string
		if s, err = uploadedText(r); err == nil {
			v.Text, text = s, &s
		}
	case "remove":
		// The admin's text is gone after this: the form asks first.
		if f.Get("confirm") != "yes" {
			err = errors.New(p.T("templates.remove_unconfirmed"))
		}
	default:
		err = errors.New("unknown action")
	}
	var job *ops.Job
	if err == nil {
		job, err = h.Jobs.CreateTemplate(p.id.User, v.Name, f.Get("version"), text)
	}
	if err == nil {
		if err = h.StartJob(job.ID); err != nil {
			if ferr := h.Jobs.Fail(job.ID, err); ferr != nil {
				h.logger().Error("jobs", "error", ferr.Error())
			}
		}
	}
	switch {
	case errors.Is(err, ops.ErrTemplateUnchanged):
		p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("server.unchanged")})
		return false, http.StatusOK
	case err != nil:
		v.Error = err.Error()
		if errors.Is(err, ops.ErrJobActive) || errors.Is(err, ops.ErrConflict) {
			return false, http.StatusConflict
		}
		return false, http.StatusUnprocessableEntity
	}
	h.logger().Info("template change queued", "user", p.id.User, "job", job.ID, "template", v.Name, "remove", text == nil)
	http.Redirect(w, r, p.URL("job", "id", job.ID), http.StatusSeeOther)
	return true, 0
}

// errNoFile is returned for an upload without a file.
var errNoFile = errors.New("choose a file to upload")

// uploadedText reads the uploaded file of the form, at most
// tmplstore.MaxSize bytes.
func uploadedText(r *http.Request) (string, error) {
	file, _, err := r.FormFile("file")
	if errors.Is(err, http.ErrMissingFile) || errors.Is(err, http.ErrNotMultipart) {
		return "", errNoFile
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, tmplstore.MaxSize+1))
	if err != nil {
		return "", err
	}
	if len(data) > tmplstore.MaxSize {
		return "", fmt.Errorf("the file is larger than %d bytes", tmplstore.MaxSize)
	}
	return string(data), nil
}

// newTemplate is the name of a new application template, or http-level
// file for kind "http", from the list's form, "" when the name is not
// valid.
func newTemplate(kind, name string) string {
	n, err := model.ParseTemplateName(name)
	if err != nil || n == model.TemplateNone {
		return ""
	}
	if kind == tmplstore.KindHTTP {
		return render.InsertsDir + "/" + string(n) + render.AppExt
	}
	return "apps/" + string(n) + render.AppExt
}
