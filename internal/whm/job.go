// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"strings"

	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/tmplstore"
)

// jobView is the data of the job page.
type jobView struct {
	Job *ops.Job
	// Changes are the edits as the page lists them.
	Changes []jobChange
	// Running: queued or running; the page polls until it ends.
	Running bool
	PollURL string
	// Back is the page the job was started from; Kind the job's kind;
	// Key names its texts (the kind, or the page of a settings change).
	Back, Kind, Key string
	// BackText, when set, replaces the text of the Back link.
	BackText string
}

type jobChange struct {
	Label, Value string
}

// jobNav is the section a job of each kind belongs to.
var jobNav = map[ops.JobKind]string{ops.JobServer: "server", ops.JobRebuild: "services", ops.JobTemplate: "templates", ops.JobCRS: "modsecurity"}

// jobSections are the pages besides the server page that start changes
// of the server settings, with their place in the menu.
var jobSections = map[string]string{"firewall": "firewall", "deny": "firewall", "modsecurity": "modsecurity"}

// maxListShown is the longest list the job page shows in full; a longer
// one is shown as its number of entries.
const maxListShown = 20

// jobPage shows a background change of the server settings (U-1). With
// format=json it returns the state for the page's polling script.
func (h *Handler) jobPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("job.title"), "server"
	id := r.URL.Query().Get("id")
	job, err := h.Jobs.Load(id)
	// key names the job's texts: its kind, or for a change of the server
	// settings the page it came from.
	key, back := string(ops.JobServer), "server"
	if err == nil {
		key, back = string(job.KindOf()), jobNav[job.KindOf()]
		if nav, ok := jobSections[job.Section]; ok && job.KindOf() == ops.JobServer {
			key, back = job.Section, job.Section
			p.Nav = nav
		} else {
			p.Nav = back
		}
		if key != string(ops.JobServer) {
			p.Title = p.T("job.title." + key)
		}
	}
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, fs.ErrNotExist) {
			code = http.StatusNotFound
		}
		h.fail(w, code, p, err)
		return
	}
	running := job.State == ops.JobQueued || job.State == ops.JobRunning
	if r.URL.Query().Get("format") == "json" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			State   ops.JobState `json:"state"`
			Running bool         `json:"running"`
		}{job.State, running})
		return
	}
	v := &jobView{Job: job, Running: running, PollURL: p.URL("job", "id", job.ID, "format", "json"), Back: p.URL(back), Kind: string(job.KindOf()), Key: key}
	if job.KindOf() == ops.JobTemplate {
		// The template and what the job does with it (U-4).
		v.Back = p.URL("templates", "name", job.Template)
		val := p.T("job.template_removed")
		_, builtin := tmplstore.Builtin(job.Template)
		if !builtin && job.Text == nil {
			val = p.T("job.template_deleted")
		}
		if _, custom, err := h.Jobs.Templates.Custom(job.Template); err == nil && !builtin && !custom {
			// An application template of the admin's that is not there
			// (removed, or a new one whose save failed) has no page: back
			// to the list.
			v.Back, v.BackText = p.URL("templates"), p.T("job.back.templates")
		}
		if job.Text != nil {
			val = p.T("job.template_text", len(*job.Text))
		}
		v.Changes = append(v.Changes, jobChange{Label: job.Template, Value: val})
	}
	labels := map[string]string{ops.ServerDenyKey: p.T("deny.title")}
	fields := map[string]ops.Field{}
	if job.KindOf() == ops.JobCRS {
		v.Changes = append(v.Changes, jobChange{Label: p.T("modsec.crs"), Value: p.T("modsec.crs." + job.Action)})
	}
	for _, g := range slices.Concat(ops.ServerPage(), ops.FirewallPage(), ops.ModSecPage()) {
		for _, f := range g.Fields {
			labels[f.Key] = p.label(f)
			fields[f.Key] = f
		}
	}
	for _, e := range job.Edits {
		key := strings.TrimPrefix(e.Key, "defaults.")
		label := labels[key]
		a, access := strings.CutPrefix(key, "access.")
		if access {
			name := labels[a]
			if name == "" {
				name = a
			}
			label = p.T("job.access_of", name)
		}
		if label == "" {
			label = key
		}
		val := p.T("value.unset")
		switch {
		case key == ops.ServerDenyKey && (len(e.Value) == 0 || string(e.Value) == "null"):
			// The list of blocked addresses is not inherited: unset is
			// none.
			val = p.T("value.empty")
		case access && len(e.Value) > 0 && string(e.Value) != "null":
			var level string
			if json.Unmarshal(e.Value, &level) == nil {
				val = p.T("access." + level)
			}
		case len(e.Value) > 0 && string(e.Value) != "null":
			val = p.jobValue(fields[key], e.Value)
		}
		v.Changes = append(v.Changes, jobChange{Label: label, Value: val})
	}
	p.Data = v
	h.render(w, http.StatusOK, "job", p)
}

// jobValue formats the new value of an edit as the settings pages show
// values: On and Off, an option's label, a list joined by commas.
func (p *page) jobValue(f ops.Field, raw json.RawMessage) string {
	var x any
	if json.Unmarshal(raw, &x) != nil {
		return string(raw)
	}
	switch t := x.(type) {
	case bool:
		if t {
			return p.T("value.on")
		}
		return p.T("value.off")
	case string:
		if t == "" {
			return p.T("value.empty")
		}
		if f.Kind == ops.KindEnum {
			return p.optionLabel(f.Key, t)
		}
		return t
	case []any:
		if len(t) > maxListShown {
			return p.T("job.entries", len(t))
		}
		if len(t) == 0 {
			return p.T("value.empty")
		}
		var items []string
		for _, i := range t {
			if s, ok := i.(string); ok {
				items = append(items, s)
			} else {
				b, _ := json.Marshal(i)
				items = append(items, string(b))
			}
		}
		return strings.Join(items, ", ")
	}
	return string(raw)
}
