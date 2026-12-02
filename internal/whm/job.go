// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"strings"

	"github.com/fornex/fngx/internal/ops"
)

// jobView is the data of the job page.
type jobView struct {
	Job *ops.Job
	// Changes are the edits as the page lists them.
	Changes []jobChange
	// Running: queued or running; the page polls until it ends.
	Running bool
	PollURL string
	// Back is the page the job was started from; Kind the job's kind.
	Back, Kind string
}

type jobChange struct {
	Label, Value string
}

// jobNav is the section a job of each kind belongs to.
var jobNav = map[ops.JobKind]string{ops.JobServer: "server", ops.JobRebuild: "services"}

// jobPage shows a background change of the server settings (U-1). With
// format=json it returns the state for the page's polling script.
func (h *Handler) jobPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("job.title"), "server"
	id := r.URL.Query().Get("id")
	job, err := h.Jobs.Load(id)
	if err == nil && job.KindOf() != ops.JobServer {
		p.Title, p.Nav = p.T("job.title."+string(job.KindOf())), jobNav[job.KindOf()]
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
	v := &jobView{Job: job, Running: running, PollURL: p.URL("job", "id", job.ID, "format", "json"), Back: p.URL(jobNav[job.KindOf()]), Kind: string(job.KindOf())}
	labels := map[string]string{}
	for _, g := range ops.ServerPage() {
		for _, f := range g.Fields {
			labels[f.Key] = p.label(f)
		}
	}
	for _, e := range job.Edits {
		key := strings.TrimPrefix(e.Key, "defaults.")
		label := labels[key]
		if a, ok := strings.CutPrefix(key, "access."); ok {
			label = p.T("job.access_of", labels[a])
		}
		if label == "" {
			label = key
		}
		val := p.T("value.unset")
		if len(e.Value) > 0 && string(e.Value) != "null" {
			val = string(e.Value)
		}
		v.Changes = append(v.Changes, jobChange{Label: label, Value: val})
	}
	p.Data = v
	h.render(w, http.StatusOK, "job", p)
}
