// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
)

// withRules gives the handler a rules store.
func (r *rig) withRules() *clientrules.Store {
	r.t.Helper()
	rs := clientrules.Open(filepath.Join(r.t.TempDir(), "client-rules"))
	r.h.ClientRules = rs
	return rs
}

// postRules sends the rules form of d as alice with the version of the
// stored rules.
func (r *rig) postRules(d model.Domain, form url.Values) *Response {
	r.t.Helper()
	if form.Get("version") == "" {
		cur, _ := r.h.ClientRules.Load("alice", d)
		form.Set("version", r.h.rulesVersion("alice", d, ops.Version(cur)))
	}
	if form.Get("csrf") == "" {
		form.Set("csrf", csrfToken(r.h.Secret, "alice", session))
	}
	q := url.Values{"page": {"domain"}, "name": {string(d)}, "tab": {"rules"}}
	return r.serve("alice", Request{Method: http.MethodPost, Query: q.Encode(), Body: form.Encode(), Session: session, Lang: "en"})
}

// T-7: the rules tab shows the stored rules and saves new ones; a problem
// stays on the form with its position.
func TestDomainPageRules(t *testing.T) {
	r := newRig(t)
	if resp := r.serve("alice", get("page=domain&name=blog.alice.example")); strings.Contains(resp.Body, "tab=rules") {
		t.Error("rules tab without a store")
	}
	rs := r.withRules()
	resp := r.serve("alice", get("page=domain&name=blog.alice.example&tab=rules"))
	if resp.Status != http.StatusOK || !strings.Contains(resp.Body, `name="rules"`) || !strings.Contains(resp.Body, "<code>rewrite</code>") || !strings.Contains(resp.Body, "location blocks may be used") {
		t.Fatalf("tab: %d %s", resp.Status, resp.Body)
	}
	text := "# old links\r\nlocation /old { return 301 /new; }\r\n"
	resp = r.postRules("blog.alice.example", url.Values{"rules": {text}})
	if got, _ := rs.Load("alice", "blog.alice.example"); resp.Status != http.StatusOK || got != strings.ReplaceAll(text, "\r\n", "\n") || !strings.Contains(resp.Body, "Saved and applied.") {
		t.Fatalf("save: %d %q", resp.Status, got)
	}
	if !strings.Contains(resp.Body, "# old links") {
		t.Error("saved text not shown")
	}
	before, _ := rs.Load("alice", "blog.alice.example")
	resp = r.postRules("blog.alice.example", url.Values{"rules": {"expires 1h;\nroot /etc;\n<script>"}})
	if got, _ := rs.Load("alice", "blog.alice.example"); resp.Status != http.StatusUnprocessableEntity || got != before ||
		!strings.Contains(resp.Body, `id="e-rules"`) || !strings.Contains(resp.Body, "line 2") || strings.Contains(resp.Body, "<script>") || !strings.Contains(resp.Body, "&lt;script&gt;") {
		t.Errorf("problem: %d %s", resp.Status, resp.Body)
	}
	// Location blocks are refused in proxy mode (decision 26).
	if resp := r.postRules("alice.example", url.Values{"rules": {"location / { return 403; }"}}); resp.Status != http.StatusUnprocessableEntity {
		t.Errorf("location in proxy mode: %d", resp.Status)
	}
	if resp := r.serve("alice", get("page=domain&name=alice.example&tab=rules")); !strings.Contains(resp.Body, "location blocks cannot be used") {
		t.Error("proxy note missing")
	}
	// The mode cannot leave nginx while the rules have a location.
	layer, _ := r.core.st.LoadDomain("blog.alice.example")
	form := url.Values{"mode": {"proxy"}, "version": {formVersion(r.h.Secret, "alice", "blog.alice.example", ops.Version(layer))}}
	if resp := r.postDomain("blog.alice.example", form); resp.Status != http.StatusUnprocessableEntity || modeOf(t, r.core.st, "blog.alice.example") != model.ModeNginx || !strings.Contains(resp.Body, `id="e-mode"`) {
		t.Errorf("mode change: %d %s", resp.Status, resp.Body)
	}
	// Empty removes the rules.
	if resp := r.postRules("blog.alice.example", url.Values{"rules": {""}}); resp.Status != http.StatusOK {
		t.Errorf("remove: %d", resp.Status)
	}
	if got, _ := rs.Load("alice", "blog.alice.example"); got != "" {
		t.Errorf("not removed: %q", got)
	}
}

// A-7: another account's domain, a forged token, a stale or forged version,
// the field twice and a server that switches rules off change nothing.
func TestDomainPageRulesRefused(t *testing.T) {
	r := newRig(t)
	rs := r.withRules()
	for name, c := range map[string]struct {
		d      model.Domain
		form   url.Values
		status int
	}{
		"carol":   {"carol.example", url.Values{"rules": {"expires 1h;"}}, http.StatusNotFound},
		"bob":     {"bob.example", url.Values{"rules": {"expires 1h;"}}, http.StatusNotFound},
		"token":   {"alice.example", url.Values{"rules": {"expires 1h;"}, "csrf": {"x"}}, http.StatusForbidden},
		"stale":   {"alice.example", url.Values{"rules": {"expires 1h;"}, "version": {"x"}}, http.StatusConflict},
		"twice":   {"alice.example", url.Values{"rules": {"expires 1h;", "expires 2h;"}}, http.StatusBadRequest},
		"missing": {"alice.example", url.Values{}, http.StatusBadRequest},
		"too big": {"alice.example", url.Values{"rules": {strings.Repeat("#", 17<<10)}}, http.StatusUnprocessableEntity},
	} {
		if resp := r.postRules(c.d, c.form); resp.Status != c.status {
			t.Errorf("%s: %d, want %d", name, resp.Status, c.status)
		}
	}
	for u, d := range map[model.User]model.Domain{"alice": "alice.example", "carol": "carol.example", "bob": "bob.example"} {
		if got, _ := rs.Load(u, d); got != "" {
			t.Errorf("%s written: %q", d, got)
		}
		if got, _ := rs.Load("alice", d); got != "" {
			t.Errorf("%s written for alice: %q", d, got)
		}
	}
	r.setServer(ops.Edit{Key: "client_rules.enabled", Value: json.RawMessage("false")})
	if resp := r.serve("alice", get("page=domain&name=alice.example")); strings.Contains(resp.Body, "tab=rules") {
		t.Error("rules tab while off")
	}
	if resp := r.postRules("alice.example", url.Values{"rules": {"expires 1h;"}}); resp.Status != http.StatusForbidden {
		t.Errorf("off: %d", resp.Status)
	}
	if got, _ := rs.Load("alice", "alice.example"); got != "" {
		t.Error("written while off")
	}
}
