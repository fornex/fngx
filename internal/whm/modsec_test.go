// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
)

type fakeModSec struct{ st ModSecStatus }

func (f *fakeModSec) Status(context.Context) ModSecStatus { return f.st }

// withModSec gives the rig a rule set, an audit log and a rule set job
// runner that records its actions.
func withModSec(t *testing.T, r *rig, audit string) (*fakeModSec, *[]string) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "audit.log")
	if audit != "" {
		if err := os.WriteFile(log, []byte(audit), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := &fakeModSec{st: ModSecStatus{Available: true, Active: "4.7.0", Previous: "4.6.0", Default: "4.8.0", AuditLog: log}}
	r.h.ModSec = m
	var actions []string
	r.h.Jobs.CRS = func(_ context.Context, action string) (*pipeline.ChangeResult, []string, error) {
		actions = append(actions, action)
		return &pipeline.ChangeResult{Changed: true}, []string{"a warning"}, nil
	}
	return m, &actions
}

// S-2, S-4, decisions 41 to 43, 66: the page edits the settings as a job
// and offers the rule set actions, which run as jobs too.
func TestModSecPage_S2(t *testing.T) {
	r := newRig(t)
	m, actions := withModSec(t, r, "")
	w := r.get("page=modsecurity")
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	body := w.Body.String()
	mustContain(t, body, "<title>ModSecurity</title>", `name="modsecurity.enabled"`, `name="modsecurity"`, `name="access.modsecurity_engine"`,
		`name="modsecurity.disabled_rules"`, `name="modsecurity.paranoia_level"`, "OWASP CRS 4.7.0", "Update to OWASP CRS 4.8.0",
		"Roll back to OWASP CRS 4.6.0", `href="`+session+`/cgi/fngx/index.cgi?page=audit"`,
		`href="`+session+`/cgi/fngx/index.cgi?page=modsecurity" aria-current="page"`)
	if strings.Contains(body, "Install OWASP CRS") {
		t.Error("install offered with an active rule set")
	}
	version := attr(body, `name="version" value="`)
	w = r.post("page=modsecurity", url.Values{"csrf": {r.csrf()}, "version": {version}, "modsecurity.enabled": {"on"},
		"modsecurity_engine": {"detection_only"}, "access.modsecurity_engine": {"admin"}, "modsecurity.disabled_rules": {"942100\n920000-920999"}, "modsecurity.disabled_rules.custom": {"on"}})
	if w.Code != http.StatusSeeOther || len(r.jobs) != 1 {
		t.Fatalf("save: %d %v\n%s", w.Code, r.jobs, w.Body)
	}
	allowed := 0
	r.h.Jobs.ModSecAllowed = func() []string { allowed++; return nil }
	mustContain(t, r.get("page=job&id="+r.jobs[0]).Body.String(), "<title>Change of the ModSecurity settings</title>", "Back to ModSecurity", "Allowed on the server")
	if err := r.h.Jobs.Run(context.Background(), r.core, r.jobs[0]); err != nil {
		t.Fatal(err)
	}
	srv, _ := r.core.st.LoadServer()
	if !srv.ModSecurity.Allowed() || srv.Defaults.ModSecEngine == nil || *srv.Defaults.ModSecEngine != model.ModSecDetectionOnly || srv.ModSecurity.RemovedRules == nil || len(*srv.ModSecurity.RemovedRules) != 2 {
		t.Errorf("server %+v", srv.ModSecurity)
	}
	if allowed != 1 {
		t.Errorf("audit log set up %d times", allowed)
	}
	// Rule set: a job each.
	w = r.post("page=modsecurity", url.Values{"csrf": {r.csrf()}, "crs": {"rollback"}})
	if w.Code != http.StatusSeeOther || len(r.jobs) != 2 {
		t.Fatalf("rollback: %d %v\n%s", w.Code, r.jobs, w.Body)
	}
	mustContain(t, r.get("page=job&id="+r.jobs[1]).Body.String(), "<title>Change of the rule set</title>", "roll back to the previous release")
	if err := r.h.Jobs.Run(context.Background(), r.core, r.jobs[1]); err != nil {
		t.Fatal(err)
	}
	if len(*actions) != 1 || (*actions)[0] != ops.CRSRollback {
		t.Errorf("actions %v", *actions)
	}
	mustContain(t, r.get("page=job&id="+r.jobs[1]).Body.String(), "a warning")
	if w = r.post("page=modsecurity", url.Values{"csrf": {r.csrf()}, "crs": {"rm -rf"}}); w.Code != 200 || len(r.jobs) != 2 || !strings.Contains(w.Body.String(), "unknown rule set action") {
		t.Errorf("bad action: %d", w.Code)
	}
	if w = r.post("page=modsecurity", url.Values{"csrf": {"x"}, "crs": {"install"}}); w.Code != http.StatusForbidden {
		t.Errorf("csrf: %d", w.Code)
	}
	m.st.Active, m.st.Previous = "", ""
	body = r.get("page=modsecurity").Body.String()
	mustContain(t, body, "Install OWASP CRS 4.8.0", "none installed")
	// Without the module nothing can be installed.
	m.st.NoModule, m.st.Previous = true, "4.6.0"
	body = r.get("page=modsecurity").Body.String()
	if strings.Contains(body, "Install OWASP CRS") || strings.Contains(body, "Roll back") {
		t.Error("rule set actions offered without the module")
	}
}

const auditLog = `---Ab12Cd34---A--
[02/Dec/2026:10:00:00 +0000] 1701.1 192.0.2.10 53412 192.0.2.1 443
---Ab12Cd34---B--
GET /?id=1 HTTP/1.1
Host: www.parked.example

---Ab12Cd34---F--
HTTP/1.1 403

---Ab12Cd34---H--
ModSecurity: Warning. [file "/crs/rules/REQUEST-942.conf"] [line "46"] [id "942100"] [msg "SQL Injection Attack Detected via libinjection"]
ModSecurity: Access denied with code 403 (phase 2). [file "/crs/rules/REQUEST-949.conf"] [line "80"] [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"]
ModSecurity: Warning. Matched "Operator ` + "`Rx' against variable `ARGS:q' (Value: `[id \"932100\"]' )\"" + ` [file "/crs/rules/REQUEST-941.conf"] [line "55"] [id "941100"] [msg "XSS Attack Detected via libinjection"]

---Ab12Cd34---Z--

---Ef56Gh78---A--
[02/Dec/2026:10:00:05 +0000] 1701.2 192.0.2.11 40000 192.0.2.1 80
---Ef56Gh78---B--
GET /x HTTP/1.1
Host: unknown.example

---Ef56Gh78---H--
ModSecurity: Warning [id "920350"] [msg "Host header is a numeric IP address"]

---Ef56Gh78---Z--
`

// Decision 67: the audit log lists the newest entries with their rules,
// and removes a rule for the entry's domain at once.
func TestAuditPage_S4(t *testing.T) {
	r := newRig(t)
	withModSec(t, r, auditLog)
	w := r.get("page=audit")
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	body := w.Body.String()
	mustContain(t, body, "<title>ModSecurity audit log</title>", "www.parked.example", "unknown.example", "<code>942100</code>",
		"SQL Injection Attack Detected via libinjection", `name="for" value="alice.example"`, "Remove for alice.example")
	if strings.Index(body, "unknown.example") > strings.Index(body, "www.parked.example") {
		t.Error("not newest first")
	}
	if strings.Count(body, `name="for"`) != 1 || strings.Contains(body, `name="rule" value="949110"`) || strings.Contains(body, `name="rule" value="941100"`) {
		t.Error("a remove button for an unknown host, a blocking rule or an unsure ID")
	}
	mustContain(t, body, "This rule decides the blocking", "The message names other rule IDs too")
	w = r.post("page=audit", url.Values{"csrf": {r.csrf()}, "for": {"alice.example"}, "rule": {"942100"}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Rule 942100 is removed for alice.example.") {
		t.Fatalf("disable: %d\n%s", w.Code, w.Body)
	}
	layer, _ := r.core.st.LoadDomain("alice.example")
	if layer.ModSecRemovedRules == nil || len(*layer.ModSecRemovedRules) != 1 || (*layer.ModSecRemovedRules)[0] != "942100" {
		t.Errorf("layer %+v", layer.ModSecRemovedRules)
	}
	// The page shows the rule as removed, without the button.
	if body := w.Body.String(); strings.Contains(body, `name="rule" value="942100"`) || !strings.Contains(body, "Removed for alice.example.") {
		t.Errorf("removed rule still offered:\n%s", body)
	}
	w = r.post("page=audit", url.Values{"csrf": {r.csrf()}, "for": {"alice.example"}, "rule": {"942100"}})
	mustContain(t, w.Body.String(), "Rule 942100 is already removed for alice.example.")
	// An unsure ID is not called removed, even when it is.
	both := []model.RuleID{"942100", "941100"}
	layer.ModSecRemovedRules = &both
	if err := r.core.st.SaveDomain("alice.example", layer); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(r.get("page=audit").Body.String(), "Removed for alice.example."); n != 1 {
		t.Errorf("%d rules shown as removed, want 1 (942100, not the unsure 941100)", n)
	}
	// One domain's entries, with a search.
	body = r.get("page=audit&domain=alice.example").Body.String()
	mustContain(t, body, "ModSecurity audit log of alice.example", "www.parked.example")
	if strings.Contains(body, "unknown.example") {
		t.Error("another domain's entry")
	}
	if body = r.get("page=audit&q=numeric").Body.String(); strings.Contains(body, "www.parked.example") || !strings.Contains(body, "unknown.example") {
		t.Error("search")
	}
	for q, code := range map[string]int{"page=audit&domain=..": http.StatusBadRequest, "page=audit&domain=none.example": http.StatusNotFound} {
		if w := r.get(q); w.Code != code {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	if w := r.post("page=audit", url.Values{"csrf": {r.csrf()}, "for": {"alice.example"}, "rule": {"x"}}); w.Code != http.StatusBadRequest {
		t.Errorf("bad rule: %d", w.Code)
	}
	// Locked: no buttons, and a removal is refused.
	srv, _ := r.core.st.LoadServer()
	srv.Access = map[model.Field]model.Access{model.FieldModSecRemoveRule: model.AccessLocked}
	if err := r.core.st.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	body = r.get("page=audit").Body.String()
	mustContain(t, body, "The server locks the removed rules of domains")
	if strings.Contains(body, `name="for"`) {
		t.Error("remove offered while locked")
	}
	if w := r.post("page=audit", url.Values{"csrf": {r.csrf()}, "for": {"alice.example"}, "rule": {"920350"}}); w.Code != http.StatusConflict {
		t.Errorf("locked: %d", w.Code)
	}
	// No log yet.
	if err := os.Remove(r.h.ModSec.Status(context.Background()).AuditLog); err != nil {
		t.Fatal(err)
	}
	mustContain(t, r.get("page=audit").Body.String(), "There is no audit log yet.")
	r.env[EnvUser] = "helper"
	for _, q := range []string{"page=audit", "page=modsecurity"} {
		if w := r.get(q); w.Code != http.StatusForbidden {
			t.Errorf("acl %s: %d", q, w.Code)
		}
	}
}

// The domain page has a ModSecurity tab with the domain's settings.
func TestDomainModSecTab_S2(t *testing.T) {
	r := newRig(t)
	withModSec(t, r, "")
	w := r.get("page=domain&name=alice.example&tab=modsecurity")
	mustContain(t, w.Body.String(), `name="modsecurity_engine"`, `name="modsecurity_disabled_rules"`, "Audit log of this domain",
		`href="`+session+`/cgi/fngx/index.cgi?domain=alice.example&amp;page=audit"`)
}
