// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
)

// auditEntry is one entry of the audit log in the Serial format.
func auditEntry(n int, host, request, rules string) string {
	return fmt.Sprintf(`---E%04d---A--
[05/Dec/2026:10:00:%02d +0000] 1701.%d 192.0.2.10 53412 192.0.2.1 443
---E%04d---B--
%s
Host: %s

---E%04d---F--
HTTP/1.1 403

---E%04d---H--
%s

---E%04d---Z--
`, n, n%60, n, n, request, host, n, n, rules, n)
}

const (
	sqli     = `ModSecurity: Warning. [file "/crs/REQUEST-942.conf"] [line "46"] [id "942100"] [msg "SQL Injection Attack Detected"]`
	blocking = `ModSecurity: Access denied with code 403 (phase 2). [file "/crs/REQUEST-949.conf"] [line "80"] [id "949110"] [msg "Inbound Anomaly Score Exceeded"]`
	unsure   = `ModSecurity: Warning. Matched "Rx' against (Value: ` + "`" + `[id "932100"]' )" [file "/crs/REQUEST-941.conf"] [line "55"] [id "941100"] [msg "XSS Attack Detected"]`
)

// withAudit writes the audit log and lets the server enable ModSecurity.
func (r *rig) withAudit(log string) {
	r.t.Helper()
	path := filepath.Join(r.t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte(log), 0o600); err != nil {
		r.t.Fatal(err)
	}
	r.h.AuditLog = path
	r.setServer(ops.Edit{Key: "modsecurity.enabled", Value: json.RawMessage("true")})
}

// postAudit sends a rule removal of the audit page as alice.
func (r *rig) postAudit(form url.Values) *Response {
	r.t.Helper()
	if form.Get("csrf") == "" {
		form.Set("csrf", csrfToken(r.h.Secret, "alice", session))
	}
	return r.serve("alice", Request{Method: http.MethodPost, Query: "page=audit", Body: form.Encode(), Session: session, Lang: "en"})
}

// Decision 74: the client sees the entries of their own domains only,
// newest first, with a removal for each rule they may remove.
func TestAuditPage(t *testing.T) {
	r := newRig(t)
	if resp := r.serve("alice", get("page=audit")); resp.Status != http.StatusNotFound {
		t.Errorf("without modsecurity: %d", resp.Status)
	}
	r.withAudit(auditEntry(1, "www.parked.example", "GET /?id=1 HTTP/1.1", sqli+"\n"+blocking+"\n"+unsure) +
		auditEntry(2, "carol.example", "GET /carol-secret HTTP/1.1", sqli) +
		auditEntry(3, "unknown.example", "GET /unknown HTTP/1.1", sqli) +
		auditEntry(4, "blog.alice.example", "GET /<script>alert(1)</script> HTTP/1.1", sqli) +
		auditEntry(5, "bob.example", "GET /bob HTTP/1.1", sqli) +
		auditEntry(6, "\u212Aarol.example", "GET /kelvin HTTP/1.1", sqli) +
		auditEntry(7, "WWW.Alice.Example.:443", "GET /mixed HTTP/1.1", sqli) +
		auditEntry(8, "[2001:db8::1]", "GET /v6 HTTP/1.1", sqli))
	if resp := r.serve("alice", get("page=domains")); !strings.Contains(resp.Body, "page=audit") {
		t.Error("no link on the domain list")
	}
	resp := r.serve("alice", get("page=audit"))
	if resp.Status != http.StatusOK {
		t.Fatalf("%d %s", resp.Status, resp.Body)
	}
	b := resp.Body
	for _, s := range []string{"www.parked.example", "GET /?id=1", "GET /mixed", "Remove for alice.example", "Remove for blog.alice.example", `value="942100"`, "&lt;script&gt;"} {
		if !strings.Contains(b, s) {
			t.Errorf("missing %q", s)
		}
	}
	for _, s := range []string{"carol", "unknown.example", "/bob", "/kelvin", "/v6", "<script>alert", `value="949110"`, `value="941100"`} {
		if strings.Contains(b, s) {
			t.Errorf("shown: %q", s)
		}
	}
	if strings.Index(b, "blog.alice.example") > strings.Index(b, "www.parked.example") {
		t.Error("not newest first")
	}
	// One domain; another account's or an unknown one is "not found".
	resp = r.serve("alice", get("page=audit&name=blog.alice.example"))
	if resp.Status != http.StatusOK || strings.Contains(resp.Body, "www.parked.example") || !strings.Contains(resp.Body, "&lt;script&gt;") {
		t.Errorf("one domain: %d", resp.Status)
	}
	for _, name := range []string{"carol.example", "bob.example", "unknown.example", "../x", "new.alice.example"} {
		if resp := r.serve("alice", get("page=audit&name="+url.QueryEscape(name))); resp.Status != http.StatusNotFound || strings.Contains(resp.Body, "secret") {
			t.Errorf("%s: %d", name, resp.Status)
		}
	}
	// Search, and a search too long.
	if resp := r.serve("alice", get("page=audit&q=script")); strings.Contains(resp.Body, "www.parked.example") || !strings.Contains(resp.Body, "blog.alice.example") {
		t.Error("search")
	}
	if resp := r.serve("alice", get("page=audit&q="+strings.Repeat("a", 201))); resp.Status != http.StatusBadRequest {
		t.Errorf("long search: %d", resp.Status)
	}
	if resp := r.serve("alice", get("page=audit&q="+url.QueryEscape(strings.Repeat("я", 150)))); resp.Status != http.StatusOK {
		t.Errorf("Cyrillic search: %d", resp.Status)
	}
	// ModSecurity switched off: no page, no link, no removal.
	r.setServer()
	if resp := r.serve("alice", get("page=domains")); strings.Contains(resp.Body, "page=audit") {
		t.Error("link without modsecurity")
	}
	if resp := r.postAudit(url.Values{"for": {"alice.example"}, "rule": {"942100"}}); resp.Status != http.StatusNotFound {
		t.Errorf("post without modsecurity: %d", resp.Status)
	}
	if layer, _ := r.core.st.LoadDomain("alice.example"); layer.ModSecRemovedRules != nil {
		t.Error("removed without modsecurity")
	}
}

// Decision 74: the removal changes the client's own domain only, and only
// rules the client may remove.
func TestAuditRemoveRule(t *testing.T) {
	r := newRig(t)
	r.withAudit(auditEntry(1, "alice.example", "GET / HTTP/1.1", sqli))
	resp := r.postAudit(url.Values{"for": {"alice.example"}, "rule": {"942100"}})
	layer, _ := r.core.st.LoadDomain("alice.example")
	if resp.Status != http.StatusOK || !strings.Contains(resp.Body, "Rule 942100 is removed for alice.example.") || layer.ModSecRemovedRules == nil || len(*layer.ModSecRemovedRules) != 1 || (*layer.ModSecRemovedRules)[0] != "942100" {
		t.Fatalf("remove: %d %s", resp.Status, resp.Body)
	}
	// The page shows the rule as removed, without the button.
	if strings.Contains(resp.Body, `name="rule" value="942100"`) || !strings.Contains(resp.Body, "Removed for alice.example.") {
		t.Errorf("removed rule still offered:\n%s", resp.Body)
	}
	before := ops.Version(layer)
	carol, _ := r.core.st.LoadDomain("carol.example")
	for name, c := range map[string]struct {
		form   url.Values
		status int
	}{
		"carol":     {url.Values{"for": {"carol.example"}, "rule": {"942101"}}, http.StatusNotFound},
		"bob":       {url.Values{"for": {"bob.example"}, "rule": {"942101"}}, http.StatusNotFound},
		"unknown":   {url.Values{"for": {"unknown.example"}, "rule": {"942101"}}, http.StatusNotFound},
		"blocking":  {url.Values{"for": {"alice.example"}, "rule": {"949110"}}, http.StatusUnprocessableEntity},
		"range":     {url.Values{"for": {"alice.example"}, "rule": {"942100-942199"}}, http.StatusUnprocessableEntity},
		"server":    {url.Values{"for": {"alice.example"}, "rule": {"1000"}}, http.StatusUnprocessableEntity},
		"bad id":    {url.Values{"for": {"alice.example"}, "rule": {"1; drop"}}, http.StatusBadRequest},
		"long id":   {url.Values{"for": {"alice.example"}, "rule": {strings.Repeat("9", 5000)}}, http.StatusBadRequest},
		"no token":  {url.Values{"for": {"alice.example"}, "rule": {"942101"}, "csrf": {"x"}}, http.StatusForbidden},
		"two rules": {url.Values{"for": {"alice.example"}, "rule": {"x", "942101"}}, http.StatusBadRequest},
	} {
		if resp := r.postAudit(c.form); resp.Status != c.status {
			t.Errorf("%s: %d, want %d", name, resp.Status, c.status)
		}
	}
	if after, _ := r.core.st.LoadDomain("alice.example"); ops.Version(after) != before {
		t.Errorf("alice changed: %v", *after.ModSecRemovedRules)
	}
	if after, _ := r.core.st.LoadDomain("carol.example"); ops.Version(after) != ops.Version(carol) {
		t.Error("carol changed")
	}
	// Locked or kept by the admin: no button, and a forged removal is
	// refused.
	for _, level := range []string{`"locked"`, `"admin"`} {
		r.setServer(ops.Edit{Key: "modsecurity.enabled", Value: json.RawMessage("true")}, ops.Edit{Key: "access.modsecurity_disabled_rules", Value: json.RawMessage(level)})
		if resp := r.serve("alice", get("page=audit")); strings.Contains(resp.Body, `name="rule"`) || !strings.Contains(resp.Body, "does not let you remove rules") {
			t.Errorf("%s: removal offered", level)
		}
		if resp := r.postAudit(url.Values{"for": {"alice.example"}, "rule": {"942101"}}); resp.Status != http.StatusForbidden {
			t.Errorf("%s: %d", level, resp.Status)
		}
	}
	if after, _ := r.core.st.LoadDomain("alice.example"); ops.Version(after) != before {
		t.Error("changed while locked")
	}
}

// Decision 74: at most 200 entries; the rest are counted.
func TestAuditPageLimit(t *testing.T) {
	r := newRig(t)
	var b strings.Builder
	for i := range AuditPageSize + 5 {
		b.WriteString(auditEntry(i, "alice.example", fmt.Sprintf("GET /n%d HTTP/1.1", i), sqli))
	}
	r.withAudit(b.String())
	resp := r.serve("alice", get("page=audit"))
	if n := strings.Count(resp.Body, "<tr>") - 1; n != AuditPageSize || !strings.Contains(resp.Body, "5 older entries are not shown.") || strings.Contains(resp.Body, "GET /n4 ") {
		t.Errorf("rows %d", n)
	}
}

// The client page says "Removed" only for the domain's own list: not for
// the server's list for every domain, and not for an unsure ID.
func TestAuditRemovedOnlyOwnList(t *testing.T) {
	r := newRig(t)
	r.withAudit(auditEntry(1, "alice.example", "GET / HTTP/1.1", sqli) + auditEntry(2, "alice.example", "GET /x HTTP/1.1", unsure))
	r.setServer(ops.Edit{Key: "modsecurity.enabled", Value: json.RawMessage("true")}, ops.Edit{Key: "modsecurity.disabled_rules", Value: json.RawMessage(`["942100"]`)})
	layer, _ := r.core.st.LoadDomain("alice.example")
	own := []model.RuleID{"941100"}
	layer.ModSecRemovedRules = &own
	if err := r.core.st.SaveDomain("alice.example", layer); err != nil {
		t.Fatal(err)
	}
	body := r.serve("alice", get("page=audit")).Body
	if strings.Contains(body, "Removed for alice.example.") {
		t.Errorf("server list or unsure ID shown as removed:\n%s", body)
	}
	if !strings.Contains(body, `name="rule" value="942100"`) {
		t.Errorf("rule of the server's list not offered:\n%s", body)
	}
}
