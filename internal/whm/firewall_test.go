// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/render"
)

// U-3: the server's firewall page edits the defaults with their access
// levels and the server values; a change is a background job.
func TestFirewallPage_U3(t *testing.T) {
	r := newRig(t)
	w := r.get("page=firewall")
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	body := w.Body.String()
	mustContain(t, body, "<title>Firewall</title>", `name="fw_req_ip"`, `name="access.fw_req_ip"`, `name="firewall.req_ip_rate"`,
		`name="firewall.bad_user_agents"`, `name="firewall.good_user_agents"`, "Good user agents",
		`action="`+session+`/cgi/fngx/index.cgi?page=firewall"`, "Blocked addresses",
		`href="`+session+`/cgi/fngx/index.cgi?page=firewall" aria-current="page"`)
	version := attr(body, `name="version" value="`)
	w = r.post("page=firewall", url.Values{"csrf": {r.csrf()}, "version": {version}, "fw_xss": {"on"}, "access.fw_xss": {"locked"}, "firewall.req_ip_rate": {"5r/s"},
		"firewall.good_user_agents": {"Googlebot\r\nYandexBot\r\n"}, ops.CustomKey("firewall.good_user_agents"): {ops.On}})
	if w.Code != http.StatusSeeOther || len(r.jobs) != 1 {
		t.Fatalf("status %d jobs %v\n%s", w.Code, r.jobs, w.Body)
	}
	w = r.get("page=job&id=" + r.jobs[0])
	mustContain(t, w.Body.String(), "<title>Change of the firewall settings</title>", "Back to the firewall",
		"Block cross-site scripting", "Access: Block cross-site scripting", "Request rate per visitor",
		`href="`+session+`/cgi/fngx/index.cgi?page=firewall" aria-current="page"`,
		// The values as the settings pages show them, not as JSON.
		"<td><code>On</code></td>", "<td><code>Locked: server value</code></td>", "<td><code>5r/s</code></td>")
	if err := r.h.Jobs.Run(context.Background(), r.core, r.jobs[0]); err != nil {
		t.Fatal(err)
	}
	srv, _ := r.core.st.LoadServer()
	if srv.Defaults.XSS == nil || !*srv.Defaults.XSS || srv.AccessFor(model.FieldFwXSS) != model.AccessLocked || srv.Firewall.ReqIPRate == nil || *srv.Firewall.ReqIPRate != "5r/s" {
		t.Errorf("server %+v", srv)
	}
	if g := srv.Firewall.GoodUA; g == nil || !slices.Equal(*g, []model.Pattern{"Googlebot", "YandexBot"}) {
		t.Errorf("good user agents %v", g)
	}
	w = r.post("page=firewall", url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "firewall.req_ip_rate": {"fast"}})
	if w.Code != http.StatusUnprocessableEntity || len(r.jobs) != 1 {
		t.Errorf("bad rate: %d %v", w.Code, r.jobs)
	}
	w = r.post("page=firewall", url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "firewall.good_user_agents": {"Bot$"}, ops.CustomKey("firewall.good_user_agents"): {ops.On}})
	if w.Code != http.StatusUnprocessableEntity || len(r.jobs) != 1 {
		t.Errorf("bad good user agent: %d %v", w.Code, r.jobs)
	}
}

// attr returns the value of the first attribute that starts with from,
// such as `name="version" value="`.
func attr(s, from string) string {
	_, after, _ := strings.Cut(s, from)
	v, _, _ := strings.Cut(after, `"`)
	return v
}

// Row 26, U-3, decision 65: the server's list is changed by a job; the
// page lists, searches and removes entries.
func TestDenyServer_U3(t *testing.T) {
	r := newRig(t)
	w := r.get("page=deny")
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	mustContain(t, w.Body.String(), "0 entries.", "At most 20000 entries.")
	version := attr(w.Body.String(), `name="version" value="`)
	w = r.post("page=deny", url.Values{"csrf": {r.csrf()}, "version": {version}, "action": {"add"}, "add": {"192.0.2.7/24\n198.51.100.1, 2001:db8::1"}})
	if w.Code != http.StatusSeeOther || len(r.jobs) != 1 {
		t.Fatalf("add: %d %v\n%s", w.Code, r.jobs, w.Body)
	}
	w = r.get("page=job&id=" + r.jobs[0])
	mustContain(t, w.Body.String(), "<title>Change of the blocked addresses</title>", "Back to the blocked addresses", "<td>Blocked addresses</td>",
		"<code>192.0.2.0/24, 198.51.100.1, 2001:db8::1</code>")
	if err := r.h.Jobs.Run(context.Background(), r.core, r.jobs[0]); err != nil {
		t.Fatal(err)
	}
	srv, _ := r.core.st.LoadServer()
	if !slices.Equal(ops.ServerDeny(srv), []model.IPBlock{"192.0.2.0/24", "198.51.100.1", "2001:db8::1"}) {
		t.Fatalf("deny %v", ops.ServerDeny(srv))
	}
	w = r.get("page=deny&q=192.0.2.9")
	body := w.Body.String()
	mustContain(t, body, "3 entries.", "1 found.", `value="192.0.2.0/24"`)
	if strings.Contains(body, `value="198.51.100.1"`) {
		t.Error("search shows other entries")
	}
	// Nothing new: no job.
	w = r.post("page=deny", url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "action": {"add"}, "add": {"192.0.2.1/24"}})
	if w.Code != 200 || len(r.jobs) != 1 {
		t.Errorf("no change: %d %v", w.Code, r.jobs)
	}
	mustContain(t, w.Body.String(), "Nothing changed.")
	for _, c := range []struct {
		form url.Values
		want int
	}{
		{url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "action": {"add"}, "add": {"not-an-address"}}, http.StatusUnprocessableEntity},
		{url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "action": {"add"}, "add": {" "}}, http.StatusUnprocessableEntity},
		{url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "action": {"remove"}}, http.StatusUnprocessableEntity},
		{url.Values{"csrf": {r.csrf()}, "version": {"stale"}, "action": {"remove"}, "entry": {"198.51.100.1"}}, http.StatusConflict},
		{url.Values{"csrf": {r.csrf()}, "action": {"drop"}}, http.StatusBadRequest},
		{url.Values{"version": {ops.Version(srv)}, "action": {"remove"}, "entry": {"198.51.100.1"}}, http.StatusForbidden},
	} {
		if w := r.post("page=deny", c.form); w.Code != c.want || len(r.jobs) != 1 {
			t.Errorf("%v: %d, want %d (jobs %v)", c.form, w.Code, c.want, r.jobs)
		}
	}
	w = r.post("page=deny", url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "action": {"remove"}, "entry": {"198.51.100.1", "2001:db8::1"}})
	if w.Code != http.StatusSeeOther || len(r.jobs) != 2 {
		t.Fatalf("remove: %d %v", w.Code, r.jobs)
	}
	if err := r.h.Jobs.Run(context.Background(), r.core, r.jobs[1]); err != nil {
		t.Fatal(err)
	}
	srv, _ = r.core.st.LoadServer()
	if !slices.Equal(ops.ServerDeny(srv), []model.IPBlock{"192.0.2.0/24"}) {
		t.Errorf("deny %v", ops.ServerDeny(srv))
	}
	// The last entry removed: the list is empty, not inherited.
	w = r.post("page=deny", url.Values{"csrf": {r.csrf()}, "version": {ops.Version(srv)}, "action": {"remove"}, "entry": {"192.0.2.0/24"}})
	if w.Code != http.StatusSeeOther || len(r.jobs) != 3 {
		t.Fatalf("remove last: %d %v", w.Code, r.jobs)
	}
	body = r.get("page=job&id=" + r.jobs[2]).Body.String()
	mustContain(t, body, "<code>(empty)</code>")
	if strings.Contains(body, "inherited") {
		t.Error("an emptied list shown as inherited")
	}
}

// Row 26, U-3: a domain's list is changed at once and rebuilds the
// domain; a failed rebuild keeps the old list.
func TestDenyDomain_U3(t *testing.T) {
	r := newRig(t)
	w := r.get("page=deny&domain=alice.example")
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	body := w.Body.String()
	mustContain(t, body, "<title>Blocked addresses of alice.example</title>", "no list of its own", "At most 500 entries.", "Back to the domain")
	version := attr(body, `name="version" value="`)
	w = r.post("page=deny&domain=alice.example", url.Values{"csrf": {r.csrf()}, "version": {version}, "action": {"add"}, "add": {"203.0.113.9"}})
	if w.Code != 200 || len(r.jobs) != 0 {
		t.Fatalf("add: %d\n%s", w.Code, w.Body)
	}
	mustContain(t, w.Body.String(), "Saved and applied.", `value="203.0.113.9"`)
	s, _ := r.core.st.LoadDomain("alice.example")
	if got, _ := ops.DomainDeny(s); !slices.Equal(got, []model.IPBlock{"203.0.113.9"}) || s.Mode == nil {
		t.Fatalf("layer %+v", s)
	}
	r.core.fail = errors.New("nginx -t failed")
	w = r.post("page=deny&domain=alice.example", url.Values{"csrf": {r.csrf()}, "version": {ops.Version(s)}, "action": {"remove"}, "entry": {"203.0.113.9"}})
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("failed: %d", w.Code)
	}
	mustContain(t, w.Body.String(), "was not applied", "The change was undone")
	if s, _ = r.core.st.LoadDomain("alice.example"); s.Deny == nil {
		t.Error("list not kept")
	}
	if w := r.get("page=deny&domain=nobody.example"); w.Code != http.StatusNotFound {
		t.Errorf("unknown domain: %d", w.Code)
	}

	// Locked on the server: the page says so and refuses a change.
	r.core.fail = nil
	srv, _ := r.core.st.LoadServer()
	srv.Access = map[model.Field]model.Access{model.FieldFwDeny: model.AccessLocked}
	if err := r.core.st.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	w = r.get("page=deny&domain=alice.example")
	mustContain(t, w.Body.String(), "The server locks the blocked addresses of domains")
	s, _ = r.core.st.LoadDomain("alice.example")
	w = r.post("page=deny&domain=alice.example", url.Values{"csrf": {r.csrf()}, "version": {ops.Version(s)}, "action": {"add"}, "add": {"203.0.113.10"}})
	if w.Code != http.StatusConflict {
		t.Errorf("locked: %d", w.Code)
	}
}

// Decision 65: a long list is shown in pages; a search keeps its pages.
func TestDenyPages_U3(t *testing.T) {
	r := newRig(t)
	var list []model.IPBlock
	for i := range DenyPageSize + 10 {
		list = append(list, model.IPBlock(fmt.Sprintf("10.0.%d.%d", i/256, i%256)))
	}
	if err := r.core.st.SaveServer(model.Server{Firewall: model.ServerFirewall{Deny: &list}}); err != nil {
		t.Fatal(err)
	}
	body := r.get("page=deny").Body.String()
	mustContain(t, body, "510 entries.", "Page 1 of 2", `value="10.0.1.243"`, "p=2")
	if strings.Contains(body, `value="10.0.1.244"`) {
		t.Error("page 1 shows entry 501")
	}
	body = r.get("page=deny&p=2").Body.String()
	mustContain(t, body, `value="10.0.1.244"`, `value="10.0.1.253"`, "Page 2 of 2")
	body = r.get("page=deny&q=10.0.1.25&p=9").Body.String()
	mustContain(t, body, "5 found.", `value="10.0.1.250"`, `action="`+session+`/cgi/fngx/index.cgi?page=deny&amp;q=10.0.1.25"`)
}

// Decision 64, U-3, U-5: the domain page has tabs; each saves its own
// fields; the modules tab edits the admin's rules (T-6).
func TestDomainTabs_U5(t *testing.T) {
	r := newRig(t)
	r.h.Rules = adminrules.Open(filepath.Join(t.TempDir(), "admin-rules"))
	w := r.get("page=domain&name=alice.example&tab=firewall")
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	body := w.Body.String()
	mustContain(t, body, `name="fw_xss"`, `name="fw_methods"`, "Blocked addresses of this domain", `tab=firewall" aria-current="page"`)
	if strings.Contains(body, `name="mode"`) || strings.Contains(body, "rules.http-include") {
		t.Error("firewall tab shows other fields")
	}
	version := attr(body, `name="version" value="`)
	w = r.post("page=domain&name=alice.example&tab=firewall", url.Values{"csrf": {r.csrf()}, "version": {version}, "fw_xss": {"on"}, "fw_methods": {"GET\nPOST"}, "fw_methods.custom": {"on"}})
	if w.Code != 200 {
		t.Fatalf("save firewall: %d\n%s", w.Code, w.Body)
	}
	s, _ := r.core.st.LoadDomain("alice.example")
	if s.XSS == nil || !*s.XSS || s.Methods == nil || len(*s.Methods) != 2 || s.Mode == nil || *s.Mode != model.ModeProxy {
		t.Fatalf("layer %+v", s)
	}

	w = r.get("page=domain&name=alice.example&tab=modules")
	body = w.Body.String()
	mustContain(t, body, `name="autoindex"`, `name="userdir"`, `name="rules.http-include"`, `name="form" value="rules"`)
	rv := attr(body, `name="rules_version" value="`)
	w = r.post("page=domain&name=alice.example&tab=modules", url.Values{"csrf": {r.csrf()}, "form": {"rules"}, "rules_version": {rv},
		"rules.http-include": {"add_header X-Admin 1;\r\n"}, "rules.http-rewrite": {""}, "rules.https-rewrite": {""}, "rules.https-include": {""}})
	if w.Code != 200 {
		t.Fatalf("save rules: %d\n%s", w.Code, w.Body)
	}
	mustContain(t, w.Body.String(), "Saved and applied.", "add_header X-Admin 1;")
	if got, _ := r.h.Rules.Load("alice.example"); got != (render.AdminRules{HTTPInclude: "add_header X-Admin 1;\n"}) {
		t.Fatalf("rules %+v", got)
	}
	// A stale form, and rules nginx refuses, keep the saved rules.
	w = r.post("page=domain&name=alice.example&tab=modules", url.Values{"csrf": {r.csrf()}, "form": {"rules"}, "rules_version": {rv}, "rules.http-include": {"x"}})
	if w.Code != http.StatusConflict {
		t.Errorf("stale: %d", w.Code)
	}
	r.core.fail = errors.New("unknown directive")
	cur, _ := r.h.Rules.Load("alice.example")
	w = r.post("page=domain&name=alice.example&tab=modules", url.Values{"csrf": {r.csrf()}, "form": {"rules"}, "rules_version": {ops.Version(cur)}, "rules.http-include": {"broken"}})
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("refused: %d", w.Code)
	}
	mustContain(t, w.Body.String(), "unknown directive", ">\nbroken</textarea>")
	if got, _ := r.h.Rules.Load("alice.example"); got != cur {
		t.Errorf("rules changed: %+v", got)
	}

	for q, want := range map[string]int{
		"page=domain&name=alice.example&tab=other": http.StatusNotFound,
	} {
		if w := r.get(q); w.Code != want {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	if w := r.post("page=domain&name=alice.example&tab=general", url.Values{"csrf": {r.csrf()}, "form": {"rules"}}); w.Code != http.StatusBadRequest {
		t.Errorf("rules on the general tab: %d", w.Code)
	}
}

// The ACL applies to the new pages as well (W2).
func TestFirewallPagesACL(t *testing.T) {
	r := newRig(t)
	r.env[EnvUser] = "helper"
	for _, q := range []string{"page=firewall", "page=deny", "page=deny&domain=alice.example", "page=domain&name=alice.example&tab=modules"} {
		if w := r.get(q); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
}
