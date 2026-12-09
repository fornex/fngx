// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// U-2: the list with kinds, parked domains, filter and the domains
// without settings.
func TestDomainsPage(t *testing.T) {
	r := newRig(t)
	body := r.get("page=domains").Body.String()
	mustContain(t, body, "Domains: 4",
		`<a href="`+session+`/cgi/fngx/index.cgi?name=alice.example&amp;page=domain">alice.example</a>`,
		"parked.example", "subdomain", "account suspended", "no settings", "nginx (standalone)")
	if strings.Contains(body, "www.parked.example") {
		t.Error("www. alias listed as a parked domain")
	}
	body = r.get("page=domains&q=PARKED").Body.String()
	mustContain(t, body, "Domains: 1", "alice.example")
	body = r.get("page=domains&kind=sub&mode=nginx").Body.String()
	mustContain(t, body, "Domains: 1", "blog.alice.example")
	body = r.get("page=domains&kind=bogus&mode=bogus").Body.String()
	mustContain(t, body, "Domains: 4")
}

// U-2: a domain change is applied at once and the result shown.
func TestDomainChange(t *testing.T) {
	r := newRig(t)
	w := r.get("page=domain&name=alice.example")
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	body := w.Body.String()
	mustContain(t, body, "Domain alice.example", "alice", "parked.example",
		`<select class="form-control" id="f-mode" name="mode"`, "proxy <span class=\"text-muted\">(domain)</span>")
	if regexp.MustCompile(`id="f-mode"[^>]*>\s*<option value=""`).MatchString(body) {
		t.Error("the mode of a registered domain offers \"not set\"")
	}
	st, _ := ops.LoadDomain(context.Background(), r.core, "alice.example")
	form := url.Values{"csrf": {r.csrf()}, "version": {st.Version}, "mode": {"hybrid"}, "cache": {"on"}}
	w = r.post("page=domain&name=alice.example", form)
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	mustContain(t, w.Body.String(), "Saved and applied.", "Applied; nginx was reloaded.", `<option value="hybrid" selected>`)
	layer, _ := r.core.st.LoadDomain("alice.example")
	if *layer.Mode != model.ModeHybrid || !*layer.Cache {
		t.Errorf("layer = %+v", layer)
	}

	// nginx -t refuses: the change is undone and the message shown.
	r.core.fail = errors.New("nginx: [emerg] unknown directive")
	st, _ = ops.LoadDomain(context.Background(), r.core, "alice.example")
	form = url.Values{"csrf": {r.csrf()}, "version": {st.Version}, "mode": {"nginx"}}
	w = r.post("page=domain&name=alice.example", form)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", w.Code)
	}
	mustContain(t, w.Body.String(), "The change was not applied", "unknown directive", "The change was undone")
	if layer, _ := r.core.st.LoadDomain("alice.example"); *layer.Mode != model.ModeHybrid {
		t.Errorf("mode after the undo = %s", *layer.Mode)
	}

	// Another operation holds the lock (A-6).
	r.core.fail, r.core.busy = nil, true
	w = r.post("page=domain&name=alice.example", form)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "Another operation is running") {
		t.Errorf("busy: %d", w.Code)
	}
}

// N-10, T-4: the admin selects a domain's application template in WHM
// from the templates the server offers.
func TestDomainAppTemplate(t *testing.T) {
	r := newRig(t)
	r.h.Templates = func() ([]model.TemplateName, error) {
		return []model.TemplateName{model.TemplateNone, "joomla", "wordpress"}, nil
	}
	body := r.get("page=domain&name=alice.example").Body.String()
	mustContain(t, body, `id="f-app_template"`, `<option value="none">none</option>`,
		`<option value="joomla">joomla</option>`, `<option value="wordpress">wordpress</option>`)
	st, _ := ops.LoadDomain(context.Background(), r.core, "alice.example")
	form := url.Values{"csrf": {r.csrf()}, "version": {st.Version}, "mode": {"nginx"}, "app_template": {"wordpress"}}
	if w := r.post("page=domain&name=alice.example", form); w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	layer, _ := r.core.st.LoadDomain("alice.example")
	if layer.AppTemplate == nil || *layer.AppTemplate != "wordpress" {
		t.Errorf("app_template = %v", layer.AppTemplate)
	}

	// A lister that fails leaves only "none" and the current value, with
	// a warning.
	r.h.Templates = func() ([]model.TemplateName, error) { return nil, errors.New("broken template") }
	body = r.get("page=domain&name=alice.example").Body.String()
	mustContain(t, body, "The application templates could not be listed: broken template",
		`<option value="none">none</option>`, `<option value="wordpress" selected>wordpress</option>`)
	if strings.Contains(body, `<option value="joomla">`) {
		t.Error("joomla offered although the lister failed")
	}
	// A tab without the field does not read the templates.
	w := r.get("page=domain&name=alice.example&tab=firewall")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `name="fw_xss"`) {
		t.Fatalf("firewall tab: status %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "broken template") {
		t.Error("the firewall tab read the application templates")
	}
}

func TestDomainErrors(t *testing.T) {
	r := newRig(t)
	if w := r.get("page=domain&name=new.alice.example"); w.Code != http.StatusNotFound {
		t.Errorf("unregistered: %d", w.Code)
	}
	if w := r.get("page=domain&name=bad%20name"); w.Code != http.StatusBadRequest {
		t.Errorf("bad name: %d", w.Code)
	}
	if w := r.get("page=nosuch"); w.Code != http.StatusNotFound {
		t.Errorf("unknown page: %d", w.Code)
	}
	st, _ := ops.LoadDomain(context.Background(), r.core, "alice.example")
	form := url.Values{"csrf": {r.csrf()}, "version": {st.Version}, "proxy_read_timeout": {"0"}}
	w := r.post("page=domain&name=alice.example", form)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", w.Code)
	}
	mustContain(t, w.Body.String(), `id="e-proxy_read_timeout"`, `value="0"`)
}

// Golden HTML of the domain page in the wrapper (U-2): catches changes to
// the markup the tests above do not look at.
func TestDomainPageGolden(t *testing.T) {
	r := newRig(t)
	r.env[EnvWrap] = "1"
	got := r.get("page=domain&name=alice.example").Body.String()
	golden := filepath.Join("testdata", "domain.html")
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden) //nolint:gosec // test data
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if got != string(want) {
		t.Errorf("domain page differs from %s; run with -update and review the diff", golden)
	}
}
