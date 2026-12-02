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

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/logs"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/services"
)

type fakeServices struct {
	calls []string
	err   error
}

func (f *fakeServices) Status(context.Context) ServiceStatus {
	return ServiceStatus{Nginx: "running", PID: 42, Live: "gen-000000007"}
}

func (f *fakeServices) PHP(context.Context) ([]phpfpm.VersionStatus, error) {
	return []phpfpm.VersionStatus{
		{Version: "ea-php83", Installed: true, SetUp: true, Pools: 2, Active: true},
		{Version: "ea-php82", Installed: true, SetUp: true},
		{Version: "ea-php74", Installed: true},
	}, nil
}

func (f *fakeServices) ReloadNginx(context.Context) error {
	f.calls = append(f.calls, "reload")
	return f.err
}

func (f *fakeServices) RestartNginx(context.Context) error {
	f.calls = append(f.calls, "restart")
	return f.err
}

func (f *fakeServices) RestartPHP(_ context.Context, vs []model.PHPVersion) ([]model.PHPVersion, error) {
	f.calls = append(f.calls, "php "+strings.Join(func() []string {
		var out []string
		for _, v := range vs {
			out = append(out, string(v))
		}
		return out
	}(), ","))
	if f.err != nil {
		return nil, f.err
	}
	if len(vs) == 0 {
		return []model.PHPVersion{"ea-php83"}, nil
	}
	return vs, nil
}

func withServices(r *rig) *fakeServices {
	f := &fakeServices{}
	r.h.Services = f
	return f
}

// U-6: the page shows nginx and the PHP versions set up; a reload runs at
// once, a restart only after a confirmation (customer decision 63).
func TestServicesPage_U6(t *testing.T) {
	r := newRig(t)
	f := withServices(r)
	w := r.get("page=services")
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	body := w.Body.String()
	mustContain(t, body, "PID 42", "gen-000000007", "Restart ea-php83", `value="restart-nginx"`, `value="rebuild"`,
		`href="`+session+`/cgi/fngx/index.cgi?page=services" aria-current="page"`)
	if strings.Contains(body, "ea-php74") {
		t.Error("a version not set up is listed")
	}

	w = r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"reload-nginx"}})
	if w.Code != 200 || len(f.calls) != 1 || f.calls[0] != "reload" {
		t.Fatalf("reload: %d %v", w.Code, f.calls)
	}
	mustContain(t, w.Body.String(), "nginx re-read the configuration.")

	// Without the confirmation nothing is restarted; the page asks.
	w = r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"restart-nginx"}})
	if len(f.calls) != 1 {
		t.Fatalf("restarted without confirmation: %v", f.calls)
	}
	mustContain(t, w.Body.String(), "Restart nginx?", `name="confirm" value="yes"`, `name="action" value="restart-nginx"`)
	w = r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"restart-nginx"}, "confirm": {"yes"}})
	if w.Code != 200 || f.calls[1] != "restart" {
		t.Fatalf("restart: %d %v", w.Code, f.calls)
	}

	w = r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"restart-php"}, "version": {"ea-php83"}})
	mustContain(t, w.Body.String(), "Restart PHP-FPM ea-php83?", `name="version" value="ea-php83"`)
	w = r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"restart-php"}, "version": {"ea-php83"}, "confirm": {"yes"}})
	mustContain(t, w.Body.String(), "PHP-FPM ea-php83 was restarted.")
	w = r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"restart-php"}, "confirm": {"yes"}})
	if f.calls[len(f.calls)-1] != "php " {
		t.Errorf("all versions: %v", f.calls)
	}
	mustContain(t, w.Body.String(), "PHP-FPM ea-php83 was restarted.")

	for _, form := range []url.Values{
		{"action": {"restart-nginx"}, "confirm": {"yes"}},
		{"csrf": {r.csrf()}, "action": {"stop"}},
		{"csrf": {r.csrf()}, "action": {"restart-php"}, "version": {"../x"}, "confirm": {"yes"}},
	} {
		n := len(f.calls)
		if w := r.post("page=services", form); w.Code < 400 || len(f.calls) != n {
			t.Errorf("%v: %d %v", form, w.Code, f.calls)
		}
	}
}

// U-6, A-5, A-6: a failed test or a busy lock is shown and changes
// nothing.
func TestServicesErrors_U6(t *testing.T) {
	r := newRig(t)
	f := withServices(r)
	f.err = &services.TestError{Output: `unknown directive "bad"`, Err: apply.ErrConfigInvalid}
	w := r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"restart-nginx"}, "confirm": {"yes"}})
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("status %d", w.Code)
	}
	mustContain(t, w.Body.String(), "The configuration test failed", "unknown directive &#34;bad&#34;")
	f.err = services.ErrBusy
	w = r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"reload-nginx"}})
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("busy: %d", w.Code)
	}
	mustContain(t, w.Body.String(), "Another operation is running")
}

// U-6: a rebuild of every domain is a background job; while one runs no
// other starts.
func TestServicesRebuildJob_U6(t *testing.T) {
	r := newRig(t)
	withServices(r)
	w := r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"rebuild"}})
	if w.Code != http.StatusSeeOther || len(r.jobs) != 1 {
		t.Fatalf("status %d jobs %v\n%s", w.Code, r.jobs, w.Body)
	}
	job, err := r.h.Jobs.Load(r.jobs[0])
	if err != nil || job.KindOf() != ops.JobRebuild {
		t.Fatalf("job %+v %v", job, err)
	}
	w = r.get("page=job&id=" + job.ID)
	mustContain(t, w.Body.String(), "<title>Rebuild of every domain</title>", "Back to the services",
		`href="`+session+`/cgi/fngx/index.cgi?page=services" aria-current="page"`)
	if strings.Contains(w.Body.String(), "Changes</h2>") {
		t.Error("a rebuild lists changes")
	}
	w = r.post("page=services", url.Values{"csrf": {r.csrf()}, "action": {"rebuild"}})
	if w.Code != http.StatusConflict || len(r.jobs) != 1 {
		t.Errorf("second rebuild: %d %v", w.Code, r.jobs)
	}
	if err := r.h.Jobs.Run(context.Background(), r.core, job.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.h.Jobs.Load(job.ID); got.State != ops.JobDone {
		t.Errorf("job %+v", got)
	}
}

func withLogs(t *testing.T, r *rig) string {
	dir := t.TempDir()
	p := logs.DefaultPaths()
	p.NginxDir, p.Journal, p.PHPDir, p.ApacheError = dir, filepath.Join(dir, "apply.log"), dir, filepath.Join(dir, "apache_error")
	r.h.Logs = p
	return dir
}

// U-7, decisions 61 and 62: a server log with a line count and a filter;
// a domain's nginx errors are the lines of its names.
func TestLogsPage_U7(t *testing.T) {
	r := newRig(t)
	withServices(r)
	dir := withLogs(t, r)
	lines := "a, host: \"alice.example\"\nb <script>, host: \"bob.example\"\nc, host: \"WWW.Alice.example:443\"\n"
	if err := os.WriteFile(filepath.Join(dir, "error.log"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	w := r.get("page=logs")
	if w.Code != 200 {
		t.Fatalf("status %d\n%s", w.Code, w.Body)
	}
	mustContain(t, w.Body.String(), "nginx: errors", "PHP-FPM ea-php83", "PHP-FPM ea-php82",
		"b &lt;script&gt;, host", `<option value="200" selected>`)
	if strings.Contains(w.Body.String(), "ea-php74") {
		t.Error("a version not set up is listed")
	}
	w = r.get("page=logs&log=nginx-error&lines=100&q=ALICE")
	body := w.Body.String()
	if strings.Contains(body, "bob.example") || !strings.Contains(body, "a, host") || !strings.Contains(body, "c, host") {
		t.Errorf("filter:\n%s", body)
	}
	w = r.get("page=logs&domain=alice.example&log=nginx-error")
	body = w.Body.String()
	mustContain(t, body, "<title>Logs of alice.example</title>", "a, host", "c, host", "Back to the domain", `name="domain" value="alice.example"`)
	if strings.Contains(body, "bob.example") {
		t.Error("another domain's line shown")
	}
	w = r.get("page=logs&log=journal")
	mustContain(t, w.Body.String(), "The file does not exist yet.")

	for q, want := range map[string]int{
		"page=logs&lines=7":               http.StatusBadRequest,
		"page=logs&log=../../etc/passwd":  http.StatusNotFound,
		"page=logs&domain=../x":           http.StatusBadRequest,
		"page=logs&domain=nobody.example": http.StatusNotFound,
	} {
		if w := r.get(q); w.Code != want {
			t.Errorf("%s: %d, want %d", q, w.Code, want)
		}
	}
}

// The ACL applies to the new pages as well (W2).
func TestNewPagesACL(t *testing.T) {
	r := newRig(t)
	withServices(r)
	withLogs(t, r)
	r.env[EnvUser] = "helper"
	for _, q := range []string{"page=services", "page=logs"} {
		if w := r.get(q); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
}
