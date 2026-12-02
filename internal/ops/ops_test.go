// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

var ctx = context.Background()

// Every per-domain field of a page is a model field, and its effective
// value is the one model.Resolve computes: changing the domain layer
// changes it and marks it as coming from the domain.
func TestFieldsMatchModel(t *testing.T) {
	seen := map[string]bool{}
	for _, groups := range [][]Group{ServerPage(), FirewallPage()} {
		for _, g := range groups {
			for _, f := range g.Fields {
				mf, ok := f.Setting()
				if !ok {
					if !strings.Contains(f.Key, ".") || f.eff != nil {
						t.Errorf("%s: server-only field with an effective value", f.Key)
					}
					continue
				}
				if err := mf.Validate(); err != nil {
					t.Errorf("%s: %v", f.Key, err)
				}
				if _, _, ok := f.Effective(model.Effective{}); !ok {
					t.Errorf("%s: no effective value", f.Key)
				}
				seen[f.Key] = true
			}
		}
	}
	// A sample value for each kind, set on the domain layer.
	samples := map[Kind]string{KindBool: On, KindInt: "7", KindText: "", KindEnum: "", KindList: "GET"}
	text := map[string]string{
		"app_template": "wordpress", "cache_valid": "5m", "static_expires": "30d", "max_body_size": "64m",
		"body_buffer_size": "16k", "proxy_buffer_size": "8k", "proxy_buffers": "8 8k", "proxy_busy_buffers_size": "16k",
		"proxy_temp_file_write_size": "16k",
	}
	for _, g := range append(ServerPage(), FirewallPage()...) {
		for _, f := range g.Fields {
			if _, ok := f.Setting(); !ok {
				continue
			}
			v := samples[f.Kind]
			if f.Kind == KindText {
				v = text[f.Key]
			}
			if f.Kind == KindEnum {
				if f.PHPVersions {
					v = "ea-php83"
				} else {
					v = f.Options[len(f.Options)-1]
				}
			}
			raw, err := f.Encode([]string{v})
			if err != nil {
				t.Fatalf("%s: encode %q: %v", f.Key, v, err)
			}
			layer, err := EditSettings(model.Settings{}, []Edit{{Key: f.Key, Value: raw}})
			if err != nil {
				t.Fatalf("%s: %v", f.Key, err)
			}
			srv := model.Server{Access: map[model.Field]model.Access{model.Field(f.Key): model.AccessClient}, Cache: model.ServerCache{Proxy: ptr(true), FastCGI: ptr(true)}}
			got, from, _ := f.Effective(model.Resolve(srv, model.Settings{}, layer))
			if from != model.LayerDomain {
				t.Errorf("%s: effective value from %v, want domain", f.Key, from)
			}
			if Format(got) != strings.TrimSpace(v) && (f.Kind != KindBool || Format(got) != On) {
				t.Errorf("%s: effective %q, want %q", f.Key, Format(got), v)
			}
			if back := f.Decode(SettingsValue(layer, f.Key)); !slices.Equal(back, []string{v}) {
				t.Errorf("%s: decode gives %q, want %q", f.Key, back, v)
			}
		}
	}
	for _, k := range []string{"mode", "php_version", "cache", "proxy_read_timeout", "cache_valid", "fw_req_ip", "fw_methods", "fw_frame_options"} {
		if !seen[k] {
			t.Errorf("field %s is on no page", k)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestEncode(t *testing.T) {
	for _, c := range []struct {
		f    Field
		in   []string
		want string // "" is unset; "!" is an error
	}{
		{Field{Kind: KindBool}, []string{""}, ""},
		{Field{Kind: KindBool}, nil, ""},
		{Field{Kind: KindBool}, []string{"on"}, "true"},
		{Field{Kind: KindBool}, []string{"off"}, "false"},
		{Field{Kind: KindBool}, []string{"yes"}, "!"},
		{Field{Kind: KindInt}, []string{" 12 "}, "12"},
		{Field{Kind: KindInt}, []string{"1e3"}, "!"},
		{Field{Kind: KindInt}, []string{""}, ""},
		{Field{Kind: KindText}, []string{` a"b `}, `"a\"b"`},
		{Field{Kind: KindEnum, Options: []string{"x", "y"}}, []string{"y"}, `"y"`},
		{Field{Kind: KindEnum, Options: []string{"x", "y"}}, []string{"z"}, "!"},
		{Field{Kind: KindEnum, PHPVersions: true}, []string{"ea-php99"}, `"ea-php99"`},
		{Field{Kind: KindList}, []string{"css\n\n js \r\n"}, `["css","js"]`},
		{Field{Kind: KindList}, []string{" \n "}, "[]"},
		{Field{Kind: KindSet, Options: []string{"a", "b", "c"}}, []string{"", "c", "a"}, `["a","c"]`},
		{Field{Kind: KindSet, Options: []string{"a", "b"}}, []string{""}, ""},
		{Field{Kind: KindSet, Options: []string{"a", "b"}}, []string{"d"}, "!"},
	} {
		got, err := c.f.Encode(c.in)
		switch {
		case c.want == "!":
			if err == nil || !errors.Is(err, ErrBadValue) {
				t.Errorf("%v %q: err %v, want ErrBadValue", c.f.Kind, c.in, err)
			}
		case err != nil:
			t.Errorf("%v %q: %v", c.f.Kind, c.in, err)
		case string(got) != c.want:
			t.Errorf("%v %q = %s, want %s", c.f.Kind, c.in, got, c.want)
		}
	}
}

// N-6: the model checks every value; an error belongs to the field that
// caused it.
func TestEditServerErrors(t *testing.T) {
	srv := model.Server{}
	edits := []Edit{
		{Key: "defaults.mode", Value: json.RawMessage(`"hybrid"`)},
		{Key: "defaults.cache_valid", Value: json.RawMessage(`"forever"`)},
		{Key: "cache.zone_mb", Value: json.RawMessage(`-1`)},
	}
	_, err := EditServer(srv, edits)
	var ee *EditError
	if !errors.As(err, &ee) {
		t.Fatalf("err = %v, want EditError", err)
	}
	if _, ok := ee.Fields["cache_valid"]; !ok {
		t.Errorf("no error for cache_valid: %v", ee)
	}
	if _, ok := ee.Fields["cache.zone_mb"]; !ok {
		t.Errorf("no error for cache.zone_mb: %v", ee)
	}
	if _, ok := ee.Fields["mode"]; ok {
		t.Errorf("error for the valid mode: %v", ee)
	}
	if !errors.Is(err, model.ErrInvalid) {
		t.Errorf("err does not wrap model.ErrInvalid: %v", err)
	}
	// Valid edits are applied; removing a value leaves no empty object.
	out, err := EditServer(srv, edits[:1])
	if err != nil || out.Defaults.Mode == nil || *out.Defaults.Mode != model.ModeHybrid {
		t.Fatalf("EditServer = %+v, %v", out.Defaults, err)
	}
	out, err = EditServer(out, []Edit{{Key: "defaults.mode"}, {Key: "cache.proxy", Value: json.RawMessage("true")}})
	if err != nil || out.Defaults.Mode != nil || out.Cache.Proxy == nil {
		t.Fatalf("EditServer = %+v, %v", out, err)
	}
	if _, err := EditServer(out, []Edit{{Key: "nosuch.key", Value: json.RawMessage("1")}}); err == nil {
		t.Error("unknown key accepted")
	}
}

// U-1: the access level of each per-domain setting; the built-in level is
// not written to the file.
func TestServerEditsAccess(t *testing.T) {
	groups := ServerPage()
	form := url.Values{
		"mode":         {"proxy"},
		"access.mode":  {"locked"},
		"cache":        {""},
		"access.cache": {string(BuiltinAccess(model.FieldCache))},
		"cache.proxy":  {"on"},
		"access.flv":   {"everyone"},
	}
	edits, errs := ServerEdits(form, groups)
	if _, ok := errs["access.flv"]; !ok || len(errs) != 1 {
		t.Errorf("errs = %v, want one for access.flv", errs)
	}
	out, err := EditServer(model.Server{Access: map[model.Field]model.Access{model.FieldCache: model.AccessLocked}}, edits)
	if err != nil {
		t.Fatal(err)
	}
	if out.AccessFor(model.FieldMode) != model.AccessLocked {
		t.Errorf("mode access = %s", out.AccessFor(model.FieldMode))
	}
	if _, ok := out.Access[model.FieldCache]; ok {
		t.Errorf("built-in access level written: %v", out.Access)
	}
	if out.Defaults.Mode == nil || *out.Defaults.Mode != model.ModeProxy || out.Cache.Proxy == nil || !*out.Cache.Proxy {
		t.Errorf("server = %+v", out)
	}
	// Fields not in the form are left alone.
	if len(edits) != 5 {
		t.Errorf("%d edits, want 5: %+v", len(edits), edits)
	}
}

// U-1, W3: a job applies the server change in its own process and keeps
// the result; one job at a time.
func TestJobs(t *testing.T) {
	c := newFakeCore(t)
	j := Jobs{Dir: t.TempDir()}
	srv, _ := LoadServer(c.st)
	edits := []Edit{{Key: "defaults.mode", Value: json.RawMessage(`"proxy"`)}}
	job, err := j.Create("root", Version(srv), edits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Create("root", Version(srv), edits); !errors.Is(err, ErrJobActive) {
		t.Errorf("second job: %v, want ErrJobActive", err)
	}
	if err := j.Run(ctx, c, job.ID); err != nil {
		t.Fatal(err)
	}
	got, err := j.Load(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != JobDone || got.Result == nil || !got.Result.Changed || got.Result.Summary == nil || !got.Result.Summary.Applied {
		t.Fatalf("job = %+v %+v", got, got.Result)
	}
	if tg := c.targets[len(c.targets)-1]; !tg.All {
		t.Errorf("target = %+v, want all", tg)
	}
	if srv, _ := c.st.LoadServer(); *srv.Defaults.Mode != model.ModeProxy {
		t.Errorf("server mode = %v", srv.Defaults.Mode)
	}
	if err := j.Run(ctx, c, job.ID); err == nil {
		t.Error("a finished job ran again")
	}
	// A job based on an old version fails with a conflict and changes
	// nothing.
	job2, err := j.Create("root", Version(model.Server{}), []Edit{{Key: "defaults.mode", Value: json.RawMessage(`"hybrid"`)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Run(ctx, c, job2.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("stale job: %v", err)
	}
	if got, _ := j.Load(job2.ID); got.State != JobFailed || !strings.Contains(got.Result.Error, "changed by someone else") {
		t.Errorf("stale job = %+v", got)
	}
	// A failed rebuild undoes the change.
	c.fail = errors.New("nginx -t failed")
	srv, _ = LoadServer(c.st)
	job3, _ := j.Create("root", Version(srv), []Edit{{Key: "defaults.mode", Value: json.RawMessage(`"hybrid"`)}})
	_ = j.Run(ctx, c, job3.ID)
	if got, _ := j.Load(job3.ID); got.State != JobFailed || !got.Result.Reverted {
		t.Errorf("failed job = %+v %+v", got, got.Result)
	}
	if srv, _ := c.st.LoadServer(); *srv.Defaults.Mode != model.ModeProxy {
		t.Errorf("server mode after the undo = %v", *srv.Defaults.Mode)
	}
	if latest, _ := j.Latest(); latest.ID != job3.ID {
		t.Errorf("latest = %s, want %s", latest.ID, job3.ID)
	}
	if _, err := j.Load("../etc/passwd"); err == nil {
		t.Error("path in a job ID accepted")
	}
}

// A job whose process is gone, or that never started, is reported failed.
func TestJobsStale(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	j := Jobs{Dir: t.TempDir(), Now: func() time.Time { return now }}
	job, err := j.Create("root", "v", nil)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * startTimeout)
	if got, _ := j.Load(job.ID); got.State != JobFailed {
		t.Errorf("queued for long: %s", got.State)
	}
	if a, _ := j.Active(); a != nil {
		t.Errorf("active = %+v", a)
	}
	job.State, job.PID = JobRunning, 1<<22+12345
	if err := j.save(job); err != nil {
		t.Fatal(err)
	}
	if got, _ := j.Load(job.ID); got.State != JobFailed || got.Result == nil {
		t.Errorf("running without a process: %+v", got)
	}
}

func TestJobsPrune(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	j := Jobs{Dir: t.TempDir(), Now: func() time.Time { return now }}
	for range KeepJobs + 5 {
		job, err := j.Create("root", "v", nil)
		if err != nil {
			t.Fatal(err)
		}
		job.State = JobDone
		if err := j.save(job); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	list, _ := j.List()
	if len(list) > KeepJobs+1 {
		t.Errorf("%d jobs kept, want at most %d", len(list), KeepJobs+1)
	}
	// The newest are kept.
	if last := list[0].Created; !last.Equal(now.Add(-time.Second)) {
		t.Errorf("newest kept job from %v, want %v", last, now.Add(-time.Second))
	}
}

func TestSummarize(t *testing.T) {
	rep := &pipeline.Report{ID: "x", Applied: true}
	for i := range MaxFailed + 3 {
		rep.Domains = append(rep.Domains, pipeline.DomainResult{Domain: model.Domain(strings.Repeat("a", i+1) + ".example"), Outcome: pipeline.OutcomeFailed})
	}
	rep.Domains = append(rep.Domains, pipeline.DomainResult{Domain: "ok.example", Outcome: pipeline.OutcomeApplied})
	s := Summarize(rep)
	if len(s.Failed) != MaxFailed || s.MoreFailed != 3 || s.Counts[pipeline.OutcomeApplied] != 1 || s.Counts[pipeline.OutcomeFailed] != MaxFailed+3 {
		t.Errorf("summary = %+v", s)
	}
	if Summarize(nil) != nil {
		t.Error("nil report")
	}
}

func TestEncodeFormList(t *testing.T) {
	f := Field{Key: "site.static_extensions", Kind: KindList}
	for _, c := range []struct {
		form url.Values
		want string
		ok   bool
	}{
		{url.Values{}, "", false},
		{url.Values{f.Key: {""}}, "", true},
		{url.Values{f.Key: {""}, CustomKey(f.Key): {On}}, "[]", true},
		{url.Values{f.Key: {"css\njs"}, CustomKey(f.Key): {On}}, `["css","js"]`, true},
		{url.Values{f.Key: {"css"}}, "", true},
	} {
		raw, ok, err := f.EncodeForm(c.form)
		if err != nil || ok != c.ok || string(raw) != c.want {
			t.Errorf("%v: %s %v %v; want %s %v", c.form, raw, ok, err, c.want, c.ok)
		}
	}
}

func TestFormat(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
	}{
		{true, "on"}, {false, "off"}, {nil, ""}, {7, "7"}, {model.ModeProxy, "proxy"},
		{[]model.Method{"GET", "HEAD"}, "GET, HEAD"}, {[]string{}, ""},
	} {
		if got := Format(c.in); got != c.want {
			t.Errorf("Format(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A job file keeps a removal: after the round trip through JSON the
// value is still "not set", not null (found on the test server).
func TestJobsKeepRemoval(t *testing.T) {
	c := newFakeCore(t)
	hybrid := model.ModeHybrid
	if err := c.st.SaveServer(model.Server{Defaults: model.Settings{Mode: &hybrid}, Cache: model.ServerCache{ZoneMB: ptr(2)}}); err != nil {
		t.Fatal(err)
	}
	srv, _ := LoadServer(c.st)
	j := Jobs{Dir: t.TempDir()}
	job, err := j.Create("root", Version(srv), []Edit{{Key: "defaults.mode"}, {Key: "cache.zone_mb", Value: json.RawMessage("null")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Run(ctx, c, job.ID); err != nil {
		t.Fatal(err)
	}
	srv, _ = LoadServer(c.st)
	if srv.Defaults.Mode != nil || srv.Cache.ZoneMB != nil {
		t.Errorf("server = %+v", srv)
	}
}

// A form sends every field; only the ones that change the layer remain.
func TestChanges(t *testing.T) {
	proxy := model.ModeProxy
	srv := model.Server{
		Defaults: model.Settings{Mode: &proxy},
		Access:   map[model.Field]model.Access{model.FieldMode: model.AccessLocked},
		TLS:      model.ServerTLS{Protocols: &[]model.TLSProtocol{model.TLSv12, model.TLSv13}},
	}
	edits := []Edit{
		{Key: "defaults.mode", Value: json.RawMessage(` "proxy"`)},
		{Key: "access.mode", Value: json.RawMessage(`"locked"`)},
		{Key: "defaults.cache"},
		{Key: "tls.protocols", Value: json.RawMessage(`["TLSv1.2","TLSv1.3"]`)},
		{Key: "cache.proxy", Value: json.RawMessage(`true`)},
		{Key: "access.cache"},
		{Key: "defaults.php_version", Value: json.RawMessage(`null`)},
	}
	got := Changes(srv, edits)
	if len(got) != 1 || got[0].Key != "cache.proxy" {
		t.Errorf("Changes = %+v, want only cache.proxy", got)
	}
	// An access level written with its built-in value equals none.
	srv.Access[model.FieldCache] = BuiltinAccess(model.FieldCache)
	if got := Changes(srv, []Edit{{Key: "access.cache"}}); len(got) != 0 {
		t.Errorf("built-in access level: %+v", got)
	}
	got = Changes(srv, []Edit{{Key: "access.mode"}, {Key: "defaults.mode", Value: json.RawMessage(`"nginx"`)}})
	if len(got) != 2 {
		t.Errorf("Changes = %+v, want both", got)
	}
}

// U-6: a rebuild job rebuilds every domain and changes no settings; a
// job file without a kind is a change of the server settings.
func TestJobRebuild_U6(t *testing.T) {
	c := newFakeCore(t)
	j := Jobs{Dir: t.TempDir()}
	job, err := j.CreateRebuild("root")
	if err != nil || job.KindOf() != JobRebuild {
		t.Fatalf("%+v %v", job, err)
	}
	if _, err := j.CreateRebuild("root"); !errors.Is(err, ErrJobActive) {
		t.Errorf("second job: %v", err)
	}
	if err := j.Run(ctx, c, job.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := j.Load(job.ID)
	if got.State != JobDone || got.Result.Changed || got.Result.Summary == nil || !c.targets[0].All {
		t.Errorf("job %+v %+v %v", got, got.Result, c.targets)
	}
	if _, err := c.st.LoadServer(); err == nil {
		t.Error("a rebuild wrote the server file")
	}
	c.fail = errors.New("nginx -t failed")
	job2, _ := j.CreateRebuild("root")
	if err := j.Run(ctx, c, job2.ID); err == nil {
		t.Error("failed rebuild reported done")
	}
	if got, _ := j.Load(job2.ID); got.State != JobFailed {
		t.Errorf("failed rebuild = %+v", got)
	}
	if (&Job{}).KindOf() != JobServer {
		t.Error("empty kind is not a server change")
	}
}

// U-3: every server-only field of the firewall page is a key of the
// server's firewall object.
func TestFirewallServerFields_U3(t *testing.T) {
	sample := map[string]string{"firewall.req_ip_rate": "5r/s", "firewall.req_host_rate": "50r/m"}
	for _, g := range FirewallPage() {
		for _, f := range g.Fields {
			if _, ok := f.Setting(); ok {
				continue
			}
			v := sample[f.Key]
			switch f.Kind {
			case KindInt:
				v = "30"
			case KindList:
				v = "example.net"
			}
			raw, err := f.Encode([]string{v})
			if err != nil {
				t.Fatalf("%s: %v", f.Key, err)
			}
			srv, err := EditServer(model.Server{}, []Edit{{Key: f.Key, Value: raw}})
			if err != nil {
				t.Fatalf("%s: %v", f.Key, err)
			}
			if got := f.Decode(ServerValue(srv, f)); !slices.Equal(got, []string{v}) {
				t.Errorf("%s: %q", f.Key, got)
			}
		}
	}
	for _, tab := range DomainTabs {
		groups, ok := DomainTab(tab)
		if !ok || len(groups) == 0 {
			t.Errorf("tab %s", tab)
		}
	}
	if _, ok := DomainTab("x"); ok {
		t.Error("unknown tab")
	}
}
