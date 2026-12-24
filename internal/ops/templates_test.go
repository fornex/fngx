// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/tmplstore"
)

// U-4, decision 60: a template change is a background job that rebuilds
// every domain; a failed rebuild puts the old file back; a stale form and
// a template that does not parse are refused.
func TestTemplateJob_U4(t *testing.T) {
	c := newFakeCore(t)
	ts := tmplstore.Store{Dir: t.TempDir()}
	jobs := Jobs{Dir: t.TempDir(), Templates: ts}
	text := "location / { try_files $uri /index.php; }\n"
	job, err := jobs.CreateTemplate("root", "apps/shop.conf", TemplateVersion("", false), &text)
	if err != nil || job.KindOf() != JobTemplate {
		t.Fatalf("%+v %v", job, err)
	}
	if err := jobs.Run(ctx, c, job.ID); err != nil {
		t.Fatal(err)
	}
	if got := c.targets[len(c.targets)-1]; !got.All {
		t.Errorf("target %+v", got)
	}
	if got, ok, _ := ts.Custom("apps/shop.conf"); !ok || got != text {
		t.Fatalf("saved %q %v", got, ok)
	}
	if _, err := jobs.CreateTemplate("root", "proxy.conf.tmpl", TemplateVersion("", false), ptr("{{ broken")); err == nil {
		t.Error("broken template queued")
	}
	if _, err := jobs.CreateTemplate("root", "../x", "", nil); err == nil {
		t.Error("bad name queued")
	}
	if _, err := ChangeTemplate(ctx, c, ts, "apps/shop.conf", TemplateVersion("", false), nil); !errors.Is(err, ErrConflict) {
		t.Errorf("stale: %v", err)
	}
	// nginx refuses the new text for some domains: the rebuild of every
	// domain keeps them on their live configuration (N-4), and the
	// change is undone. A domain that failed before does not count.
	broken := "location / { broken; }\n"
	c.allFail = func() []model.Domain {
		out := []model.Domain{"bob.example"}
		if got, _, _ := ts.Custom("apps/shop.conf"); got == broken {
			out = append(out, "addon.example", "alice.example")
		}
		return out
	}
	res, err := ChangeTemplate(ctx, c, ts, "apps/shop.conf", TemplateVersion(text, true), &broken)
	if !errors.Is(err, pipeline.ErrNotApplied) || !errors.Is(err, ErrTemplateFailed) || !res.Reverted {
		t.Fatalf("failed: %+v %v", res, err)
	}
	if msg := err.Error(); !strings.Contains(msg, "addon.example, alice.example (addon.example: nginx unknown directive)") || strings.Contains(msg, "bob.example") {
		t.Errorf("message: %s", msg)
	}
	if got, _, _ := ts.Custom("apps/shop.conf"); got != text {
		t.Errorf("not restored: %q", got)
	}
	// Only the domain that failed already: the change stays.
	other := "location / { }\n"
	if _, err := ChangeTemplate(ctx, c, ts, "apps/shop.conf", TemplateVersion(text, true), &other); err != nil {
		t.Fatal(err)
	}
	c.allFail = nil
	// The rebuild fails as a whole: the change is undone by the pipeline.
	c.failChanged = errors.New("nginx -t failed")
	if _, err := ChangeTemplate(ctx, c, ts, "apps/shop.conf", TemplateVersion(other, true), nil); !errors.Is(err, pipeline.ErrNotApplied) {
		t.Fatalf("whole: %v", err)
	}
	if got, ok, _ := ts.Custom("apps/shop.conf"); !ok || got != other {
		t.Errorf("not kept after a failed rebuild: %q %v", got, ok)
	}
	c.failChanged = nil
	// Changed again before the revert: the newer text stays.
	third := "location / { return 404; }\n"
	c.allFail = func() []model.Domain {
		if got, _, _ := ts.Custom("apps/shop.conf"); got == broken {
			_ = ts.Save("apps/shop.conf", third)
			return []model.Domain{"alice.example"}
		}
		return nil
	}
	res, err = ChangeTemplate(ctx, c, ts, "apps/shop.conf", TemplateVersion(other, true), &broken)
	if !errors.Is(err, ErrTemplateFailed) || res.Reverted || !strings.Contains(err.Error(), "changed again meanwhile") {
		t.Errorf("meanwhile: %+v %v", res, err)
	}
	if got, _, _ := ts.Custom("apps/shop.conf"); got != third {
		t.Errorf("newer text lost: %q", got)
	}
	c.allFail = nil
	// A cancelled job still puts a refused text back.
	cctx, cancel := context.WithCancel(ctx)
	c.allFail = func() []model.Domain {
		if got, _, _ := ts.Custom("apps/shop.conf"); got == broken {
			cancel()
			return []model.Domain{"alice.example"}
		}
		return nil
	}
	if _, err := ChangeTemplate(cctx, c, ts, "apps/shop.conf", TemplateVersion(third, true), &broken); !errors.Is(err, ErrTemplateFailed) {
		t.Errorf("cancelled: %v", err)
	}
	if got, _, _ := ts.Custom("apps/shop.conf"); got != third {
		t.Errorf("not put back after cancel: %q", got)
	}
	c.allFail = nil
	text = third
	// Refused before any rebuild: stale, unchanged, no directory.
	n := len(c.targets)
	if _, err := ChangeTemplate(ctx, c, ts, "apps/shop.conf", "stale", nil); !errors.Is(err, ErrConflict) {
		t.Errorf("stale: %v", err)
	}
	if res, err := ChangeTemplate(ctx, c, ts, "apps/shop.conf", TemplateVersion(third, true), &third); err != nil || res.Changed {
		t.Errorf("unchanged: %+v %v", res, err)
	}
	if _, err := ChangeTemplate(ctx, c, tmplstore.Store{}, "apps/shop.conf", "", nil); !errors.Is(err, tmplstore.ErrNoDir) {
		t.Errorf("no dir: %v", err)
	}
	if len(c.targets) != n {
		t.Errorf("rebuilt %d times for refused changes", len(c.targets)-n)
	}
	if _, err := jobs.CreateTemplate("root", "apps/shop.conf", "stale", nil); !errors.Is(err, ErrConflict) {
		t.Errorf("stale job queued: %v", err)
	}
	if _, err := jobs.CreateTemplate("root", "apps/shop.conf", TemplateVersion(third, true), &third); !errors.Is(err, ErrTemplateUnchanged) {
		t.Errorf("unchanged job queued: %v", err)
	}
	if _, err := ChangeTemplate(ctx, c, ts, "apps/shop.conf", TemplateVersion(text, true), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := ts.Custom("apps/shop.conf"); ok {
		t.Error("not removed")
	}
	if _, err := (Jobs{Dir: t.TempDir()}).CreateTemplate("root", "apps/x.conf", "", &text); !errors.Is(err, tmplstore.ErrNoDir) {
		t.Errorf("no dir: %v", err)
	}
}

// Decision 95: a shared template nginx refuses does not fail the rebuild,
// which keeps its live text; the change is put back all the same. A
// domain that fails counts whatever its mode.
func TestSharedTemplateChange(t *testing.T) {
	c := newFakeCore(t)
	ts := tmplstore.Store{Dir: t.TempDir()}
	const name = "http/limits.conf"
	good, bad := "# good\n", "bad;\n"
	if _, err := ChangeTemplate(ctx, c, ts, name, TemplateVersion("", false), &good); err != nil {
		t.Fatal(err)
	}
	c.kept = func() []pipeline.KeptTemplate {
		out := []pipeline.KeptTemplate{{Name: "http/other.conf", Error: "broken before"}}
		if got, _, _ := ts.Custom(name); got == bad {
			out = append(out, pipeline.KeptTemplate{Name: name, Error: "unknown directive bad"})
		}
		return out
	}
	res, err := ChangeTemplate(ctx, c, ts, name, TemplateVersion(good, true), &bad)
	if !errors.Is(err, ErrTemplateFailed) || !res.Reverted || !strings.Contains(err.Error(), "unknown directive bad") {
		t.Fatalf("%+v %v", res, err)
	}
	if got, _, _ := ts.Custom(name); got != good {
		t.Errorf("not restored: %q", got)
	}
	// Another broken template does not stop the change of this one.
	other := "# other\n"
	if _, err := ChangeTemplate(ctx, c, ts, name, TemplateVersion(good, true), &other); err != nil {
		t.Fatal(err)
	}
	c.kept = nil
	builtin, _ := tmplstore.Builtin("default.conf.tmpl")
	c.allFail = func() []model.Domain {
		if _, ok, _ := ts.Custom("default.conf.tmpl"); ok {
			return []model.Domain{"alice.example"}
		}
		return nil
	}
	if _, err := ChangeTemplate(ctx, c, ts, "default.conf.tmpl", TemplateVersion("", false), &builtin); !errors.Is(err, ErrTemplateFailed) {
		t.Errorf("failing domain: %v", err)
	}
}
