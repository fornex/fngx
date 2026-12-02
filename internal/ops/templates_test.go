// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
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
	c.fail = errors.New("nginx -t failed")
	if _, err := ChangeTemplate(ctx, c, ts, "apps/shop.conf", TemplateVersion(other, true), nil); !errors.Is(err, pipeline.ErrNotApplied) {
		t.Fatalf("whole: %v", err)
	}
	c.fail = nil
	text = other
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
