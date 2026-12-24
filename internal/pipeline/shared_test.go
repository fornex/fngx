// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// Decision 95: a shared template of the admin's that is broken by hand
// does not keep a domain from being blocked (U-14, U-16); nginx keeps its
// last working text and the report names it.
func TestBrokenSharedTemplateKept(t *testing.T) {
	builtin, err := render.Builtin(render.DefaultTemplate)
	if err != nil {
		t.Fatal(err)
	}
	good := map[string]string{render.DefaultTemplate: "# landing\n" + string(builtin), "http/a.conf": "# a\n", "http/b.conf": "# b\n"}
	for name, c := range map[string]struct {
		file, text string
		// live: the good texts were applied before.
		live bool
		want string
	}{
		"nginx refuses":        {render.DefaultTemplate, string(builtin) + "BROKEN;\n", true, "# landing"},
		"does not render":      {render.DefaultTemplate, "{{ broken", true, "# landing"},
		"nothing live":         {render.DefaultTemplate, string(builtin) + "BROKEN;\n", false, "# Generated"},
		"insert":               {"http/a.conf", "BROKEN;\n", true, "# landing"},
		"insert, nothing live": {"http/a.conf", "BROKEN;\n", false, "# landing"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			dir := filepath.Join(e.dir, "templates")
			if err := os.MkdirAll(filepath.Join(dir, "http"), 0o700); err != nil {
				t.Fatal(err)
			}
			write := func(n, text string) { t.Helper(); writeTemplate(t, dir, n, text) }
			src := baseFixture().source(t)
			load := func() (*render.Renderer, error) { return render.New(render.Config{Custom: os.DirFS(dir)}) }
			for n, text := range good {
				write(n, text)
			}
			if !c.live {
				write(c.file, c.text)
			}
			r, err := load()
			if err != nil {
				t.Fatal(err)
			}
			p, err := pipeline.New(pipeline.Config{
				Store: e.store, Source: src, Extras: src, Renderer: r, Server: render.DefaultServer(),
				Engine: e.engine, Logger: slog.New(slog.DiscardHandler), Reload: load,
			})
			if err != nil {
				t.Fatal(err)
			}
			if c.live {
				rep, err := p.Rebuild(context.Background(), pipeline.Target{All: true})
				if err != nil || !rep.OK() || len(rep.KeptTemplates) > 0 {
					t.Fatalf("first: %+v %v", rep, err)
				}
				write(c.file, c.text)
			} else if _, err := p.Rebuild(context.Background(), pipeline.Target{All: true}); err != nil {
				t.Fatal(err)
			}
			res, err := p.Change(context.Background(), pipeline.Target{Domains: []model.Domain{"b.test"}}, blocked(true))
			if err != nil || !res.Changed {
				t.Fatalf("block: %+v %v", res, err)
			}
			if !strings.Contains(e.liveFile("vhosts/b.test.conf"), "return 444") {
				t.Error("the domain is not blocked")
			}
			rep := res.Rebuild
			if len(rep.KeptTemplates) != 1 || rep.KeptTemplates[0].Name != c.file || !strings.Contains(strings.Join(rep.Warnings, "\n"), c.file) {
				t.Errorf("report: %+v %q", rep.KeptTemplates, rep.Warnings)
			}
			if got := e.liveFile("default.conf"); !strings.HasPrefix(got, c.want) {
				t.Errorf("default.conf:\n%s", got)
			}
			main := e.liveFile("nginx.conf")
			if !strings.Contains(main, "include http/b.conf;") {
				t.Error("the other insert is gone")
			}
			if c.file == "http/a.conf" && strings.Contains(main, "include http/a.conf;") != c.live {
				t.Errorf("insert included: %v, want %v", !c.live, c.live)
			}
		})
	}
}

// Decision 95: when a shared template is not the cause, the change fails
// with nginx's error and no template is reported.
func TestSharedTemplateNotTheCause(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	builtin, _ := render.Builtin(render.DefaultTemplate)
	if err := os.WriteFile(filepath.Join(dir, render.DefaultTemplate), builtin, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := render.New(render.Config{Custom: os.DirFS(dir)})
	if err != nil {
		t.Fatal(err)
	}
	src := baseFixture().source(t)
	src2 := brokenApps{src}
	p, err := pipeline.New(pipeline.Config{Store: e.store, Source: src, Extras: src2, Renderer: r, Server: render.DefaultServer(),
		Engine: e.engine, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := p.Rebuild(context.Background(), pipeline.Target{All: true})
	if err == nil || !strings.Contains(err.Error(), "apps/bad.conf") || len(rep.KeptTemplates) > 0 {
		t.Errorf("%+v %v", rep, err)
	}
}

// brokenApps adds an application template nginx refuses.
type brokenApps struct{ pipeline.Extras }

func (brokenApps) AppTemplates(context.Context) (map[model.TemplateName]string, error) {
	return map[model.TemplateName]string{"bad": "BROKEN;\n"}, nil
}

// sharedEnv applies the given admin's templates and returns the pipeline
// and the directory they are in.
func sharedEnv(t *testing.T, e *env, templates map[string]string) (*pipeline.Pipeline, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "http"), 0o700); err != nil {
		t.Fatal(err)
	}
	for n, text := range templates {
		writeTemplate(t, dir, n, text)
	}
	load := func() (*render.Renderer, error) { return render.New(render.Config{Custom: os.DirFS(dir)}) }
	r, err := load()
	if err != nil {
		t.Fatal(err)
	}
	src := baseFixture().source(t)
	p, err := pipeline.New(pipeline.Config{
		Store: e.store, Source: src, Extras: src, Renderer: r, Server: render.DefaultServer(),
		Engine: e.engine, Logger: slog.New(slog.DiscardHandler), Reload: load,
	})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := p.Rebuild(context.Background(), pipeline.Target{All: true})
	if err != nil || !rep.OK() || len(rep.KeptTemplates) > 0 {
		t.Fatalf("first: %+v %v", rep, err)
	}
	return p, dir
}

func writeTemplate(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// blocked blocks or unblocks b.test.
func blocked(on bool) pipeline.ChangeFunc {
	return func(st *store.Store) (func(*store.Store) error, error) {
		d, err := st.LoadDomain("b.test")
		if err != nil {
			return nil, err
		}
		d.Blocked = &on
		return func(*store.Store) error { return nil }, st.SaveDomain("b.test", d)
	}
}

func setBlocked(t *testing.T, p *pipeline.Pipeline, on bool) *pipeline.ChangeResult {
	t.Helper()
	res, err := p.Change(context.Background(), pipeline.Target{Domains: []model.Domain{"b.test"}}, blocked(on))
	if err != nil {
		t.Fatalf("block %v: %+v %v", on, res, err)
	}
	return res
}

// blockKept blocks b.test and checks that it is blocked, with one warning
// that contains each of want.
func blockKept(t *testing.T, e *env, p *pipeline.Pipeline, want ...string) {
	t.Helper()
	res := setBlocked(t, p, true)
	if !strings.Contains(e.liveFile("vhosts/b.test.conf"), "return 444") {
		t.Error("the domain is not blocked")
	}
	if len(res.Rebuild.KeptTemplates) != 1 {
		t.Errorf("kept: %+v", res.Rebuild.KeptTemplates)
	}
	warnings := strings.Join(res.Rebuild.Warnings, "\n")
	for _, w := range want {
		if !strings.Contains(warnings, w) {
			t.Errorf("no %q in the warnings %q", w, warnings)
		}
	}
}

// Decision 95, U-14, U-16: an http-level file that passes nginx -t and
// makes the reload fail does not stop the blocking of a domain.
func TestSharedTemplateReloadFails(t *testing.T) {
	e := newEnv(t)
	p, dir := sharedEnv(t, e, map[string]string{"http/a.conf": "# a\n"})
	e.nginx.running = true
	e.nginx.onReload = func() {
		e.nginx.reloadErr = nil
		if strings.Contains(e.liveFile("http/a.conf"), "BUSY") {
			e.nginx.reloadErr = errors.New("started no new worker processes")
		}
	}
	writeTemplate(t, dir, "http/a.conf", "BUSY;\n")
	blockKept(t, e, p, "http/a.conf", "last working text", "no new worker processes")
	if got := e.liveFile("http/a.conf"); got != "# a\n" {
		t.Errorf("http/a.conf: %q", got)
	}
	reloads := func(f func()) int {
		before := e.nginx.reloads
		f()
		return e.nginx.reloads - before
	}
	// The refused text is not tried again by the next change, which would
	// wait for its reload; the warning stays.
	if n := reloads(func() { setBlocked(t, p, false) }); n != 1 {
		t.Errorf("%d reloads, want 1", n)
	}
	blockKept(t, e, p, "http/a.conf", "last working text", "no new worker processes")
	// A rebuild of every domain tries it: the refused reload, the
	// rollback, and the one without it.
	var rep *pipeline.Report
	all := func() {
		var err error
		if rep, err = p.Rebuild(context.Background(), pipeline.Target{All: true}); err != nil {
			t.Fatal(err)
		}
	}
	if n := reloads(all); n < 2 || len(rep.KeptTemplates) != 1 {
		t.Errorf("rebuild all: %d reloads, %+v", n, rep.KeptTemplates)
	}
	// So does a change of the text.
	writeTemplate(t, dir, "http/a.conf", "# fixed\n")
	setBlocked(t, p, false)
	if got := e.liveFile("http/a.conf"); got != "# fixed\n" {
		t.Errorf("fixed text: %q", got)
	}
	if got := readFile(filepath.Join(e.store.Root(), pipeline.RefusedFile)); got != "{}\n" {
		t.Errorf("record: %q", got)
	}
}

// Decision 95: a change whose time runs out while the reload with a broken
// file is waited for, such as a client's in cPanel, goes through.
func TestSharedTemplateReloadDeadline(t *testing.T) {
	e := newEnv(t)
	p, dir := sharedEnv(t, e, map[string]string{"http/a.conf": "# a\n"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	e.nginx.running = true
	e.nginx.onReload = func() {
		e.nginx.reloadErr = nil
		if strings.Contains(e.liveFile("http/a.conf"), "BUSY") {
			<-ctx.Done()
			e.nginx.reloadErr = errors.New("started no new worker processes")
		}
	}
	writeTemplate(t, dir, "http/a.conf", "BUSY;\n")
	res, err := p.Change(ctx, pipeline.Target{Domains: []model.Domain{"b.test"}}, blocked(true))
	if err != nil || len(res.Rebuild.KeptTemplates) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if ctx.Err() == nil || !strings.Contains(e.liveFile("vhosts/b.test.conf"), "return 444") {
		t.Error("not blocked after the deadline")
	}
}

// Decision 95: when a new address makes the last working text unusable, the
// warning says that the built-in one is used, then and later.
func TestSharedTemplateNewAddress(t *testing.T) {
	builtin, err := render.Builtin(render.DefaultTemplate)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t)
	_, dir := sharedEnv(t, e, map[string]string{render.DefaultTemplate: "# landing\n" + string(builtin)})
	writeTemplate(t, dir, render.DefaultTemplate, "{{ broken")
	r, err := render.New(render.Config{Custom: os.DirFS(dir)})
	if err != nil {
		t.Fatal(err)
	}
	f := baseFixture()
	f.Server["addresses"] = []string{"192.0.2.1", "192.0.2.77"}
	src := f.source(t)
	p, err := pipeline.New(pipeline.Config{Store: e.store, Source: src, Extras: src, Renderer: r, Server: render.DefaultServer(),
		Engine: e.engine, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		blockKept(t, e, p, render.DefaultTemplate, "the built-in one is used")
		if got := e.liveFile("default.conf"); !strings.HasPrefix(got, "# Generated") {
			t.Errorf("default.conf:\n%s", got)
		}
	}
}

// Decision 95: a removed http-level file the configuration still needs
// stays, with a warning; one nothing needs goes.
func TestSharedTemplateRemoved(t *testing.T) {
	e := newEnv(t)
	p, dir := sharedEnv(t, e, map[string]string{"http/a.conf": "# a\n", "http/b.conf": "# b\n"})
	if err := os.Remove(filepath.Join(dir, "http/b.conf")); err != nil {
		t.Fatal(err)
	}
	if rep, err := p.Rebuild(context.Background(), pipeline.Target{All: true}); err != nil || len(rep.KeptTemplates) > 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if strings.Contains(e.liveFile("nginx.conf"), "http/b.conf") {
		t.Error("the removed file is still included")
	}
	e.nginx.refuse = func(set string) string {
		if !strings.Contains(readFile(filepath.Join(set, "nginx.conf")), "include http/a.conf;") {
			return `nginx: [emerg] zero size shared memory zone "mine"`
		}
		return ""
	}
	if err := os.Remove(filepath.Join(dir, "http/a.conf")); err != nil {
		t.Fatal(err)
	}
	blockKept(t, e, p, "http/a.conf", "was removed", "zero size")
	if !strings.Contains(e.liveFile("nginx.conf"), "include http/a.conf;") {
		t.Error("the needed file is gone")
	}
}

// Decision 95: when nginx refuses the last working text as well, the
// built-in one is used.
func TestSharedTemplateLiveRefused(t *testing.T) {
	builtin, err := render.Builtin(render.DefaultTemplate)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t)
	p, dir := sharedEnv(t, e, map[string]string{render.DefaultTemplate: "# landing\n" + string(builtin), "http/a.conf": "# a\n"})
	e.nginx.refuse = func(set string) string {
		if strings.Contains(readFile(filepath.Join(set, "default.conf")), "# landing") {
			return "nginx: [emerg] cannot load certificate"
		}
		return ""
	}
	writeTemplate(t, dir, render.DefaultTemplate, "# landing 2\n"+string(builtin))
	blockKept(t, e, p, render.DefaultTemplate, "the built-in one is used")
	if got := e.liveFile("default.conf"); !strings.HasPrefix(got, "# Generated") {
		t.Errorf("default.conf:\n%s", got)
	}
	if !strings.Contains(e.liveFile("nginx.conf"), "include http/a.conf;") {
		t.Error("the other file is gone")
	}
}

// Decision 95: the change of one domain leaves a removed file on disk,
// which nginx no longer uses; it is not a last working text.
func TestSharedTemplateStaleFile(t *testing.T) {
	e := newEnv(t)
	p, dir := sharedEnv(t, e, map[string]string{"http/a.conf": "# a\n"})
	file := filepath.Join(dir, "http/a.conf")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	one := pipeline.Target{Domains: []model.Domain{"a.test"}}
	if rep, err := p.Rebuild(context.Background(), one); err != nil || len(rep.KeptTemplates) > 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if e.liveFile("http/a.conf") != "# a\n" || strings.Contains(e.liveFile("nginx.conf"), "http/a.conf") {
		t.Fatal("the test needs the unused file in the live set")
	}
	// The same text comes back, and now nginx refuses it.
	e.nginx.refuse = func(set string) string {
		if strings.Contains(readFile(filepath.Join(set, "nginx.conf")), "include http/a.conf;") {
			return "nginx: [emerg] refused"
		}
		return ""
	}
	writeTemplate(t, dir, "http/a.conf", "# a\n")
	blockKept(t, e, p, "http/a.conf", "it is left out")
	if strings.Contains(e.liveFile("nginx.conf"), "http/a.conf") {
		t.Error("the unused text is taken for the last working one")
	}
}
