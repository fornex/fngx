// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
			write := func(n, text string) {
				t.Helper()
				p := filepath.Join(dir, n)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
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
			res, err := p.Change(context.Background(), pipeline.Target{Domains: []model.Domain{"b.test"}},
				func(st *store.Store) (func(*store.Store) error, error) {
					d, err := st.LoadDomain("b.test")
					if err != nil {
						return nil, err
					}
					d.Blocked = new(true)
					return func(*store.Store) error { return nil }, st.SaveDomain("b.test", d)
				})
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
