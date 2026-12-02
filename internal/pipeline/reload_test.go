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

	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// U-4: with Reload, a template saved by a change function is rendered by
// the same operation; a template that does not parse fails it and the
// change is undone.
func TestChangeReloadsTemplates_U4(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Join(e.dir, "templates")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src := baseFixture().source(t)
	r, err := render.New(render.Config{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := pipeline.New(pipeline.Config{
		Store: e.store, Source: src, Extras: src, Renderer: r, Server: render.DefaultServer(),
		Engine: e.engine, Logger: slog.New(slog.NewJSONHandler(lockedWriter{e.jmu, e.journal}, nil)),
		Reload: func() (*render.Renderer, error) { return render.New(render.Config{Custom: os.DirFS(dir)}) },
	})
	if err != nil {
		t.Fatal(err)
	}
	builtin, err := render.Builtin("proxy.conf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "proxy.conf.tmpl")
	write := func(text string) pipeline.ChangeFunc {
		return func(*store.Store) (func(*store.Store) error, error) {
			if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
				return nil, err
			}
			return func(*store.Store) error { return os.Remove(name) }, nil
		}
	}
	res, err := p.Change(context.Background(), pipeline.Target{All: true}, write("# admin template\n"+string(builtin)))
	if err != nil || !res.Changed {
		t.Fatalf("change: %+v %v", res, err)
	}
	if !strings.Contains(e.liveFile("vhosts/b.test.conf"), "# admin template") {
		t.Errorf("custom template not rendered:\n%s", e.liveFile("vhosts/b.test.conf"))
	}
	res, err = p.Change(context.Background(), pipeline.Target{All: true}, write("{{ broken"))
	if !errors.Is(err, pipeline.ErrNotApplied) || !res.Reverted {
		t.Fatalf("broken: %+v %v", res, err)
	}
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Errorf("broken template kept: %v", err)
	}
}
