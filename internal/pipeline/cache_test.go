// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// TestRebuildCache_C2: the server's cache switch from the settings store
// reaches the generator, and only the allowed kind is generated.
func TestRebuildCache_C2(t *testing.T) {
	e := newEnv(t)
	on := true
	srv := model.Server{Cache: model.ServerCache{Proxy: &on}}
	if err := e.store.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	for d, m := range map[model.Domain]model.Mode{"a.test": model.ModeNginx, "b.test": model.ModeProxy} {
		if err := e.store.SaveDomain(d, model.Settings{Mode: &m, Cache: &on}); err != nil {
			t.Fatal(err)
		}
	}
	rep := e.mustRun(baseFixture(), pipeline.Target{All: true})
	if !rep.OK() {
		t.Fatalf("report: %+v", rep)
	}
	if !strings.Contains(e.liveFile("domains/b.test/cache.conf"), "proxy_cache ") {
		t.Error("proxy cache of b.test missing")
	}
	if strings.Contains(e.liveFile("vhosts/a.test.conf"), "cache") {
		t.Error("a.test got a cache although the server does not allow the FastCGI cache")
	}
}
