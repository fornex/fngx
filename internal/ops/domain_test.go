// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// Every field of the domain page is a per-domain field of the server page,
// so TestFieldsMatchModel covers it.
func TestDomainPageFields(t *testing.T) {
	server := map[string]bool{}
	for _, g := range ServerPage() {
		for _, f := range g.Fields {
			if _, ok := f.Setting(); ok {
				server[f.Key] = true
			}
		}
	}
	for _, g := range DomainPage() {
		for _, f := range g.Fields {
			if !server[f.Key] {
				t.Errorf("%s is not a per-domain field of the server page", f.Key)
			}
		}
	}
}

// U-2: a domain change is saved and rebuilds only that domain.
func TestChangeDomain(t *testing.T) {
	c := newFakeCore(t)
	d := model.Domain("alice.example")
	st, err := LoadDomain(ctx, c, d)
	if err != nil {
		t.Fatal(err)
	}
	if st.User != "alice" || st.Effective.Mode.Value != model.ModeProxy {
		t.Fatalf("state = %+v", st)
	}
	form := url.Values{"mode": {"hybrid"}, "proxy_read_timeout": {"120"}}
	edits, errs := LayerEdits(form, DomainPage())
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	res, err := ChangeDomain(ctx, c, d, st.Version, edits, time.Second)
	if err != nil || !res.Changed {
		t.Fatalf("ChangeDomain = %+v, %v", res, err)
	}
	if got := c.targets[len(c.targets)-1]; got.All || !slices.Equal(got.Domains, []model.Domain{d}) {
		t.Errorf("target = %+v", got)
	}
	layer, _ := c.st.LoadDomain(d)
	if *layer.Mode != model.ModeHybrid || *layer.ProxyReadTimeout != 120 {
		t.Errorf("layer = %+v", layer)
	}
	// The form was built on the old layer: refused.
	if _, err := ChangeDomain(ctx, c, d, st.Version, edits, time.Second); !errors.Is(err, ErrConflict) {
		t.Errorf("stale version: %v, want ErrConflict", err)
	}
	// The mode of a domain cannot be removed (M-4).
	st, _ = LoadDomain(ctx, c, d)
	_, err = ChangeDomain(ctx, c, d, st.Version, []Edit{{Key: "mode"}}, time.Second)
	var ee *EditError
	if !errors.As(err, &ee) || ee.Fields["mode"] == nil {
		t.Errorf("removing the mode: %v", err)
	}
	// An invalid value is refused before anything is saved.
	_, err = ChangeDomain(ctx, c, d, st.Version, []Edit{{Key: "proxy_read_timeout", Value: json.RawMessage("0")}}, time.Second)
	if !errors.As(err, &ee) || ee.Fields["proxy_read_timeout"] == nil {
		t.Errorf("invalid timeout: %v", err)
	}
	// A rebuild that does not apply undoes the change (A-5).
	c.fail = errors.New("nginx: [emerg] test failure")
	res, err = ChangeDomain(ctx, c, d, st.Version, []Edit{{Key: "mode", Value: json.RawMessage(`"nginx"`)}}, time.Second)
	if !errors.Is(err, pipeline.ErrNotApplied) || !res.Reverted {
		t.Errorf("failed rebuild: %+v, %v", res, err)
	}
	if layer, _ := c.st.LoadDomain(d); *layer.Mode != model.ModeHybrid {
		t.Errorf("mode after the undo = %s", *layer.Mode)
	}
}

// A-6: a change waits for the lock only so long, then gives up without
// changing anything.
func TestChangeDomainBusy(t *testing.T) {
	c := newFakeCore(t)
	d := model.Domain("alice.example")
	st, _ := LoadDomain(ctx, c, d)
	<-c.lock // another operation holds the lock
	start := time.Now()
	res, err := ChangeDomain(ctx, c, d, st.Version, []Edit{{Key: "mode", Value: json.RawMessage(`"nginx"`)}}, 50*time.Millisecond)
	if !errors.Is(err, ErrBusy) || res.Changed {
		t.Fatalf("ChangeDomain = %+v, %v; want ErrBusy", res, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("waited too long")
	}
	if layer, _ := c.st.LoadDomain(d); *layer.Mode != model.ModeProxy {
		t.Errorf("mode changed while busy: %s", *layer.Mode)
	}
}

func TestLoadDomainUnknown(t *testing.T) {
	c := newFakeCore(t)
	for _, d := range []model.Domain{"new.alice.example", "nowhere.example"} {
		if _, err := LoadDomain(ctx, c, d); !errors.Is(err, pipeline.ErrUnknownDomain) {
			t.Errorf("%s: %v, want ErrUnknownDomain", d, err)
		}
	}
	if err := c.st.SaveDomain("nowhere.example", model.Settings{}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDomain(ctx, c, "nowhere.example"); !errors.Is(err, pipeline.ErrUnknownDomain) {
		t.Errorf("not in cPanel: %v, want ErrUnknownDomain", err)
	}
	if _, err := LoadDomain(ctx, c, "bad name"); err == nil {
		t.Error("invalid name accepted")
	}
}

// U-2: the list has every domain with its kind, parked domains and
// effective settings.
func TestListDomains(t *testing.T) {
	c := newFakeCore(t)
	if err := c.st.SaveServer(model.Server{Defaults: model.Settings{PHPVersion: ptr(model.PHPVersion("ea-php83"))}}); err != nil {
		t.Fatal(err)
	}
	rows, err := ListDomains(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	by := map[model.Domain]DomainRow{}
	for _, r := range rows {
		names = append(names, string(r.Name))
		by[r.Name] = r
	}
	if want := []string{"addon.example", "alice.example", "blog.alice.example", "bob.example", "new.alice.example"}; !slices.Equal(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
	a := by["alice.example"]
	if a.Kind != render.KindMain || !slices.Equal(a.Parked, []model.Domain{"parked.example"}) || a.Mode != model.ModeProxy || a.PHPVersion != "ea-php83" || !a.Registered {
		t.Errorf("alice.example = %+v", a)
	}
	if r := by["addon.example"]; r.Kind != render.KindAddon || len(r.Parked) != 0 {
		t.Errorf("addon.example = %+v", r)
	}
	if r := by["new.alice.example"]; r.Registered {
		t.Errorf("unregistered domain = %+v", r)
	}
	if r := by["bob.example"]; !r.Suspended {
		t.Errorf("bob.example = %+v", r)
	}
}

func TestPage(t *testing.T) {
	var rows []DomainRow
	for i := range 120 {
		k := render.KindMain
		if i%3 == 0 {
			k = render.KindSub
		}
		rows = append(rows, DomainRow{Name: model.Domain(strings.Repeat("a", i%5+1) + ".example"), User: "u", Kind: k, Registered: true, Mode: model.ModeProxy})
	}
	out, page, total, pages := Page(rows, DomainFilter{}, 3, 50)
	if len(out) != 20 || page != 3 || total != 120 || pages != 3 {
		t.Errorf("page 3: %d rows, page %d, total %d, pages %d", len(out), page, total, pages)
	}
	if _, page, _, _ := Page(rows, DomainFilter{}, 99, 50); page != 3 {
		t.Errorf("page beyond the last = %d", page)
	}
	if _, _, total, _ := Page(rows, DomainFilter{Kind: render.KindSub}, 1, 50); total != 40 {
		t.Errorf("subdomains = %d", total)
	}
	if _, _, total, _ := Page(rows, DomainFilter{Mode: model.ModeNginx}, 1, 50); total != 0 {
		t.Errorf("nginx mode = %d", total)
	}
	f := DomainFilter{Query: " AAAAA "}
	if _, _, total, pages := Page(rows, f, 1, 50); total != 24 || pages != 1 {
		t.Errorf("query: total %d, pages %d", total, pages)
	}
	if out, page, total, pages := Page(nil, DomainFilter{}, 1, 50); len(out) != 0 || page != 1 || total != 0 || pages != 1 {
		t.Errorf("empty: %v %d %d %d", out, page, total, pages)
	}
	if !(DomainFilter{Query: "parked"}).Match(DomainRow{Name: "x.example", Parked: []model.Domain{"parked.example"}}) {
		t.Error("query does not match a parked domain")
	}
}

// A change whose timer fires just as the lock is taken either runs to its
// end or reports ErrBusy having changed nothing; never both (found in
// review).
func TestChangeDomainBusyRace(t *testing.T) {
	c := newFakeCore(t)
	c.beforeChange = 30 * time.Microsecond
	d := model.Domain("alice.example")
	for i := range 200 {
		st, _ := LoadDomain(ctx, c, d)
		before := *st.Layer.Mode
		// Always ask for the other mode, so that a change shows; asking
		// for the mode the domain already has would look applied after a
		// busy run.
		want := model.ModeNginx
		if before == model.ModeNginx {
			want = model.ModeProxy
		}
		wait := time.Duration(i%4) * 50 * time.Microsecond
		if i%2 == 1 {
			// Another operation holds the lock and lets it go around the
			// moment the wait ends, so the timer and the lock race.
			<-c.lock
			time.AfterFunc(wait+time.Duration(i%3-1)*20*time.Microsecond, func() { c.lock <- struct{}{} })
		}
		res, err := ChangeDomain(ctx, c, d, st.Version, []Edit{{Key: "mode", Value: json.RawMessage(`"` + want + `"`)}}, wait)
		if i%2 == 1 && errors.Is(err, ErrBusy) {
			// Let the other operation finish before the next run.
			<-c.lock
			c.lock <- struct{}{}
		}
		layer, _ := c.st.LoadDomain(d)
		switch {
		case err == nil:
			if *layer.Mode != want || !res.Changed {
				t.Fatalf("run %d: success but mode %s, changed %v", i, *layer.Mode, res.Changed)
			}
		case errors.Is(err, ErrBusy):
			if res.Changed || *layer.Mode != before {
				t.Fatalf("run %d: busy but changed (mode %s -> %s, changed %v)", i, before, *layer.Mode, res.Changed)
			}
		default:
			t.Fatalf("run %d: %v", i, err)
		}
	}
}
