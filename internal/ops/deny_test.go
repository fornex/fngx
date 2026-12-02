// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// U-3, N-6: addresses are read in canonical form; a bad one is an error.
func TestParseBlocks_U3(t *testing.T) {
	got, err := ParseBlocks("192.0.2.7/24, 198.51.100.1\n2001:db8::1\t192.0.2.0/24 ")
	want := []model.IPBlock{"192.0.2.0/24", "198.51.100.1", "2001:db8::1"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := ParseBlocks("192.0.2.1 nonsense ::ffff:192.0.2.1"); err == nil || !strings.Contains(err.Error(), "nonsense") {
		t.Errorf("err = %v", err)
	}
}

// Decision 66: add, remove and search a list.
func TestEditSearchBlocks_U3(t *testing.T) {
	list := []model.IPBlock{"192.0.2.0/24", "198.51.100.1"}
	out, changed := EditBlocks(list, []model.IPBlock{"198.51.100.1", "203.0.113.5"}, []model.IPBlock{"192.0.2.0/24"})
	if !changed || !slices.Equal(out, []model.IPBlock{"198.51.100.1", "203.0.113.5"}) {
		t.Errorf("%v %v", out, changed)
	}
	if _, changed := EditBlocks(list, list, nil); changed {
		t.Error("adding present entries changed the list")
	}
	if got := SearchBlocks(list, "192.0.2.77"); !slices.Equal(got, []model.IPBlock{"192.0.2.0/24"}) {
		t.Errorf("address search %v", got)
	}
	if got := SearchBlocks(list, "100."); !slices.Equal(got, []model.IPBlock{"198.51.100.1"}) {
		t.Errorf("text search %v", got)
	}
	if got := SearchBlocks(list, " "); len(got) != 2 {
		t.Errorf("empty search %v", got)
	}
}

// Row 26, U-3: the server list is edited through server edits (a job);
// removing the last entry removes the key.
func TestServerDenyEdits_U3(t *testing.T) {
	c := newFakeCore(t)
	edits, err := ServerDenyEdits(model.Server{}, []model.IPBlock{"192.0.2.1"}, nil)
	if err != nil || len(edits) != 1 || edits[0].Key != ServerDenyKey {
		t.Fatalf("%v %v", edits, err)
	}
	if _, err := ChangeServer(ctx, c, Version(model.Server{}), edits); err != nil {
		t.Fatal(err)
	}
	srv, _ := c.st.LoadServer()
	if !slices.Equal(ServerDeny(srv), []model.IPBlock{"192.0.2.1"}) {
		t.Fatalf("deny %v", ServerDeny(srv))
	}
	if edits, err := ServerDenyEdits(srv, []model.IPBlock{"192.0.2.1"}, nil); err != nil || edits != nil {
		t.Errorf("no change: %v %v", edits, err)
	}
	edits, _ = ServerDenyEdits(srv, nil, []model.IPBlock{"192.0.2.1"})
	if _, err := ChangeServer(ctx, c, Version(srv), edits); err != nil {
		t.Fatal(err)
	}
	srv, _ = c.st.LoadServer()
	if srv.Firewall.Deny != nil {
		t.Errorf("deny %v", *srv.Firewall.Deny)
	}
}

// Row 26, U-3: a domain's list changes at once and only that domain is
// rebuilt; a failed rebuild puts it back (A-5); the size limit holds.
func TestChangeDomainDeny_U3(t *testing.T) {
	c := newFakeCore(t)
	d := model.Domain("alice.example")
	res, err := ChangeDomainDeny(ctx, c, d, "", []model.IPBlock{"192.0.2.1", "2001:db8::/32"}, nil, time.Second)
	if err != nil || !res.Changed {
		t.Fatalf("%+v %v", res, err)
	}
	if got := c.targets[len(c.targets)-1]; got.All || !slices.Equal(got.Domains, []model.Domain{d}) {
		t.Errorf("target %+v", got)
	}
	s, _ := c.st.LoadDomain(d)
	if got, ok := DomainDeny(s); !ok || len(got) != 2 || s.Mode == nil {
		t.Fatalf("layer %+v", s)
	}
	if res, err := ChangeDomainDeny(ctx, c, d, "", []model.IPBlock{"192.0.2.1"}, nil, time.Second); err != nil || res.Changed {
		t.Errorf("no change: %+v %v", res, err)
	}
	if _, err := ChangeDomainDeny(ctx, c, d, "stale", nil, []model.IPBlock{"192.0.2.1"}, time.Second); !errors.Is(err, ErrConflict) {
		t.Errorf("stale version: %v", err)
	}
	c.fail = errors.New("nginx -t failed")
	if _, err := ChangeDomainDeny(ctx, c, d, "", nil, []model.IPBlock{"192.0.2.1"}, time.Second); !errors.Is(err, pipeline.ErrNotApplied) {
		t.Errorf("failed rebuild: %v", err)
	}
	c.fail = nil
	s, _ = c.st.LoadDomain(d)
	if got, _ := DomainDeny(s); len(got) != 2 {
		t.Errorf("not reverted: %v", got)
	}
	if _, err := ChangeDomainDeny(ctx, c, d, "", nil, []model.IPBlock{"192.0.2.1", "2001:db8::/32"}, time.Second); err != nil {
		t.Fatal(err)
	}
	if s, _ = c.st.LoadDomain(d); s.Deny != nil {
		t.Errorf("empty list kept: %v", *s.Deny)
	}
	var many []model.IPBlock
	for i := range model.MaxDomainDeny + 1 {
		b, _ := model.ParseIPBlock(fmt.Sprintf("10.0.%d.%d", i/256, i%256))
		many = append(many, b)
	}
	if _, err := ChangeDomainDeny(ctx, c, d, "", many, nil, time.Second); err == nil {
		t.Error("over the limit accepted")
	}
}

// Row 26: a domain's own list replaces the inherited one, so it starts
// from it; emptied, it stays empty; a locked list is not changed.
func TestChangeDomainDenyInherited_U3(t *testing.T) {
	c := newFakeCore(t)
	d := model.Domain("alice.example")
	inherited := []model.IPBlock{"192.0.2.1", "192.0.2.2"}
	if err := c.st.SaveServer(model.Server{Defaults: model.Settings{FirewallSettings: model.FirewallSettings{Deny: &inherited}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ChangeDomainDeny(ctx, c, d, "", []model.IPBlock{"203.0.113.1"}, nil, time.Second); err != nil {
		t.Fatal(err)
	}
	s, _ := c.st.LoadDomain(d)
	if got, own := DomainDeny(s); !own || !slices.Equal(got, []model.IPBlock{"192.0.2.1", "192.0.2.2", "203.0.113.1"}) {
		t.Fatalf("own list %v %v", got, own)
	}
	if _, err := ChangeDomainDeny(ctx, c, d, "", nil, []model.IPBlock{"192.0.2.1", "192.0.2.2", "203.0.113.1"}, time.Second); err != nil {
		t.Fatal(err)
	}
	s, _ = c.st.LoadDomain(d)
	if got, own := DomainDeny(s); !own || len(got) != 0 {
		t.Fatalf("emptied list %v %v", got, own)
	}
	srv, _ := c.st.LoadServer()
	srv.Access = map[model.Field]model.Access{model.FieldFwDeny: model.AccessLocked}
	if err := c.st.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	if _, err := ChangeDomainDeny(ctx, c, d, "", []model.IPBlock{"203.0.113.2"}, nil, time.Second); !errors.Is(err, ErrDenyLocked) {
		t.Errorf("locked: %v", err)
	}
	if _, err := ChangeDomainDeny(ctx, c, "nobody.example", "", []model.IPBlock{"203.0.113.2"}, nil, time.Second); !errors.Is(err, pipeline.ErrUnknownDomain) {
		t.Errorf("unknown: %v", err)
	}
}

// T-6, U-5: the admin's rules of a domain are saved and the domain
// rebuilt; a failed rebuild restores the rules; a stale form is refused.
func TestChangeAdminRules_U5(t *testing.T) {
	c := newFakeCore(t)
	rules := adminrules.Open(t.TempDir())
	d := model.Domain("alice.example")
	r := render.AdminRules{HTTPSInclude: "add_header X-Test 1;\n"}
	res, err := ChangeAdminRules(ctx, c, rules, d, Version(render.AdminRules{}), r, time.Second)
	if err != nil || !res.Changed || !slices.Equal(c.targets[len(c.targets)-1].Domains, []model.Domain{d}) {
		t.Fatalf("%+v %v", res, err)
	}
	if got, _ := rules.Load(d); got != r {
		t.Fatalf("saved %+v", got)
	}
	if _, err := ChangeAdminRules(ctx, c, rules, d, Version(render.AdminRules{}), render.AdminRules{}, time.Second); !errors.Is(err, ErrConflict) {
		t.Errorf("stale: %v", err)
	}
	c.fail = errors.New("nginx -t failed")
	bad := render.AdminRules{HTTPRewrite: "rewrite ^ broken"}
	if res, err := ChangeAdminRules(ctx, c, rules, d, Version(r), bad, time.Second); !errors.Is(err, pipeline.ErrNotApplied) || !res.Reverted {
		t.Errorf("failed: %+v %v", res, err)
	}
	if got, _ := rules.Load(d); got != r {
		t.Errorf("not restored: %+v", got)
	}
	if _, err := ChangeAdminRules(ctx, c, rules, d, "", render.AdminRules{HTTPInclude: strings.Repeat("x", adminrules.MaxSize+1)}, time.Second); err == nil {
		t.Error("too large accepted")
	}
	if _, err := RulePart(&r, "other"); err == nil {
		t.Error("unknown part")
	}
}
