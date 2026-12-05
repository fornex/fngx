// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// setServer saves a server layer made of edits.
func setServer(t *testing.T, c *fakeCore, edits ...Edit) {
	t.Helper()
	srv, err := EditServer(model.Server{}, edits)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.st.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
}

func raw(s string) json.RawMessage { return json.RawMessage(s) }

var choices = ClientChoices{PHPVersions: []model.PHPVersion{"ea-php82", "ea-php83"}, Templates: []model.TemplateName{"wordpress"}}

// clientEdit loads d as u and applies the edits as the client.
func clientEdit(t *testing.T, c *fakeCore, u model.User, d model.Domain, edits ...Edit) (*pipeline.ChangeResult, error) {
	t.Helper()
	version := ""
	if layer, err := c.st.LoadDomain(d); err == nil {
		version = Version(layer)
	}
	return ChangeClientDomain(ctx, c, u, d, version, edits, choices, time.Second)
}

// U-8: the client lists only own domains.
func TestClientDomains(t *testing.T) {
	c := newFakeCore(t)
	rows, err := ClientDomains(ctx, c, "alice")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range rows {
		if r.User != "alice" {
			t.Errorf("row of %s in alice's list", r.User)
		}
		names = append(names, string(r.Name))
	}
	if got := strings.Join(names, " "); got != "addon.example alice.example blog.alice.example new.alice.example" {
		t.Errorf("domains = %s", got)
	}
	if _, err := ClientDomains(ctx, c, "nobody"); !errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("unknown account: %v", err)
	}
	if _, err := ClientDomains(ctx, c, "../alice"); err == nil {
		t.Error("invalid account name accepted")
	}
}

// A-7: a client never reads a domain that is not a primary domain of the
// account, and cannot tell another account's domain from a missing one.
func TestLoadClientDomainOwner(t *testing.T) {
	c := newFakeCore(t)
	if ds, err := LoadClientDomain(ctx, c, "alice", "alice.example"); err != nil || ds.User != "alice" {
		t.Fatalf("own domain: %+v, %v", ds, err)
	}
	for _, d := range []model.Domain{
		"bob.example",       // another account
		"missing.example",   // nobody's
		"parked.example",    // an alias, not a primary name
		"www.alice.example", // ditto
		"new.alice.example", // no settings file
		"../../etc/passwd",  // not a name
		"ALICE.EXAMPLE",     // not in canonical form
		"alice.example.",    // ditto
		"",                  // empty
		model.Domain(strings.Repeat("a.", 200) + "example"),
	} {
		_, err := LoadClientDomain(ctx, c, "alice", d)
		if !errors.Is(err, ErrNoDomain) {
			t.Errorf("%q: %v, want ErrNoDomain", d, err)
		}
	}
}

// U-8: a client change of an own domain is applied to that domain only.
func TestChangeClientDomain(t *testing.T) {
	c := newFakeCore(t)
	res, err := clientEdit(t, c, "alice", "alice.example",
		Edit{Key: "mode", Value: raw(`"nginx"`)}, Edit{Key: "php_version", Value: raw(`"ea-php83"`)},
		Edit{Key: "app_template", Value: raw(`"wordpress"`)}, Edit{Key: "autoindex", Value: raw("true")},
		Edit{Key: "www_redirect", Value: raw(`"to_bare"`)}, Edit{Key: "fw_req_ip", Value: raw("true")})
	if err != nil || !res.Changed {
		t.Fatalf("change = %+v, %v", res, err)
	}
	if got := c.targets[len(c.targets)-1]; got.All || len(got.Domains) != 1 || got.Domains[0] != "alice.example" {
		t.Errorf("target = %+v", got)
	}
	layer, _ := c.st.LoadDomain("alice.example")
	if *layer.Mode != model.ModeNginx || *layer.PHPVersion != "ea-php83" || *layer.AppTemplate != "wordpress" || !*layer.Autoindex {
		t.Errorf("layer = %+v", layer)
	}
}

// A-7: a client cannot change another account's domain; nothing is
// queued for it, not even a wait for the lock.
func TestChangeClientDomainOtherAccount(t *testing.T) {
	c := newFakeCore(t)
	before, _ := c.st.LoadDomain("bob.example")
	for _, d := range []model.Domain{"bob.example", "missing.example", "parked.example", "../bob.example"} {
		_, err := ChangeClientDomain(ctx, c, "alice", d, Version(before), []Edit{{Key: "mode", Value: raw(`"nginx"`)}}, choices, time.Second)
		if !errors.Is(err, ErrNoDomain) {
			t.Errorf("%s: %v, want ErrNoDomain", d, err)
		}
	}
	if len(c.targets) != 0 {
		t.Errorf("targets = %+v", c.targets)
	}
	after, _ := c.st.LoadDomain("bob.example")
	if Version(after) != Version(before) {
		t.Error("bob's domain changed")
	}
}

// customer decision 38: a suspended account changes nothing.
func TestChangeClientDomainSuspended(t *testing.T) {
	c := newFakeCore(t)
	if _, err := clientEdit(t, c, "bob", "bob.example", Edit{Key: "mode", Value: raw(`"nginx"`)}); !errors.Is(err, ErrSuspended) {
		t.Errorf("suspended: %v", err)
	}
}

// U-1, A-7: a locked field and a field of the admin are neither shown to
// the client nor accepted from it.
func TestChangeClientDomainAccess(t *testing.T) {
	c := newFakeCore(t)
	setServer(t, c, Edit{Key: "access.mode", Value: raw(`"locked"`)}, Edit{Key: "access.autoindex", Value: raw(`"admin"`)})
	srv, _ := c.st.LoadServer()
	for _, tab := range ClientTabs {
		groups, ok := ClientTab(srv, tab)
		if !ok {
			t.Fatalf("tab %s missing", tab)
		}
		for _, g := range groups {
			for _, f := range g.Fields {
				mf, _ := f.Setting()
				if a := srv.AccessFor(mf); a != model.AccessClient {
					t.Errorf("tab %s shows %s with access %s", tab, f.Key, a)
				}
				switch f.Key {
				case "mode", "autoindex", "proxy_read_timeout", "userdir", "cache_valid", "state_blocked":
					t.Errorf("tab %s shows %s", tab, f.Key)
				}
			}
		}
	}
	if _, ok := ClientTab(srv, "server"); ok {
		t.Error("unknown tab accepted")
	}
	for _, e := range []Edit{
		{Key: "mode", Value: raw(`"nginx"`)},           // locked
		{Key: "autoindex", Value: raw("true")},         // admin
		{Key: "proxy_read_timeout", Value: raw("120")}, // admin by default (U-2)
		{Key: "userdir", Value: raw("true")},           // admin by default
		{Key: "cache_valid", Value: raw(`"1h"`)},       // admin by default
		{Key: "fpm_max_children", Value: raw("500")},   // not a client field at all
		{Key: "state_blocked", Value: raw("false")},    // the billing's (U-15)
		{Key: "php_admin_ini", Value: raw(`["a=b"]`)},  // root's php.ini list
		{Key: "access.mode", Value: raw(`"client"`)},   // a server key
		{Key: "defaults.mode", Value: raw(`"nginx"`)},  // ditto
		{Key: "version", Value: raw("1")},              // the file format
		{Key: "nonsense", Value: raw("1")},             // unknown
		{Key: "fw_req_ip.x", Value: raw("1")},          // nested key
	} {
		before, _ := c.st.LoadDomain("alice.example")
		_, err := clientEdit(t, c, "alice", "alice.example", e)
		if !errors.Is(err, model.ErrNotPermitted) {
			t.Errorf("%s: %v, want ErrNotPermitted", e.Key, err)
		}
		after, _ := c.st.LoadDomain("alice.example")
		if Version(after) != Version(before) {
			t.Errorf("%s: layer changed", e.Key)
		}
	}
	// One forged key refuses the whole change.
	_, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "hotlink", Value: raw("true")}, Edit{Key: "autoindex", Value: raw("true")})
	if !errors.Is(err, model.ErrNotPermitted) {
		t.Errorf("mixed edits: %v", err)
	}
	if layer, _ := c.st.LoadDomain("alice.example"); layer.Hotlink != nil {
		t.Error("hotlink saved with a refused edit")
	}
}

// A-7: an access level lowered after the page was loaded applies to the
// change that follows: the check reads the server layer under the lock.
func TestChangeClientDomainAccessChangedMeanwhile(t *testing.T) {
	c := newFakeCore(t)
	srv, _ := c.st.LoadServer()
	groups, _ := ClientTab(srv, TabModules)
	edits, errs := LayerEdits(url.Values{"hotlink": {"on"}}, groups)
	if len(errs) > 0 || len(edits) != 1 {
		t.Fatalf("edits = %v, %v", edits, errs)
	}
	setServer(t, c, Edit{Key: "access.hotlink", Value: raw(`"locked"`)})
	if _, err := clientEdit(t, c, "alice", "alice.example", edits...); !errors.Is(err, model.ErrNotPermitted) {
		t.Errorf("hotlink after lock: %v", err)
	}
}

// C-2, decision 42: what the server does not allow, the client cannot
// switch on, even with client access.
func TestChangeClientDomainServerAllows(t *testing.T) {
	c := newFakeCore(t)
	if _, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "cache", Value: raw("true")}); !errors.Is(err, model.ErrNotPermitted) {
		t.Errorf("cache without a server cache kind: %v", err)
	}
	setServer(t, c, Edit{Key: "cache.proxy", Value: raw("true")})
	if _, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "cache", Value: raw("true")}); err != nil {
		t.Errorf("cache with the proxy cache allowed: %v", err)
	}
}

// N-6: forged and oversized values are refused by the model or the
// offered choices, and nothing is saved.
func TestChangeClientDomainForgedValues(t *testing.T) {
	c := newFakeCore(t)
	long := strings.Repeat("x", 1<<20)
	for _, e := range []Edit{
		{Key: "mode", Value: raw(`"standalone"`)},
		{Key: "mode", Value: raw(`["nginx"]`)},
		{Key: "php_version", Value: raw(`"ea-php99"`)},          // not set up
		{Key: "php_version", Value: raw(`"../../bin/sh"`)},      // not a name
		{Key: "app_template", Value: raw(`"joomla"`)},           // not offered
		{Key: "app_template", Value: raw(`"../../etc/passwd"`)}, // not a name
		{Key: "app_template", Value: raw(`"` + long + `"`)},
		{Key: "fw_req_ip_burst", Value: raw("-1")},
		{Key: "fw_req_ip_burst", Value: raw("99999999999999999999")},
		{Key: "fw_methods", Value: raw(`["GET\nPOST"]`)},
		{Key: "fw_methods", Value: raw(`["` + long + `"]`)},
		{Key: "www_redirect", Value: raw(`"to_evil"`)},
		{Key: "static_expires", Value: raw(`"1h; include /etc/shadow"`)},
		{Key: "autoindex", Value: raw(`"yes"`)},
	} {
		before, _ := c.st.LoadDomain("alice.example")
		_, err := clientEdit(t, c, "alice", "alice.example", e)
		if err == nil {
			t.Errorf("%s=%.40s accepted", e.Key, e.Value)
			continue
		}
		after, _ := c.st.LoadDomain("alice.example")
		if Version(after) != Version(before) {
			t.Errorf("%s: layer changed", e.Key)
		}
	}
	if len(c.targets) == 0 {
		t.Fatal("no change ran")
	}
	// A value already set stays even when it is no longer offered.
	php := model.PHPVersion("ea-php74")
	if err := c.st.SaveDomain("alice.example", model.Settings{Mode: ptr(model.ModeNginx), PHPVersion: &php}); err != nil {
		t.Fatal(err)
	}
	if _, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "php_version", Value: raw(`"ea-php74"`)}, Edit{Key: "hotlink", Value: raw("true")}); err != nil {
		t.Errorf("unchanged old PHP version: %v", err)
	}
	if _, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "app_template", Value: raw(`"none"`)}); err != nil {
		t.Errorf("template none: %v", err)
	}
}

// M-4, A-6: the client cannot remove the mode, and a form built on an old
// layer is refused.
func TestChangeClientDomainModeAndConflict(t *testing.T) {
	c := newFakeCore(t)
	var ee *EditError
	if _, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "mode"}); !errors.As(err, &ee) || ee.Fields["mode"] == nil {
		t.Errorf("removing the mode: %v", err)
	}
	layer, _ := c.st.LoadDomain("alice.example")
	old := Version(layer)
	if _, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "hotlink", Value: raw("true")}); err != nil {
		t.Fatal(err)
	}
	_, err := ChangeClientDomain(ctx, c, "alice", "alice.example", old, []Edit{{Key: "autoindex", Value: raw("true")}}, choices, time.Second)
	if !errors.Is(err, ErrConflict) {
		t.Errorf("stale version: %v", err)
	}
	// A failed rebuild puts the layer back (A-5).
	c.failChanged = errors.New("nginx -t failed")
	layer, _ = c.st.LoadDomain("alice.example")
	res, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "autoindex", Value: raw("true")})
	if !errors.Is(err, pipeline.ErrNotApplied) || !res.Reverted {
		t.Errorf("failed rebuild: %+v, %v", res, err)
	}
	if after, _ := c.st.LoadDomain("alice.example"); Version(after) != Version(layer) {
		t.Error("layer not restored")
	}
}

// A-7: a domain that cPanel lists for two accounts is nobody's to change,
// and the refusal does not name the other account.
func TestClientDomainListedTwice(t *testing.T) {
	c := newFakeCore(t)
	fx := strings.Replace(fixtureJSON, `{"name": "bob.example", "kind": "main"`, `{"name": "alice.example", "kind": "addon"}, {"name": "bob.example", "kind": "main"`, 1)
	if err := os.WriteFile(c.fixture, []byte(fx), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := c.st.LoadDomain("alice.example")
	if _, err := LoadClientDomain(ctx, c, "alice", "alice.example"); !errors.Is(err, ErrNoDomain) || strings.Contains(err.Error(), "bob") {
		t.Errorf("load: %v", err)
	}
	_, err := ChangeClientDomain(ctx, c, "alice", "alice.example", Version(before), []Edit{{Key: "mode", Value: raw(`"nginx"`)}}, choices, time.Second)
	if !errors.Is(err, ErrNoDomain) || strings.Contains(err.Error(), "bob") || len(c.targets) != 0 {
		t.Errorf("change: %v, targets %v", err, c.targets)
	}
}

// An own domain without a settings file is not served by nginx and is not
// the client's to set up (docs/rebuild.md).
func TestChangeClientDomainUnregistered(t *testing.T) {
	c := newFakeCore(t)
	_, err := ChangeClientDomain(ctx, c, "alice", "new.alice.example", "", []Edit{{Key: "mode", Value: raw(`"nginx"`)}}, choices, time.Second)
	if !errors.Is(err, ErrNoDomain) {
		t.Errorf("unregistered: %v", err)
	}
	if _, err := c.st.LoadDomain("new.alice.example"); err == nil {
		t.Error("settings file created")
	}
}

// A form names each field once: repeated fields, more edits than fields
// and keys in another case are refused whole.
func TestChangeClientDomainEditShape(t *testing.T) {
	c := newFakeCore(t)
	before, _ := c.st.LoadDomain("alice.example")
	many := make([]Edit, 0, 1000)
	for range 1000 {
		many = append(many, Edit{Key: "autoindex", Value: raw("true")})
	}
	for name, edits := range map[string][]Edit{
		"twice":   {{Key: "autoindex", Value: raw("true")}, {Key: "autoindex", Value: raw("false")}},
		"many":    many,
		"case":    {{Key: "MODE", Value: raw(`"nginx"`)}},
		"spaced":  {{Key: " mode", Value: raw(`"nginx"`)}},
		"unicode": {{Key: "mоde", Value: raw(`"nginx"`)}}, // Cyrillic о
	} {
		_, err := clientEdit(t, c, "alice", "alice.example", edits...)
		if !errors.Is(err, ErrBadValue) && !errors.Is(err, model.ErrNotPermitted) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if after, _ := c.st.LoadDomain("alice.example"); Version(after) != Version(before) {
		t.Error("settings changed")
	}
}

// A-7: an account suspended while its change waits for the lock changes
// nothing: the check is repeated under the lock.
func TestChangeClientDomainSuspendedMeanwhile(t *testing.T) {
	c := newFakeCore(t)
	<-c.lock
	done := make(chan error, 1)
	go func() {
		_, err := clientEdit(t, c, "alice", "alice.example", Edit{Key: "mode", Value: raw(`"nginx"`)})
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	fx := strings.Replace(fixtureJSON, `{"user": "alice", "domains"`, `{"user": "alice", "suspended": true, "domains"`, 1)
	if err := os.WriteFile(c.fixture, []byte(fx), 0o600); err != nil {
		t.Fatal(err)
	}
	c.lock <- struct{}{}
	if err := <-done; !errors.Is(err, ErrSuspended) {
		t.Errorf("suspended meanwhile: %v", err)
	}
	if layer, _ := c.st.LoadDomain("alice.example"); *layer.Mode != model.ModeProxy {
		t.Error("mode changed")
	}
}
