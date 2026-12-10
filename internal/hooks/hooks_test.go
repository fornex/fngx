// SPDX-License-Identifier: GPL-3.0-or-later

package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

var now = time.Date(2026, 11, 28, 19, 40, 0, 0, time.UTC)

// A-2: the inputs observed on the test server (cPanel 134), with names
// replaced, give the right target. Note the suspend events: "user" is the
// caller, the account is in "args".
func TestParseObserved(t *testing.T) {
	tests := []struct {
		file    string
		users   []model.User
		names   []model.Domain
		domains []model.Domain
		full    bool
	}{
		{file: "whostmgr-addsubdomain.json", users: []model.User{"user1"}},
		{file: "whostmgr-park.json", users: []model.User{"user1"}, domains: []model.Domain{"addon.example.com"}},
		{file: "whostmgr-create.json", users: []model.User{"user2"}},
		{file: "whostmgr-suspend.json", users: []model.User{"user2"}},
		{file: "whostmgr-unsuspend.json", users: []model.User{"user2"}},
		{file: "whostmgr-remove.json", full: true},
		{file: "whostmgr-delsubdomain.json", users: []model.User{"user1"}, domains: []model.Domain{"shop.example.com"}},
		{file: "cpanel-deladdondomain.json", users: []model.User{"user1"}, domains: []model.Domain{"example.org"}},
		{file: "whostmgr-installssl.json", names: []model.Domain{"shop.example.com"}},
		{file: "whostmgr-delssl.json", users: []model.User{"user1"}},
		{file: "cpanel-unpark.json", users: []model.User{"user1"}},
		{file: "cpanel-install-ssl.json", users: []model.User{"user1"}},
		{file: "cpanel-changedocroot.json", users: []model.User{"user1"}},
		{file: "whostmgr-php-vhost.json", names: []model.Domain{"shop.example.com"}},
		{file: "whostmgr-php-default.json", full: true},
		{file: "cpanel-php-vhost.json", users: []model.User{"user1"}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", tt.file))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			e, err := Parse(f, now)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(e.Users, tt.users) || !slices.Equal(e.Names, tt.names) || !slices.Equal(e.Domains, tt.domains) || e.Full != tt.full || e.Reason != "" {
				t.Errorf("entry = %+v; want users %v names %v full %t", e, tt.users, tt.names, tt.full)
			}
			// Nothing of the event data but names is kept: the account
			// password and certificate keys must never reach the queue.
			data, _ := json.Marshal(e)
			for _, secret := range []string{"secret-password", "PRIVATE KEY", "MIIB"} {
				if bytes.Contains(data, []byte(secret)) {
					t.Errorf("entry keeps %q: %s", secret, data)
				}
			}
		})
	}
}

// Accounts::Modify (observed): a full reconcile, and the rename when the
// account got a new name.
func TestParseModifyRename(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "whostmgr-modify.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	e, err := Parse(f, now)
	if err != nil || !e.Full || e.Rename == nil || *e.Rename != (Rename{From: "user1", To: "user3"}) {
		t.Fatalf("entry %+v, %v", e, err)
	}
	for name, data := range map[string]string{
		"same name":   `{"user":"user1","newuser":"user1","DNS":"example.net"}`,
		"no newuser":  `{"user":"user1"}`,
		"bad name":    `{"user":"user1","newuser":"../x"}`,
		"root":        `{"user":"root","newuser":"user1"}`,
		"not strings": `{"user":1,"newuser":2}`,
	} {
		in := `{"context":{"category":"Whostmgr","event":"Accounts::Modify","stage":"post"},"data":` + data + `}`
		e, err := Parse(strings.NewReader(in), now)
		if err != nil || !e.Full || e.Rename != nil {
			t.Errorf("%s: entry %+v, %v", name, e, err)
		}
	}
	// Only the event that names a rename carries one.
	in := `{"context":{"category":"Whostmgr","event":"Accounts::Remove","stage":"post"},"data":{"user":"user1","newuser":"user3"}}`
	if e, _ := Parse(strings.NewReader(in), now); e.Rename != nil {
		t.Errorf("Remove carries a rename: %+v", e)
	}
}

// Accounts::Modify that changes only the main domain. The fixture
// whostmgr-modify-domain.json is not captured: it is the observed payload
// of whostmgr-modify.json with the name unchanged ("newuser" equals
// "user", which was observed when the name stays) and "DNS" set to the
// new main domain, the parameter of modifyacct that changes it
// (https://api.docs.cpanel.net/openapi/whm/operation/modifyacct/). The
// old main domain is in neither: the entry is a full reconcile without a
// rename, and the reconcile finds the old name itself
// (pipeline.NamesFile).
func TestParseModifyMainDomain(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "whostmgr-modify-domain.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	e, err := Parse(f, now)
	if err != nil || !e.Full || e.Rename != nil || e.Reason != "" || e.Event != "Whostmgr::Accounts::Modify" {
		t.Fatalf("entry %+v, %v", e, err)
	}
}

// The drain moves renamed accounts, in the order of the events, before it
// runs the batch; a failed move is logged and returned, and the batch
// still runs.
func TestDrainRename(t *testing.T) {
	q := newQueue(t)
	for i, r := range []Rename{{"a", "b"}, {"b", "c"}} {
		if err := q.Add(Entry{Time: now.Add(time.Duration(i) * time.Second), Event: "Whostmgr::Accounts::Modify", Full: true, Rename: &r}); err != nil {
			t.Fatal(err)
		}
	}
	var log []string
	d := &Drainer{
		Queue: q, Log: slog.New(slog.DiscardHandler),
		Rename: func(_ context.Context, r Rename) error {
			log = append(log, "rename "+string(r.From)+">"+string(r.To))
			if r.From == "b" {
				return errors.New("disk full")
			}
			return nil
		},
		Run: func(_ context.Context, b Batch) error {
			log = append(log, fmt.Sprintf("run full=%t", b.Full))
			return nil
		},
	}
	if _, err := d.Drain(context.Background()); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("drain error %v, want the failed rename", err)
	}
	if want := []string{"rename a>b", "rename b>c", "run full=true"}; !slices.Equal(log, want) {
		t.Errorf("calls %v, want %v", log, want)
	}
}

// New accounts are reported after the renames and before the batch runs,
// so that what the plugin remembers of a removed account of the same name
// is dropped first; other events with users are not.
func TestDrainCreated(t *testing.T) {
	q := newQueue(t)
	r := Rename{From: "a", To: "b"}
	for i, e := range []Entry{
		{Event: "Whostmgr::Accounts::Create", Users: []model.User{"a"}},
		{Event: "Whostmgr::Domain::park", Users: []model.User{"c"}},
		{Event: "Whostmgr::Accounts::Modify", Full: true, Rename: &r},
	} {
		e.Time = now.Add(time.Duration(i) * time.Second)
		if err := q.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	var log []string
	d := &Drainer{
		Queue: q, Log: slog.New(slog.DiscardHandler),
		Rename: func(_ context.Context, r Rename) error {
			log = append(log, "rename "+string(r.From)+">"+string(r.To))
			return nil
		},
		Created: func(_ context.Context, users []model.User) error {
			log = append(log, fmt.Sprintf("created %v", users))
			return errors.New("disk full")
		},
		Run: func(context.Context, Batch) error {
			log = append(log, "run")
			return nil
		},
	}
	if _, err := d.Drain(context.Background()); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("drain error %v", err)
	}
	if want := []string{"rename a>b", "created [a]", "run"}; !slices.Equal(log, want) {
		t.Errorf("calls %v, want %v", log, want)
	}
}

// Anything unexpected becomes a full reconcile, never a lost change.
func TestParseFallsBackToFull(t *testing.T) {
	tests := map[string]string{
		"not json":                        `<html>`,
		"unknown event":                   `{"context":{"category":"Whostmgr","event":"Accounts::Unknown","stage":"post"},"data":{"user":"user1"}}`,
		"pre stage":                       `{"context":{"category":"Whostmgr","event":"Domain::park","stage":"pre"},"data":{"user":"user1"}}`,
		"missing user":                    `{"context":{"category":"Whostmgr","event":"Domain::park","stage":"post"},"data":{}}`,
		"invalid user":                    `{"context":{"category":"Whostmgr","event":"Domain::park","stage":"post"},"data":{"user":"../etc"}}`,
		"root as user":                    `{"context":{"category":"Whostmgr","event":"Accounts::suspendacct","stage":"post"},"data":{"user":"root"}}`,
		"user not a string":               `{"context":{"category":"Whostmgr","event":"Domain::park","stage":"post"},"data":{"user":5}}`,
		"args not object":                 `{"context":{"category":"Whostmgr","event":"Accounts::suspendacct","stage":"post"},"data":{"args":"x"}}`,
		"invalid domain":                  `{"context":{"category":"Whostmgr","event":"SSL::installssl","stage":"post"},"data":{"domain":"a b"}}`,
		"empty":                           ``,
		"invalid numbered vhost":          `{"context":{"category":"Whostmgr","event":"Lang::PHP::set_vhost_versions","stage":"post"},"data":{"vhost-1":"example.com","vhost-2":"a b"}}`,
		"no vhost":                        `{"context":{"category":"Whostmgr","event":"Lang::PHP::set_vhost_versions","stage":"post"},"data":{"version":"ea-php83"}}`,
		"delsubdomain without rootdomain": `{"context":{"category":"Whostmgr","event":"Domain::delsubdomain","stage":"post"},"data":{"user":"user1","subdomain":"shop"}}`,
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			e, err := Parse(strings.NewReader(in), now)
			if err != nil {
				t.Fatal(err)
			}
			if !e.Full || e.Reason == "" || len(e.Users) > 0 || len(e.Names) > 0 {
				t.Errorf("entry = %+v; want full with a reason", e)
			}
		})
	}
}

// cPanel requires the whole input to be read; an oversized one is read to
// the end and becomes a full reconcile.
func TestParseLargeInput(t *testing.T) {
	r := &countingReader{r: io.MultiReader(strings.NewReader(`{"context":`), strings.NewReader(strings.Repeat(" ", MaxInput+10)))}
	e, err := Parse(r, now)
	if err != nil {
		t.Fatal(err)
	}
	if !e.Full || r.eof != true {
		t.Errorf("entry %+v, eof %t", e, r.eof)
	}
}

type countingReader struct {
	r   io.Reader
	eof bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if errors.Is(err, io.EOF) {
		c.eof = true
	}
	return n, err
}

// Every registered event has the fields its kind needs, and only Cpanel
// events escalate.
func TestEventsTable(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Events {
		key := e.Category + "::" + e.Name
		if seen[key] {
			t.Errorf("%s listed twice", key)
		}
		seen[key] = true
		if (e.Kind == KindFull) != (len(e.Fields) == 0) {
			t.Errorf("%s: kind %d with fields %v", key, e.Kind, e.Fields)
		}
		if e.Escalate != (e.Category == "Cpanel") {
			t.Errorf("%s: escalate %t", key, e.Escalate)
		}
	}
}

func newQueue(t *testing.T) *Queue {
	d := t.TempDir()
	return &Queue{Dir: filepath.Join(d, "queue"), Tmp: filepath.Join(d, "queue.tmp")}
}

func TestQueueRoundTrip(t *testing.T) {
	q := newQueue(t)
	if items, err := q.Take(); err != nil || len(items) != 0 {
		t.Fatalf("empty queue: %v, %v", items, err)
	}
	e1 := Entry{Time: now, Event: "Whostmgr::Domain::park", Users: []model.User{"user1"}}
	e2 := Entry{Time: now.Add(time.Second), Event: "Whostmgr::Accounts::Remove", Full: true}
	for _, e := range []Entry{e2, e1} {
		if err := q.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if ents, _ := os.ReadDir(q.Tmp); len(ents) != 0 {
		t.Errorf("temporary files left: %v", ents)
	}
	// A broken file stands for an unknown change.
	if err := os.WriteFile(filepath.Join(q.Dir, "zz-broken.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	items, err := q.Take()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || items[0].Entry.Event != e1.Event || items[1].Entry.Event != e2.Event || !items[2].Entry.Full {
		t.Fatalf("items = %+v", items)
	}
	b := Merge(items)
	if !b.Full || !slices.Equal(b.Users, []model.User{"user1"}) || len(b.Events) != 2 || len(b.Reasons) != 1 {
		t.Errorf("batch = %+v", b)
	}
	if err := q.Remove(items); err != nil {
		t.Fatal(err)
	}
	if items, _ := q.Take(); len(items) != 0 {
		t.Errorf("left: %+v", items)
	}
}

// A full queue folds new events into one full entry.
func TestQueueFull(t *testing.T) {
	q := newQueue(t)
	if err := os.MkdirAll(q.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range MaxEntries {
		if err := os.WriteFile(filepath.Join(q.Dir, fmt.Sprintf("%05d.json", i)), []byte(`{"users":["user1"]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		if err := q.Add(Entry{Time: now, Event: "Whostmgr::Domain::park", Users: []model.User{"user2"}}); err != nil {
			t.Fatal(err)
		}
	}
	items, err := q.Take()
	if err != nil {
		t.Fatal(err)
	}
	full := slices.IndexFunc(items, func(it Item) bool { return it.Entry.Full })
	if len(items) != MaxEntries+1 || full < 0 || !strings.HasSuffix(items[full].Name, "-full.json") {
		t.Errorf("%d items, full entry at %d", len(items), full)
	}
	// A rename is kept as an entry of its own: a full reconcile could not
	// recover the old name.
	for _, it := range items {
		if err := os.Remove(filepath.Join(q.Dir, it.Name)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	for i := range MaxEntries {
		if err := os.WriteFile(filepath.Join(q.Dir, fmt.Sprintf("%05d.json", i)), []byte(`{"users":["user1"]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := Rename{From: "user1", To: "user3"}
	if err := q.Add(Entry{Time: now, Event: "Whostmgr::Accounts::Modify", Full: true, Rename: &r}); err != nil {
		t.Fatal(err)
	}
	if items, err = q.Take(); err != nil {
		t.Fatal(err)
	}
	if b := Merge(items); len(b.Renames) != 1 || b.Renames[0] != r {
		t.Errorf("renames in a full queue: %v", b.Renames)
	}
}

// fakeSource: user1 owns example.com, with shop.example.com behind an
// addon; user2 owns example.net.
type fakeSource struct {
	names map[model.Domain]model.User
	users []model.User
}

func newFakeSource() *fakeSource {
	return &fakeSource{
		users: []model.User{"user1", "user2"},
		names: map[model.Domain]model.User{"example.com": "user1", "addon.example.com": "user1", "example.net": "user2"},
	}
}

func (f *fakeSource) Server(context.Context) (pipeline.ServerData, error) {
	return pipeline.ServerData{}, nil
}
func (f *fakeSource) Users(context.Context) ([]model.User, error) { return f.users, nil }
func (f *fakeSource) Account(_ context.Context, u model.User) (pipeline.Account, error) {
	if !slices.Contains(f.users, u) {
		return pipeline.Account{}, pipeline.ErrNotFound
	}
	return pipeline.Account{User: u}, nil
}
func (f *fakeSource) Owner(_ context.Context, d model.Domain) (model.User, error) {
	if d == "addon.example.com" {
		return "", pipeline.ErrNotFound // not a primary name
	}
	if u, ok := f.names[d]; ok {
		return u, nil
	}
	return "", pipeline.ErrNotFound
}

type resolverSource struct{ *fakeSource }

func (r resolverSource) NameOwner(_ context.Context, d model.Domain) (model.User, error) {
	if u, ok := r.names[d]; ok {
		return u, nil
	}
	return "", pipeline.ErrNotFound
}

func TestResolve(t *testing.T) {
	src := newFakeSource()
	tests := []struct {
		name    string
		src     pipeline.Source
		b       Batch
		all     bool
		users   []model.User
		domains []model.Domain
	}{
		{name: "users", src: src, b: Batch{Users: []model.User{"user2", "user1"}}, users: []model.User{"user1", "user2"}},
		{name: "users and domains", src: src, b: Batch{Users: []model.User{"user1"}, Domains: []model.Domain{"addon.example.com"}}, users: []model.User{"user1"}, domains: []model.Domain{"addon.example.com"}},
		{name: "full", src: src, b: Batch{Full: true, Users: []model.User{"user1"}}, all: true},
		{name: "primary name", src: src, b: Batch{Names: []model.Domain{"example.net"}}, users: []model.User{"user2"}},
		{name: "vhost name through resolver", src: resolverSource{src}, b: Batch{Names: []model.Domain{"addon.example.com"}}, users: []model.User{"user1"}},
		{name: "vhost name without resolver", src: src, b: Batch{Names: []model.Domain{"addon.example.com"}}, all: true},
		{name: "unknown account", src: src, b: Batch{Users: []model.User{"user3"}}, all: true},
		{name: "nothing", src: src, b: Batch{}, all: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, notes := Resolve(context.Background(), tt.src, tt.b)
			if got.All != tt.all || !slices.Equal(got.Users, tt.users) || !slices.Equal(got.Domains, tt.domains) || got.SkipUnknown == got.All {
				t.Errorf("target = %+v (%v); want all %t users %v", got, notes, tt.all, tt.users)
			}
			if tt.all && !tt.b.Full && len(notes) == 0 {
				t.Error("no note says why")
			}
		})
	}
}

// A-6: one round takes everything queued; events added while a batch
// runs make a second round; errors of a batch do not keep its entries.
func TestDrain(t *testing.T) {
	q := newQueue(t)
	for _, u := range []model.User{"user1", "user2", "user1"} {
		if err := q.Add(Entry{Time: now, Event: "Whostmgr::Domain::park", Users: []model.User{u}}); err != nil {
			t.Fatal(err)
		}
	}
	var batches []Batch
	var slept time.Duration
	d := &Drainer{
		Queue: q, Settle: 2 * time.Second,
		Log:   slog.New(slog.DiscardHandler),
		Sleep: func(_ context.Context, d time.Duration) error { slept += d; return nil },
		Run: func(_ context.Context, b Batch) error {
			batches = append(batches, b)
			if len(batches) == 1 {
				if err := q.Add(Entry{Time: now, Event: "Whostmgr::Accounts::Remove", Full: true}); err != nil {
					t.Fatal(err)
				}
				return errors.New("nginx -t failed")
			}
			return nil
		},
	}
	rounds, err := d.Drain(context.Background())
	if rounds != 2 || err == nil || !strings.Contains(err.Error(), "nginx -t failed") {
		t.Fatalf("rounds %d, err %v", rounds, err)
	}
	if slept != 2*time.Second {
		t.Errorf("slept %v", slept)
	}
	if !slices.Equal(batches[0].Users, []model.User{"user1", "user2"}) || batches[0].Full || !batches[1].Full {
		t.Errorf("batches = %+v", batches)
	}
	if items, _ := q.Take(); len(items) != 0 {
		t.Errorf("left: %+v", items)
	}
}

// A drain stopped during a batch keeps that batch for the next drain.
func TestDrainCancelledKeepsEntries(t *testing.T) {
	q := newQueue(t)
	if err := q.Add(Entry{Time: now, Users: []model.User{"user1"}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Drainer{Queue: q, Log: slog.New(slog.DiscardHandler), Run: func(context.Context, Batch) error {
		cancel()
		return context.Canceled
	}}
	if _, err := d.Drain(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if items, _ := q.Take(); len(items) != 1 {
		t.Errorf("items = %+v", items)
	}
}

func TestPlanRegister(t *testing.T) {
	var have []Hook
	for _, e := range Events {
		have = append(have, Hook{Category: e.Category, Event: e.Name, Stage: Stage, Escalate: e.Escalate})
	}
	if p := PlanRegister(have); !p.Empty() {
		t.Errorf("complete set: %+v", p)
	}
	broken := slices.Clone(have)
	broken[0].Stage = "pre"
	broken = append(broken, have[1], Hook{Category: "Whostmgr", Event: "Gone::event", Stage: Stage})
	broken = slices.DeleteFunc(broken, func(h Hook) bool { return h.Event == "UAPI::SSL::delete_ssl" })
	p := PlanRegister(broken)
	if len(p.Remove) != 3 || len(p.Add) != 2 {
		t.Errorf("plan = %+v", p)
	}
}

// The registered hooks are read from "manage_hooks list --output=JSON" in
// the form observed on the test server.
func TestRegistered(t *testing.T) {
	out := `{"Whostmgr":{"Domain::park":[{"hook":"/usr/local/cpanel/3rdparty/bin/fngx-hook","stage":"post","escalateprivs":"0","exectype":"script","weight":"100","id":"a"},{"hook":"/other","stage":"post","escalateprivs":"0","exectype":"script"}]},
	"Cpanel":{"UAPI::SSL::install_ssl":[{"hook":"/usr/local/cpanel/3rdparty/bin/fngx-hook","stage":"post","escalateprivs":1,"exectype":"script"}]},
	"RPM::Versions":{"exim":[{"hook":"/usr/local/cpanel/scripts/run_if_exists x","stage":"pre"}]}}`
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != DefaultManageHooks || strings.Join(args, " ") != "list --output=JSON" {
			return nil, fmt.Errorf("unexpected %s %v", name, args)
		}
		return []byte(out), nil
	}
	got, err := Registered(context.Background(), run, DefaultManageHooks, DefaultScript)
	if err != nil {
		t.Fatal(err)
	}
	want := []Hook{
		{Category: "Cpanel", Event: "UAPI::SSL::install_ssl", Stage: "post", Escalate: true},
		{Category: "Whostmgr", Event: "Domain::park", Stage: "post"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v", got)
	}
}

// Events folded into full.json while a batch runs are not deleted with
// the batch.
func TestQueueFullDuringBatch(t *testing.T) {
	q := newQueue(t)
	if err := os.MkdirAll(q.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range MaxEntries {
		if err := os.WriteFile(filepath.Join(q.Dir, fmt.Sprintf("%05d.json", i)), []byte(`{"users":["user1"]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	add := func() {
		if err := q.Add(Entry{Time: now, Event: "Whostmgr::Domain::park", Users: []model.User{"user2"}}); err != nil {
			t.Fatal(err)
		}
	}
	add()
	items, err := q.Take()
	if err != nil {
		t.Fatal(err)
	}
	add() // arrives while the batch runs
	if err := q.Remove(items); err != nil {
		t.Fatal(err)
	}
	left, err := q.Take()
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || !left[0].Entry.Full {
		t.Errorf("left = %+v; want the late full entry", left)
	}
}

// A MultiPHP change of several virtual hosts at once names them
// "vhost-1", "vhost-2" and so on (observed); every one becomes a name, in
// order (PHP-1).
func TestParseSeveralVhosts(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "whostmgr-php-vhosts.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	e, err := Parse(f, now)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Domain{"example.com", "shop.example.com"}
	if e.Full || e.Reason != "" || !slices.Equal(e.Names, want) {
		t.Errorf("entry = %+v; want names %v", e, want)
	}
	in := `{"context":{"category":"Whostmgr","event":"Lang::PHP::set_vhost_versions","stage":"post"},"data":{"vhost-2":"b.example.com","vhost-10":"c.example.com","vhost-1":"a.example.com","vhost-x":"ignored..","version":"ea-php83"}}`
	if e, _ := Parse(strings.NewReader(in), now); !slices.Equal(e.Names, []model.Domain{"a.example.com", "b.example.com", "c.example.com"}) || e.Full {
		t.Errorf("numbered order: %+v", e)
	}
}
