// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// The WHM domain list reads accounts in parallel (ops.ListDomains): every
// method may run from several goroutines at once and still calls whmapi1
// once. The tree has no host name, so Account does not depend on whether
// Server ran first, and every answer must equal a sequential read. The
// data races themselves are found by -race, which CI runs.
func TestSourceConcurrentReads(t *testing.T) {
	root := t.TempDir()
	writeScaleTree(t, root, 40)
	write(t, root, "etc/apache2/conf/httpd.conf", "Listen 0.0.0.0:81\nListen 0.0.0.0:444\n")
	// Half of the mains are in /etc/userdomains: Owner takes its fast
	// path for those and builds the full index for the rest.
	var ud strings.Builder
	for i := 0; i < 40; i += 2 {
		fmt.Fprintf(&ud, "site%d.example: user%d\n", i, i)
	}
	write(t, root, "etc/userdomains", ud.String())
	ctx := context.Background()
	seq, err := New(Config{Root: root, Run: fakeRunner(t, nil)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = seq.Close() }()
	users, err := seq.Users(ctx)
	if err != nil || len(users) != 40 {
		t.Fatalf("users = %v, %v", users, err)
	}
	wantSrv, err := seq.Server(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[model.User]any{}
	for _, u := range users {
		a, err := seq.Account(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		want[u] = a
	}

	// Every lazy cache is filled by whichever goroutine gets there first,
	// so each round starts on a fresh Source, all goroutines at once, each
	// with a different first call.
	for round := range 10 {
		calls := 0
		src, err := New(Config{Root: root, Run: fakeRunner(t, &calls)})
		if err != nil {
			t.Fatal(err)
		}
		if !src.ConcurrentReads() {
			t.Fatal("ConcurrentReads = false")
		}
		var mu sync.Mutex
		var errs []error
		fail := func(err error) {
			mu.Lock()
			errs = append(errs, err)
			mu.Unlock()
		}
		server := func(model.User) {
			if srv, err := src.Server(ctx); err != nil {
				fail(err)
			} else if !reflect.DeepEqual(srv, wantSrv) {
				fail(errors.New("server differs from the sequential read"))
			}
		}
		account := func(u model.User) {
			if a, err := src.Account(ctx, u); err != nil {
				fail(err)
			} else if !reflect.DeepEqual(any(a), want[u]) {
				fail(fmt.Errorf("account %s differs from the sequential read", u))
			}
		}
		owner := func(u model.User) {
			main := model.Domain(fmt.Sprintf("site%s.example", u[len("user"):]))
			if o, err := src.Owner(ctx, main); err != nil || o != u {
				fail(fmt.Errorf("Owner(%s) = %s, %w", main, o, err))
			}
		}
		nameOwner := func(u model.User) {
			name := model.Domain(fmt.Sprintf("shop.site%s.example", u[len("user"):]))
			if o, err := src.NameOwner(ctx, name); err != nil || o != u {
				fail(fmt.Errorf("NameOwner(%s) = %s, %w", name, o, err))
			}
		}
		ops := []func(model.User){server, account, owner, nameOwner}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for g := range 8 {
			wg.Go(func() {
				<-start
				for i := range users {
					u := users[(i+g*5)%len(users)]
					for k := range ops {
						ops[(k+g)%len(ops)](u)
					}
				}
			})
		}
		close(start)
		wg.Wait()
		_ = src.Close()
		for i, err := range errs {
			if i == 10 {
				t.Errorf("and %d more", len(errs)-10)
				break
			}
			t.Errorf("round %d: %v", round, err)
		}
		if calls != 1 {
			t.Errorf("round %d: whmapi1 called %d times, want once", round, calls)
		}
		if t.Failed() {
			return
		}
	}
}
