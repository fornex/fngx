// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// slowSource counts the Account calls in flight; one account may fail
// and every call may wait for release.
type slowSource struct {
	pipeline.Source
	concurrent bool
	fail       model.User
	release    chan struct{}
	users      []model.User
	calls      atomic.Int32
	inFlight   atomic.Int32
	peak       atomic.Int32
}

func (s *slowSource) ConcurrentReads() bool { return s.concurrent }

func (s *slowSource) Users(ctx context.Context) ([]model.User, error) {
	if s.users != nil {
		return s.users, nil
	}
	return s.Source.Users(ctx)
}

func (s *slowSource) Account(ctx context.Context, u model.User) (pipeline.Account, error) {
	s.calls.Add(1)
	n := s.inFlight.Add(1)
	defer s.inFlight.Add(-1)
	for {
		p := s.peak.Load()
		if n <= p || s.peak.CompareAndSwap(p, n) {
			break
		}
	}
	if s.release != nil {
		select {
		case <-s.release:
		case <-ctx.Done():
			return pipeline.Account{}, ctx.Err()
		}
	} else {
		time.Sleep(20 * time.Millisecond)
	}
	if u == s.fail {
		return pipeline.Account{}, errors.New("broken account")
	}
	return s.Source.Account(ctx, u)
}

type slowCore struct {
	*fakeCore
	src *slowSource
}

func (c slowCore) Source() (pipeline.Source, func(), error) {
	src, done, err := c.fakeCore.Source()
	if err != nil {
		return nil, nil, err
	}
	c.src.Source = src
	return c.src, done, nil
}

// The WHM list reads accounts in parallel when the source allows it and
// gives the rows of a sequential read; a broken account is one row with
// its problem, not a failed page.
func TestListDomainsConcurrent(t *testing.T) {
	c := newFakeCore(t)
	want, err := ListDomains(ctx, c)
	if err != nil {
		t.Fatal(err)
	}

	seq := &slowSource{}
	rows, err := ListDomains(ctx, slowCore{c, seq})
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("sequential: %v, %v", rows, err)
	}
	if p := seq.peak.Load(); p != 1 {
		t.Errorf("source without ConcurrentReads: %d reads at once", p)
	}

	par := &slowSource{concurrent: true}
	rows, err = ListDomains(ctx, slowCore{c, par})
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("parallel: %v, %v\nwant %v", rows, err, want)
	}
	if p := par.peak.Load(); p < 2 {
		t.Errorf("concurrent source: %d reads at once", p)
	}

	broken := &slowSource{concurrent: true, fail: "bob"}
	rows, err = ListDomains(ctx, slowCore{c, broken})
	if err != nil {
		t.Fatal(err)
	}
	var bob []DomainRow
	other := 0
	for _, r := range rows {
		if r.User == "bob" {
			bob = append(bob, r)
		} else {
			other++
		}
	}
	if len(bob) != 1 || bob[0].Name != "" || bob[0].Problem != "broken account" {
		t.Errorf("broken account rows = %+v", bob)
	}
	wantOther := 0
	for _, r := range want {
		if r.User != "bob" {
			wantOther++
		}
	}
	if other != wantOther {
		t.Errorf("%d rows of other accounts, want %d", other, wantOther)
	}
}

// A page whose request ends stops handing out accounts and returns the
// context error: with more accounts than workers, only the accounts
// already being read are read.
func TestListDomainsCanceled(t *testing.T) {
	c := newFakeCore(t)
	src := &slowSource{concurrent: true, release: make(chan struct{})}
	for i := range 5 * listWorkers {
		src.users = append(src.users, model.User(fmt.Sprintf("user%d", i)))
	}
	cctx, cancel := context.WithCancel(ctx)
	go func() {
		for src.inFlight.Load() < listWorkers {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	if _, err := ListDomains(cctx, slowCore{c, src}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if n := src.calls.Load(); n > 2*listWorkers {
		t.Errorf("%d accounts read after the cancel, want at most %d", n, 2*listWorkers)
	}
}
