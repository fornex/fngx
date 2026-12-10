// SPDX-License-Identifier: GPL-3.0-or-later

package hooks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// Batch is the union of queued entries.
type Batch struct {
	Users   []model.User
	Names   []model.Domain
	Domains []model.Domain
	Full    bool
	// Events are the event names, for the journal.
	Events []string
	// Reasons say why entries were full.
	Reasons []string
	// Renames are the accounts cPanel renamed, in the order of the events.
	Renames []Rename
	// Created are the accounts cPanel created (Accounts::Create).
	Created []model.User
}

// createEvent is the event of a new account.
const createEvent = "Whostmgr::Accounts::Create"

// Merge combines entries into one batch.
func Merge(items []Item) Batch {
	var b Batch
	for _, it := range items {
		e := it.Entry
		b.Full = b.Full || e.Full
		for _, u := range e.Users {
			if !slices.Contains(b.Users, u) {
				b.Users = append(b.Users, u)
			}
		}
		for _, n := range e.Names {
			if !slices.Contains(b.Names, n) {
				b.Names = append(b.Names, n)
			}
		}
		for _, d := range e.Domains {
			if !slices.Contains(b.Domains, d) {
				b.Domains = append(b.Domains, d)
			}
		}
		if e.Event != "" && !slices.Contains(b.Events, e.Event) {
			b.Events = append(b.Events, e.Event)
		}
		if e.Reason != "" && !slices.Contains(b.Reasons, e.Reason) {
			b.Reasons = append(b.Reasons, e.Reason)
		}
		if e.Rename != nil {
			b.Renames = append(b.Renames, *e.Rename)
		}
		if e.Event == createEvent {
			for _, u := range e.Users {
				if !slices.Contains(b.Created, u) {
					b.Created = append(b.Created, u)
				}
			}
		}
	}
	slices.Sort(b.Users)
	slices.Sort(b.Names)
	slices.Sort(b.Domains)
	return b
}

// Resolve turns a batch into a reconcile target. A name is mapped to its
// account; Domains are rebuilt by name, and skipped when nginx never
// served them; an account or name that cPanel no longer has, or that cannot
// be looked up, makes the target "all": the change may have removed
// domains, and only a rebuild of all removes them. notes say why.
func Resolve(ctx context.Context, src pipeline.Source, b Batch) (t pipeline.Target, notes []string) {
	if b.Full {
		return pipeline.Target{All: true}, nil
	}
	all := func(why string) (pipeline.Target, []string) {
		return pipeline.Target{All: true}, append(notes, why)
	}
	users := slices.Clone(b.Users)
	for _, n := range b.Names {
		var u model.User
		var err error
		if r, ok := src.(pipeline.NameResolver); ok {
			u, err = r.NameOwner(ctx, n)
		} else {
			u, err = src.Owner(ctx, n)
		}
		if err != nil {
			return all(fmt.Sprintf("account of %s: %v", n, err))
		}
		if !slices.Contains(users, u) {
			users = append(users, u)
		}
	}
	for _, u := range users {
		if _, err := src.Account(ctx, u); errors.Is(err, pipeline.ErrNotFound) {
			return all(fmt.Sprintf("account %s is not in cPanel", u))
		}
	}
	if len(users) == 0 {
		return all("no account named")
	}
	slices.Sort(users)
	return pipeline.Target{Users: users, Domains: b.Domains, SkipUnknown: true}, nil
}

// Drainer empties the queue: each round takes every entry, runs them as
// one batch and removes them (A-6).
type Drainer struct {
	Queue *Queue
	// Settle is how long to wait before the first round, so that the
	// several events of one cPanel action (an addon domain fires
	// Domain::addsubdomain and Domain::park) land in one batch.
	Settle time.Duration
	// Run handles one batch. Its error is logged; the entries are
	// removed anyway, since running the same batch again would most
	// likely fail the same way, and the periodic reconcile retries.
	Run func(ctx context.Context, b Batch) error
	// Rename, when set, moves what the plugin keeps under an account's
	// name to its new name before the batch is run, so the rebuild finds
	// it there. Its error is logged and returned by Drain (the service
	// fails, so the admin sees it), but does not stop the batch: the
	// settings stay under the old name, where the admin finds them.
	Rename func(ctx context.Context, r Rename) error
	// Created, when set, is told the accounts cPanel created, after the
	// renames and before the batch is run: what the plugin remembers of a
	// removed account of the same name must not pass to the new one. Its
	// error is logged and returned by Drain, like Rename's.
	Created func(ctx context.Context, users []model.User) error
	Log     *slog.Logger
	// Sleep waits; tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
}

// maxRounds stops a drain whose queue never empties, for example because
// its files cannot be removed; the path unit starts it again.
const maxRounds = 100

// Drain runs rounds until the queue is empty. It returns the number of
// rounds and the errors of Run joined; the error of reading or emptying
// the queue stops it. When ctx ends during a round, that round's entries
// are kept for the next drain.
func (d *Drainer) Drain(ctx context.Context) (rounds int, err error) {
	sleep := d.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	if d.Settle > 0 {
		if err := sleep(ctx, d.Settle); err != nil {
			return 0, err
		}
	}
	var errs []error
	for rounds < maxRounds {
		items, err := d.Queue.Take()
		if err != nil {
			return rounds, errors.Join(append(errs, &QueueError{fmt.Errorf("read the queue: %w", err)})...)
		}
		if len(items) == 0 {
			break
		}
		rounds++
		b := Merge(items)
		d.Log.Info("hook batch", "entries", len(items), "events", b.Events,
			"users", b.Users, "names", b.Names, "domains", b.Domains, "full", b.Full, "reasons", b.Reasons)
		if d.Rename != nil {
			for _, r := range b.Renames {
				if err := d.Rename(ctx, r); err != nil {
					d.Log.Error("account rename not followed", "from", string(r.From), "to", string(r.To), "error", err.Error())
					errs = append(errs, fmt.Errorf("rename %s to %s: %w", r.From, r.To, err))
				}
			}
		}
		if d.Created != nil && len(b.Created) > 0 {
			if err := d.Created(ctx, b.Created); err != nil {
				d.Log.Error("new accounts not recorded", "users", b.Created, "error", err.Error())
				errs = append(errs, fmt.Errorf("new accounts %v: %w", b.Created, err))
			}
		}
		rerr := d.Run(ctx, b)
		if ctx.Err() != nil {
			return rounds, errors.Join(append(errs, rerr, ctx.Err())...)
		}
		if rerr != nil {
			d.Log.Error("hook batch failed", "error", rerr.Error())
			errs = append(errs, rerr)
		}
		if err := d.Queue.Remove(items); err != nil {
			return rounds, errors.Join(append(errs, &QueueError{fmt.Errorf("empty the queue: %w", err)})...)
		}
	}
	if rounds == maxRounds {
		if items, err := d.Queue.Take(); err != nil || len(items) > 0 {
			errs = append(errs, &QueueError{fmt.Errorf("the queue did not empty after %d batches", maxRounds)})
		}
	}
	return rounds, errors.Join(errs...)
}

// QueueError is an error of the queue itself, after which entries are
// left in it.
type QueueError struct{ Err error }

func (e *QueueError) Error() string { return e.Err.Error() }
func (e *QueueError) Unwrap() error { return e.Err }

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
