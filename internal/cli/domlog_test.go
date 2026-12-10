// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"os/user"
	"testing"
	"time"
)

// fakeAccounts is a user database for uidFilter whose account can be
// created during a test, and a clock moved by hand.
type fakeAccounts struct {
	uid     string // "" while the account does not exist
	lookups int
	t       time.Time
}

func (a *fakeAccounts) filter(name string) *uidFilter {
	f := &uidFilter{
		user: name,
		look: func(string) (*user.User, error) {
			a.lookups++
			if a.uid == "" {
				return nil, user.UnknownUserError(name)
			}
			return &user.User{Uid: a.uid, Username: name}, nil
		},
		now: func() time.Time { return a.t },
	}
	f.lookup()
	return f
}

// N-8: on a first install the relay starts before "enable" creates
// nginx's account. nginx's lines must be taken within a second of the
// account appearing, not after a minute.
func TestUIDFilterAccountCreatedAfterStart(t *testing.T) {
	a := &fakeAccounts{t: time.Unix(1_800_000_000, 0)}
	f := a.filter("fngx-nginx")
	if !f.allowed(0) {
		t.Fatal("root refused")
	}
	if f.allowed(967) {
		t.Fatal("uid 967 allowed before the account exists")
	}
	a.uid = "967" // "enable" creates the account
	a.t = a.t.Add(500 * time.Millisecond)
	if f.allowed(967) {
		t.Fatal("looked up again within a second")
	}
	a.t = a.t.Add(600 * time.Millisecond)
	if !f.allowed(967) {
		t.Fatal("nginx's user refused a second after the account was created")
	}
}

// Once the account exists, other refused user IDs ("nobody") make it look
// the account up at most once a minute.
func TestUIDFilterRefusedOnceAMinute(t *testing.T) {
	a := &fakeAccounts{uid: "967", t: time.Unix(1_800_000_000, 0)}
	f := a.filter("fngx-nginx")
	if !f.allowed(967) {
		t.Fatal("nginx's user refused")
	}
	n := a.lookups
	for range 100 {
		a.t = a.t.Add(time.Second)
		if f.allowed(65534) {
			t.Fatal("nobody allowed")
		}
	}
	if got := a.lookups - n; got != 1 {
		t.Fatalf("lookups in 100 s of refused datagrams = %d, want 1", got)
	}
}

// root is never refused, and an account with user ID 0 adds nothing.
func TestUIDFilterRootOnly(t *testing.T) {
	a := &fakeAccounts{uid: "0", t: time.Unix(1_800_000_000, 0)}
	f := a.filter("fngx-nginx")
	if !f.allowed(0) || f.found {
		t.Fatalf("allowed(0)=%v found=%v, want true, false", f.allowed(0), f.found)
	}
}

// A lookup that stops finding the account (removed, or /etc/passwd
// unreadable for a moment) goes back to looking it up once a second.
func TestUIDFilterAccountLost(t *testing.T) {
	a := &fakeAccounts{uid: "967", t: time.Unix(1_800_000_000, 0)}
	f := a.filter("fngx-nginx")
	a.uid = ""
	a.t = a.t.Add(time.Minute)
	// Only a refused user ID makes it look the account up.
	if f.allowed(65534) || f.found || f.allowed(967) {
		t.Fatal("old user ID still allowed after the account was gone")
	}
	a.uid = "968"
	a.t = a.t.Add(time.Second)
	if !f.allowed(968) {
		t.Fatal("new account not taken a second later")
	}
}
