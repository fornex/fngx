// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// DomainRow is one line of the domain list (U-2).
type DomainRow struct {
	Name model.Domain
	User model.User
	// Kind is main, sub or addon.
	Kind render.Kind
	// Parked are the parked domains (aliases) of the domain, without the
	// www. and mail. names cPanel adds for each name.
	Parked []model.Domain
	// Suspended: the account is suspended; its domains are passed to
	// Apache whatever their settings say (docs/hooks.md).
	Suspended bool
	// Registered: the domain has a settings file. Without one it is not
	// served by nginx and cannot be edited (docs/rebuild.md).
	Registered bool
	// Effective settings; meaningful when Registered.
	Mode       model.Mode
	PHPVersion model.PHPVersion
	Cache      bool
	Blocked    bool
	Limited    bool
	// Problem is a cPanel data or settings error of the domain.
	Problem string
}

// ListDomains returns every domain of every account with its effective
// settings, sorted by name.
func ListDomains(ctx context.Context, c Core) ([]DomainRow, error) {
	st, err := c.Store()
	if err != nil {
		return nil, err
	}
	srv, err := LoadServer(st)
	if err != nil {
		return nil, err
	}
	src, done, err := c.Source()
	if err != nil {
		return nil, err
	}
	defer done()
	users, err := src.Users(ctx)
	if err != nil {
		return nil, err
	}
	// Each account is a handful of file reads; one after another they
	// took about a second per page at 10 000 domains (docs/scale.md).
	workers := 1
	if cs, ok := src.(ConcurrentSource); ok && cs.ConcurrentReads() {
		workers = min(listWorkers, len(users))
	}
	perUser := make([][]DomainRow, len(users))
	next := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range next {
				u := users[i]
				acct, err := src.Account(ctx, u)
				if err != nil {
					perUser[i] = []DomainRow{{User: u, Problem: err.Error()}}
					continue
				}
				perUser[i] = accountRows(st, srv, acct)
			}
		})
	}
feed:
	for i := range users {
		select {
		case next <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var rows []DomainRow
	for _, r := range perUser {
		rows = append(rows, r...)
	}
	sortRows(rows)
	return rows, nil
}

// ConcurrentSource is a pipeline.Source whose Account may be called from
// several goroutines at once (cpanel.Source).
type ConcurrentSource interface {
	ConcurrentReads() bool
}

// listWorkers is how many accounts ListDomains reads at once.
const listWorkers = 8

func sortRows(rows []DomainRow) {
	slices.SortFunc(rows, func(a, b DomainRow) int { return strings.Compare(string(a.Name), string(b.Name)) })
}

// accountRows returns the lines of the domain list of one account.
func accountRows(st *store.Store, srv model.Server, acct pipeline.Account) []DomainRow {
	u := acct.User
	user, err := st.LoadUser(u)
	userProblem := ""
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		userProblem = err.Error()
	}
	var rows []DomainRow
	for _, d := range acct.Domains {
		row := DomainRow{
			Name: d.Name, User: u, Kind: d.Kind, Suspended: acct.Suspended,
			Parked: parked(d),
		}
		if d.Err != nil {
			row.Problem = d.Err.Error()
		}
		if userProblem != "" {
			// The effective values would be wrong without the
			// account's layer; the domain page refuses it too.
			row.Problem = userProblem
			rows = append(rows, row)
			continue
		}
		layer, err := st.LoadDomain(d.Name)
		switch {
		case err == nil:
			eff := model.Resolve(srv, user, layer)
			row.Registered = true
			row.Mode, row.PHPVersion, row.Cache = eff.Mode.Value, eff.PHPVersion.Value, eff.Cache.Value
			row.Blocked, row.Limited = eff.State.Blocked, eff.State.RequestLimited
		case errors.Is(err, fs.ErrNotExist):
		default:
			if row.Problem == "" {
				row.Problem = err.Error()
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// parked returns the aliases of d that are not the www. or mail. name of
// the domain, its service name or another alias.
func parked(d pipeline.Domain) []model.Domain {
	names := map[model.Domain]bool{d.Name: true}
	if d.ServiceName != "" {
		names[d.ServiceName] = true
	}
	for _, a := range d.Aliases {
		names[a] = true
	}
	var out []model.Domain
	for _, a := range d.Aliases {
		s := string(a)
		if rest, ok := strings.CutPrefix(s, "www."); ok && names[model.Domain(rest)] {
			continue
		}
		if rest, ok := strings.CutPrefix(s, "mail."); ok && names[model.Domain(rest)] {
			continue
		}
		out = append(out, a)
	}
	return out
}

// DomainFilter selects rows of the domain list.
type DomainFilter struct {
	// Query matches part of the domain name, a parked domain or the
	// account name, ignoring case.
	Query string
	Kind  render.Kind
	Mode  model.Mode
}

// Match reports whether r passes the filter.
func (f DomainFilter) Match(r DomainRow) bool {
	if f.Kind != "" && r.Kind != f.Kind {
		return false
	}
	if f.Mode != "" && (!r.Registered || r.Mode != f.Mode) {
		return false
	}
	q := strings.ToLower(strings.TrimSpace(f.Query))
	if q == "" {
		return true
	}
	if strings.Contains(string(r.Name), q) || strings.Contains(string(r.User), q) {
		return true
	}
	for _, p := range r.Parked {
		if strings.Contains(string(p), q) {
			return true
		}
	}
	return false
}

// Page returns page n (from 1) of the rows that pass f, size rows a page,
// with the number of matching rows and of pages. A page beyond the last
// gives the last one.
func Page(rows []DomainRow, f DomainFilter, n, size int) (out []DomainRow, page, total, pages int) {
	var match []DomainRow
	for _, r := range rows {
		if f.Match(r) {
			match = append(match, r)
		}
	}
	total = len(match)
	if size < 1 {
		size = 1
	}
	pages = max(1, (total+size-1)/size)
	page = min(max(n, 1), pages)
	lo := (page - 1) * size
	hi := min(lo+size, total)
	return match[lo:hi], page, total, pages
}
