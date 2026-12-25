// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fornex/fngx/internal/fsmove"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/render"
)

// NamesFile is the file in the settings directory that records, for every
// account, its main domain and the subdomains of it as the last reconcile
// saw them. A dot file: the store never reads it as settings.
//
// cPanel's Accounts::Modify event names the new main domain of an account
// but not the old one, and cPanel no longer has the old one when the event
// runs (docs/hooks.md). With this record Reconcile finds the old name
// itself, also when the event was missed and the periodic reconcile is the
// first to see the change.
const NamesFile = ".domain-names.json"

// DomainData is data kept under a domain's name outside its settings
// layer, which follows the domain when cPanel renames it (the admin's and
// the client's rules).
type DomainData struct {
	// What names the data in the journal.
	What string
	// Move moves the data of from, owned by account u, to the name to.
	// It returns nil when there is none.
	Move func(u model.User, from, to model.Domain) (*fsmove.Moved, error)
}

// accountNames is what NamesFile holds for one account.
type accountNames struct {
	Main model.Domain `json:"main"`
	// Names are Main and its subdomains that are domains of the account.
	Names []model.Domain `json:"names"`
	// All are every domain and alias of the account: a name in it is not
	// taken for the new name of a renamed domain.
	All []model.Domain `json:"all"`
}

type namesFile struct {
	Accounts map[model.User]accountNames `json:"accounts"`
}

// domainMove is one domain whose data moved to a new name.
type domainMove struct {
	user     model.User
	from, to model.Domain
	moved    []*fsmove.Moved
}

func (m *domainMove) undo() error {
	var errs []error
	for i := len(m.moved) - 1; i >= 0; i-- {
		errs = append(errs, m.moved[i].Undo())
	}
	return errors.Join(errs...)
}

// renames is the state of a Reconcile between before and after.
type renames struct {
	path string
	old  map[model.User]accountNames
	now  map[model.User]accountNames
	all  bool
	// listed are the accounts cPanel listed, when all is set.
	listed map[model.User]bool
	moves  []*domainMove
	// renamed are the old names of the pairs cPanel renamed, moved or not:
	// their removal from nginx is not a loss (ErrMassRemoval).
	renamed map[model.Domain]bool
	// keep are accounts whose record stays as it was, so that the next
	// reconcile tries their move again.
	keep map[model.User]bool
	// noSave: the record could not be read (not a broken file, which is
	// written again), so it is left as it is.
	noSave bool
}

func (p *Pipeline) namesPath() string {
	if p.cfg.NamesPath != "" {
		return p.cfg.NamesPath
	}
	return filepath.Join(p.cfg.Store.Root(), NamesFile)
}

func loadNames(path string) (map[model.User]accountNames, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- inside the settings directory
	if errors.Is(err, fs.ErrNotExist) {
		return map[model.User]accountNames{}, nil
	}
	if err != nil {
		return map[model.User]accountNames{}, err
	}
	var f namesFile
	if err := json.Unmarshal(data, &f); err != nil {
		return map[model.User]accountNames{}, &brokenNamesError{fmt.Errorf("%s: %w", path, err)}
	}
	if f.Accounts == nil {
		f.Accounts = map[model.User]accountNames{}
	}
	return f.Accounts, nil
}

func saveNames(path string, accounts map[model.User]accountNames) error {
	return writeRecord(path, namesFile{Accounts: accounts})
}

// writeRecord replaces the file path with v as JSON.
func writeRecord(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-record-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

// brokenNamesError is a names file that was read but is not valid; it is
// written again.
type brokenNamesError struct{ err error }

func (e *brokenNamesError) Error() string { return e.err.Error() }
func (e *brokenNamesError) Unwrap() error { return e.err }

// ForgetAccountNames removes the records of accounts cPanel created, so
// that a new account with the name of a removed one never takes over the
// removed account's domain data, even when the reconcile did not see the
// removal. The caller holds the settings lock. A broken file is left for
// the reconcile to write again.
func ForgetAccountNames(path string, users []model.User) error {
	accounts, err := loadNames(path)
	var broken *brokenNamesError
	if errors.As(err, &broken) {
		return nil
	}
	if err != nil {
		return err
	}
	n := len(accounts)
	for _, u := range users {
		delete(accounts, u)
	}
	if len(accounts) == n {
		return nil
	}
	return saveNames(path, accounts)
}

// RenameAccountNames moves the record of account from in the names file
// at path (see NamesFile) to account to, when cPanel renamed the account,
// so that a main domain changed by the same action is still followed. The
// caller holds the settings lock. A missing record is not an error.
func RenameAccountNames(path string, from, to model.User) error {
	accounts, err := loadNames(path)
	if err != nil {
		return err
	}
	rec, ok := accounts[from]
	if !ok || from == to {
		return nil
	}
	delete(accounts, from)
	accounts[to] = rec
	return saveNames(path, accounts)
}

// namesOf returns the record of an account as cPanel has it now; ok is
// false when it has no main domain.
func namesOf(a Account) (accountNames, bool) {
	var rec accountNames
	for _, d := range a.Domains {
		if d.Kind == render.KindMain && d.Name.Validate() == nil {
			rec.Main = d.Name
			break
		}
	}
	if rec.Main == "" {
		return rec, false
	}
	for _, d := range a.Domains {
		if d.Name == rec.Main || strings.HasSuffix(string(d.Name), "."+string(rec.Main)) {
			rec.Names = append(rec.Names, d.Name)
		}
		rec.All = append(rec.All, d.Name)
		rec.All = append(rec.All, d.Aliases...)
	}
	slices.Sort(rec.Names)
	rec.Names = slices.Compact(rec.Names)
	slices.Sort(rec.All)
	rec.All = slices.Compact(rec.All)
	return rec, true
}

// renamedDomains returns the domains the account had under its old main
// domain and has now under its new one: the main domain itself and each
// subdomain "x.OLD" that is now "x.NEW". An old name the account still
// has, or a new name the account had before (an addon domain, an alias),
// does not count: it is a domain of its own.
func renamedDomains(old, now accountNames) [][2]model.Domain {
	if old.Main == "" || old.Main == now.Main {
		return nil
	}
	var out [][2]model.Domain
	add := func(from, to model.Domain) {
		if slices.Contains(now.All, from) || slices.Contains(old.All, to) || slices.Contains(old.Names, to) || !slices.Contains(now.All, to) {
			return
		}
		out = append(out, [2]model.Domain{from, to})
	}
	add(old.Main, now.Main)
	for _, n := range old.Names {
		label, ok := strings.CutSuffix(string(n), "."+string(old.Main))
		if !ok || label == "" {
			continue
		}
		add(n, model.Domain(label+"."+string(now.Main)))
	}
	return out
}

// followRenames moves the data of domains cPanel renamed with the main
// domain of their account to the new names, before the reconcile
// registers new domains: otherwise the new name would get the default
// mode and the old name's settings would stay behind. It runs under the
// lock. warnings are for the report.
func (p *Pipeline) followRenames(ctx context.Context, t Target, log *slog.Logger) (*renames, []string) {
	var warnings []string
	r := &renames{path: p.namesPath(), now: map[model.User]accountNames{}, all: t.All, keep: map[model.User]bool{}, renamed: map[model.Domain]bool{}}
	var err error
	r.old, err = loadNames(r.path)
	if err != nil {
		// A broken file is written again after the rebuild; one that
		// cannot be read is left alone. No move can be found from it.
		var broken *brokenNamesError
		r.noSave = !errors.As(err, &broken)
		warnings = append(warnings, fmt.Sprintf("domain names record: %v", err))
		log.Warn("domain names record unreadable; main domain changes before now are not followed", "error", err.Error())
	}
	users := t.Users
	if t.All {
		if users, err = p.cfg.Source.Users(ctx); err != nil {
			// The rebuild reports it; keep the record as it is.
			r.all = false
			return r, warnings
		}
	}
	r.listed = make(map[model.User]bool, len(users))
	for _, u := range users {
		r.listed[u] = true
	}
	for _, u := range dedup(users) {
		if ctx.Err() != nil {
			break
		}
		acct, err := p.cfg.Source.Account(ctx, u)
		if err != nil {
			continue
		}
		now, ok := namesOf(acct)
		if !ok {
			continue
		}
		r.now[u] = now
		for _, pair := range renamedDomains(r.old[u], now) {
			r.renamed[pair[0]] = true
			m, warn := p.moveDomain(ctx, u, pair[0], pair[1], log)
			if warn != "" {
				warnings = append(warnings, warn)
				r.keep[u] = true
			}
			if m != nil {
				r.moves = append(r.moves, m)
			}
		}
	}
	return r, warnings
}

// moveDomain moves the settings layer and DomainData of from to to, once
// cPanel no longer has from. On an error it undoes what it moved.
func (p *Pipeline) moveDomain(ctx context.Context, u model.User, from, to model.Domain, log *slog.Logger) (*domainMove, string) {
	var owner model.User
	var err error
	if nr, ok := p.cfg.Source.(NameResolver); ok {
		owner, err = nr.NameOwner(ctx, from)
	} else {
		owner, err = p.cfg.Source.Owner(ctx, from)
	}
	switch {
	case err == nil:
		// Still a name in cPanel (of owner): not renamed.
		log.Info("main domain changed; the old name is still in cPanel and keeps its data", "user", u, "from", from, "to", to, "owner", owner)
		return nil, ""
	case !errors.Is(err, ErrNotFound):
		return nil, fmt.Sprintf("domain %q renamed to %q: data not moved: owner of the old name: %v", from, to, err)
	}
	m := &domainMove{user: u, from: from, to: to}
	data := append([]DomainData{{What: "settings", Move: func(_ model.User, f, t model.Domain) (*fsmove.Moved, error) {
		return p.cfg.Store.MoveDomain(f, t)
	}}}, p.cfg.DomainData...)
	for _, dd := range data {
		mv, err := dd.Move(u, from, to)
		if mv != nil && err != nil {
			// Moved, but not made durable: undone with the rest.
			m.moved = append(m.moved, mv)
		}
		if err != nil {
			uerr := m.undo()
			log.Error("domain renamed: data not moved", "user", u, "from", from, "to", to, "data", dd.What, "error", err.Error())
			w := fmt.Sprintf("domain %q renamed to %q: %s not moved: %v", from, to, dd.What, err)
			if uerr != nil {
				w += fmt.Sprintf("; undoing the other moves failed: %v", uerr)
			}
			return nil, w
		}
		if mv == nil {
			continue
		}
		m.moved = append(m.moved, mv)
		if mv.Aside != "" {
			log.Warn("domain renamed: "+dd.What+" the new name had already moved aside", "user", u, "to", to, "aside", mv.Aside)
		}
		log.Info("domain renamed: "+dd.What+" moved", "user", u, "from", from, "to", to)
	}
	if len(m.moved) == 0 {
		return nil, ""
	}
	return m, ""
}

// finish runs after the rebuild, under the lock: a move whose new name was
// not applied is undone (A-5), so the next reconcile tries again; the
// record is then saved. opErr is the error of the operation.
func (r *renames) finish(rep *Report, opErr error, log *slog.Logger) []string {
	var warnings []string
	for i := len(r.moves) - 1; i >= 0; i-- {
		m := r.moves[i]
		ok := opErr == nil
		if ok {
			ok = false
			for _, d := range rep.Domains {
				if d.Domain == m.to {
					ok = d.Outcome == OutcomeApplied
					break
				}
			}
		}
		if ok {
			continue
		}
		r.keep[m.user] = true
		if err := m.undo(); err != nil {
			log.Error("domain renamed: undoing the move failed", "user", m.user, "from", m.from, "to", m.to, "error", err.Error())
			warnings = append(warnings, fmt.Sprintf("domain %q renamed to %q: not applied, and undoing the move of its data failed: %v", m.from, m.to, err))
			continue
		}
		log.Warn("domain renamed: not applied, data moved back to the old name", "user", m.user, "from", m.from, "to", m.to)
		warnings = append(warnings, fmt.Sprintf("domain %q renamed to %q: not applied; its data was moved back and the move is tried again by the next reconcile", m.from, m.to))
	}
	if opErr != nil || r.noSave {
		return warnings
	}
	next := make(map[model.User]accountNames, len(r.old)+len(r.now))
	for u, rec := range r.old {
		// An account cPanel no longer lists loses its record; one that
		// could not be read keeps it.
		if !r.all || r.listed[u] {
			next[u] = rec
		}
	}
	for u, rec := range r.now {
		if _, ok := r.old[u]; ok && r.keep[u] {
			continue
		}
		next[u] = rec
	}
	if equalNames(r.old, next) {
		return warnings
	}
	if err := saveNames(r.path, next); err != nil {
		log.Error("domain names record not saved", "error", err.Error())
		warnings = append(warnings, fmt.Sprintf("domain names record not saved: %v", err))
	}
	return warnings
}

func equalNames(a, b map[model.User]accountNames) bool {
	if len(a) != len(b) {
		return false
	}
	for u, x := range a {
		y, ok := b[u]
		if !ok || x.Main != y.Main || !slices.Equal(x.Names, y.Names) || !slices.Equal(x.All, y.All) {
			return false
		}
	}
	return true
}
