// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/userrules"
)

// ErrClientRulesOff is returned while the server does not let clients
// write rules (T-7).
var ErrClientRulesOff = errors.New("the server does not let clients write nginx rules")

// ClientRulesState is what the client's rules page shows (T-7).
type ClientRulesState struct {
	// Text is the stored rules; Version identifies it.
	Text, Version string
	// Mode is the domain's mode: locations work only in nginx mode
	// (T-8, customer decision 26).
	Mode model.Mode
	// Directives are the names the client may use, and Limits the bounds
	// of a save (customer decision 72).
	Directives []string
	Limits     userrules.Config
}

// LoadClientRules reads the rules of d for account u. A domain of another
// account is ErrNoDomain; ErrClientRulesOff while the server does not let
// clients write rules.
func LoadClientRules(ctx context.Context, c Core, rules *clientrules.Store, u model.User, d model.Domain) (*ClientRulesState, error) {
	state, err := LoadClientDomain(ctx, c, u, d)
	if err != nil {
		return nil, err
	}
	st, err := c.Store()
	if err != nil {
		return nil, err
	}
	srv, err := LoadServer(st)
	if err != nil {
		return nil, err
	}
	if !srv.ClientRules.Allowed() {
		return nil, ErrClientRulesOff
	}
	v, err := userrules.New(srv.ClientRules.Config())
	if err != nil {
		return nil, err
	}
	text, err := rules.Load(u, d)
	if err != nil {
		return nil, err
	}
	return &ClientRulesState{Text: text, Version: Version(text), Mode: state.Effective.Mode.Value, Directives: v.Directives(), Limits: srv.ClientRules.Config()}, nil
}

// checkClientRules checks text under the server's limits and the domain's
// mode; the error is a *userrules.Error for a problem in the text.
func checkClientRules(srv model.Server, mode model.Mode, text string) error {
	if text == "" {
		return nil
	}
	v, err := userrules.New(srv.ClientRules.Config())
	if err != nil {
		return err
	}
	r, err := v.Validate([]byte(text))
	if err != nil {
		return err
	}
	if mode != model.ModeNginx {
		return r.CheckNoLocation()
	}
	return nil
}

// ChangeClientRules replaces the rules of d for account u and rebuilds d
// (T-7, A-7). The owner, the server's switch and limits, and the domain's
// mode are checked before and again under the lock; rules nginx refuses
// are put back as they were (A-5). Text of only white space removes the
// rules. A problem in the text is a *userrules.Error.
func ChangeClientRules(ctx context.Context, c Core, rules *clientrules.Store, u model.User, d model.Domain, version, text string, lockWait time.Duration) (*pipeline.ChangeResult, error) {
	if err := u.Validate(); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	if err := d.Validate(); err != nil {
		return &pipeline.ChangeResult{}, ErrNoDomain
	}
	if strings.TrimSpace(text) == "" {
		text = ""
	}
	if len(text) > clientrules.MaxSize {
		return &pipeline.ChangeResult{}, &userrules.Error{Line: 1, Column: 1, Reason: fmt.Sprintf("rules are larger than %d bytes", clientrules.MaxSize)}
	}
	check := func(st *store.Store) error {
		if err := clientOwned(ctx, c, u, d); err != nil {
			return err
		}
		srv, err := LoadServer(st)
		if err != nil {
			return err
		}
		if !srv.ClientRules.Allowed() {
			return ErrClientRulesOff
		}
		layer, err := st.LoadDomain(d)
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNoDomain
		}
		if err != nil {
			return err
		}
		user, err := st.LoadUser(u)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return checkClientRules(srv, model.Resolve(srv, user, layer).Mode.Value, text)
	}
	st, err := c.Store()
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	if err := check(st); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	return changeWithin(ctx, c, lockWait, pipeline.Target{Domains: []model.Domain{d}}, func(st *store.Store) (func(*store.Store) error, error) {
		// The owner, the server layer and the mode may have changed while
		// the change waited for the lock.
		if err := check(st); err != nil {
			return nil, err
		}
		before, err := rules.Load(u, d)
		if err != nil {
			return nil, err
		}
		if Version(before) != version {
			return nil, ErrConflict
		}
		if before == text {
			return nil, nil
		}
		if err := rules.Save(u, d, text); err != nil {
			return nil, err
		}
		return func(*store.Store) error { return rules.Save(u, d, before) }, nil
	})
}

// ClientRulesLocation reports whether the rules account u wrote for d
// have a location block, which a domain in proxy or hybrid mode cannot
// have (T-8, customer decision 26): the client must remove it before
// switching the mode. It looks at the rules whatever the server's switch
// says, since the switch may be turned on again; rules that do not parse
// count as having one.
func ClientRulesLocation(srv model.Server, rules *clientrules.Store, u model.User, d model.Domain) bool {
	text, err := rules.Load(u, d)
	if err != nil {
		return true
	}
	r, err := clientrules.Parse(srv.ClientRules, text)
	return err != nil || r.CheckNoLocation() != nil
}

// ClearClientRules removes the rules a client wrote for d and rebuilds d:
// the admin's way out of rules that no longer pass or are not wanted
// (T-7). The rules of the domain's current account are removed.
func ClearClientRules(ctx context.Context, c Core, rules *clientrules.Store, d model.Domain, lockWait time.Duration) (*pipeline.ChangeResult, error) {
	if err := d.Validate(); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	src, done, err := c.Source()
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	u, err := src.Owner(ctx, d)
	done()
	if errors.Is(err, pipeline.ErrNotFound) {
		return &pipeline.ChangeResult{}, fmt.Errorf("%w: %s is not in the cPanel data", pipeline.ErrUnknownDomain, d)
	}
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	return changeWithin(ctx, c, lockWait, pipeline.Target{Domains: []model.Domain{d}}, func(*store.Store) (func(*store.Store) error, error) {
		before, err := rules.Load(u, d)
		if err != nil || before == "" {
			return nil, err
		}
		if err := rules.Save(u, d, ""); err != nil {
			return nil, err
		}
		return func(*store.Store) error { return rules.Save(u, d, before) }, nil
	})
}
