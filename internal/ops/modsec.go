// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// ErrRulesLocked is returned while the server locks the removed rules of
// domains: only the server's list applies.
var ErrRulesLocked = errors.New("the server locks the removed rules of domains; remove the rule for every domain instead")

// DisableRule removes ModSecurity rule id for domain d (S-4, customer
// decisions 43 and 67): the "disable" of an audit log entry. The domain's
// list replaces an inherited one, so a domain without a list of its own
// starts from the inherited rules. A rule removed already, for the domain
// or for every domain, changes nothing. It waits at most lockWait for
// another operation (ErrBusy).
func DisableRule(ctx context.Context, c Core, d model.Domain, id model.RuleID, lockWait time.Duration) (*pipeline.ChangeResult, error) {
	if err := id.Validate(); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	state, err := LoadDomain(ctx, c, d)
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	st, err := c.Store()
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	srv, err := LoadServer(st)
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	if srv.AccessFor(model.FieldModSecRemoveRule) == model.AccessLocked {
		return &pipeline.ChangeResult{}, ErrRulesLocked
	}
	var server []model.RuleID
	if srv.ModSecurity.RemovedRules != nil {
		server = *srv.ModSecurity.RemovedRules
	}
	list := state.Effective.ModSecurity.RemovedRules.Value
	if ruleCovered(server, id) || ruleCovered(list, id) {
		return &pipeline.ChangeResult{}, nil
	}
	next := model.ModSecRemoved(nil, append(slices.Clone(list), id))
	v, err := json.Marshal(next)
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	return ChangeDomain(ctx, c, d, state.Version, []Edit{{Key: string(model.FieldModSecRemoveRule), Value: v}}, lockWait)
}

// ServerRemovedRules returns the rules removed for every domain by the
// server's own list (not a domain default), nil when there is none.
func ServerRemovedRules(c Core) ([]model.RuleID, error) {
	st, err := c.Store()
	if err != nil {
		return nil, err
	}
	srv, err := LoadServer(st)
	if err != nil {
		return nil, err
	}
	if srv.ModSecurity.RemovedRules == nil {
		return nil, nil
	}
	return *srv.ModSecurity.RemovedRules, nil
}

// RuleRemoved returns a check of whether a rule is removed for d
// already, as DisableRule decides it: by d's effective list, or by server,
// the list of ServerRemovedRules (nil leaves it out). The audit log pages
// offer no "remove" for such a rule.
func RuleRemoved(ctx context.Context, c Core, d model.Domain, server []model.RuleID) (func(model.RuleID) bool, error) {
	state, err := LoadDomain(ctx, c, d)
	if err != nil {
		return nil, err
	}
	list := state.Effective.ModSecurity.RemovedRules.Value
	return func(id model.RuleID) bool { return ruleCovered(server, id) || ruleCovered(list, id) }, nil
}

// HostDomains maps host names of requests (lower case, without a port) to
// the registered domain that serves them: the domain itself, any of its
// aliases (parked, www. and mail. names) and its service name (decision
// 67). Hosts of no registered domain, and addresses, are left out. It asks
// the cPanel data for the owner of each host first and reads every
// account only when a host is left over.
func HostDomains(ctx context.Context, c Core, hosts []string) (map[string]model.Domain, error) {
	out := map[string]model.Domain{}
	want := map[string]bool{}
	for _, h := range hosts {
		if _, err := model.ParseDomain(h); err == nil {
			want[h] = true
		}
	}
	if len(want) == 0 {
		return out, nil
	}
	st, err := c.Store()
	if err != nil {
		return nil, err
	}
	src, done, err := c.Source()
	if err != nil {
		return nil, err
	}
	defer done()
	seen := map[model.User]bool{}
	scan := func(u model.User) error {
		if seen[u] {
			return nil
		}
		seen[u] = true
		acct, err := src.Account(ctx, u)
		if err != nil {
			return err
		}
		for _, d := range acct.Domains {
			if _, err := st.LoadDomain(d.Name); err != nil {
				continue
			}
			names := append([]model.Domain{d.Name, d.ServiceName}, d.Aliases...)
			for _, n := range names {
				h := strings.ToLower(string(n))
				if n != "" && want[h] {
					out[h] = d.Name
					delete(want, h)
				}
			}
		}
		return nil
	}
	for h := range want {
		for _, cand := range []string{h, strings.TrimPrefix(h, "www."), strings.TrimPrefix(h, "mail.")} {
			if u, err := src.Owner(ctx, model.Domain(cand)); err == nil {
				if err := scan(u); err != nil {
					return nil, err
				}
				break
			}
		}
	}
	if len(want) > 0 {
		users, err := src.Users(ctx)
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			if len(want) == 0 {
				break
			}
			if err := scan(u); err != nil {
				// One account the cPanel data cannot read hides only its
				// own hosts.
				continue
			}
		}
	}
	return out, nil
}

// ruleCovered reports whether id is in list, alone or in a range.
func ruleCovered(list []model.RuleID, id model.RuleID) bool {
	first, last, err := id.Range()
	if err != nil {
		return false
	}
	for _, r := range list {
		a, b, err := r.Range()
		if err == nil && a <= first && last <= b {
			return true
		}
	}
	return false
}
