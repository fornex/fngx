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

// ErrRulesNotClient is returned when the client asks to remove a rule
// while the server does not leave the removed rules to clients, or does
// not enable ModSecurity.
var ErrRulesNotClient = errors.New("removing ModSecurity rules is not available to clients")

// ClientHosts maps the host names of account u (lower case) to the
// domain that serves them (customer decision 74): each domain of the
// account that is the account's alone in the cPanel data and has
// settings, with its www. and mail. names, and its parked domains (with
// theirs) and service name when the cPanel data gives u as their account.
// The audit log names hosts any visitor chose, so a name whose account
// cannot be told, or that names another account, is left out. Only u's
// own account and cPanel's index of names (/etc/userdomains, through
// pipeline.NameResolver) are read; without the index only the domains
// and their www. and mail. names are mapped.
func ClientHosts(ctx context.Context, c Core, u model.User) (map[string]model.Domain, error) {
	if err := u.Validate(); err != nil {
		return nil, err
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
	acct, err := src.Account(ctx, u)
	if err != nil {
		return nil, err
	}
	names, _ := src.(pipeline.NameResolver)
	ours := func(n model.Domain) bool {
		if names == nil {
			return false
		}
		owner, err := names.NameOwner(ctx, n)
		return err == nil && owner == u
	}
	out := map[string]model.Domain{}
	add := func(n, d model.Domain) {
		for _, h := range []model.Domain{n, "www." + n, "mail." + n} {
			out[strings.ToLower(string(h))] = d
		}
	}
	for _, d := range acct.Domains {
		if owner, err := src.Owner(ctx, d.Name); err != nil || owner != u {
			continue
		}
		if _, err := st.LoadDomain(d.Name); err != nil {
			continue
		}
		add(d.Name, d.Name)
		if d.ServiceName != "" && ours(d.ServiceName) {
			out[strings.ToLower(string(d.ServiceName))] = d.Name
		}
		for _, a := range d.Aliases {
			if _, ok := out[strings.ToLower(string(a))]; ok {
				continue
			}
			base := a
			for _, p := range []string{"www.", "mail."} {
				if b, ok := strings.CutPrefix(string(a), p); ok && slices.Contains(d.Aliases, model.Domain(b)) {
					base = model.Domain(b)
				}
			}
			if base == d.Name || ours(base) {
				out[strings.ToLower(string(a))] = d.Name
			}
		}
	}
	return out, nil
}

// ClientRulesAllowed reports whether the client may remove ModSecurity
// rules of their domains from the audit log under srv (decision 74): the
// server enables ModSecurity and leaves the removed rules to clients.
func ClientRulesAllowed(srv model.Server) bool {
	return srv.ModSecurity.Allowed() && srv.AccessFor(model.FieldModSecRemoveRule) == model.AccessClient
}

// ClientDisableRule removes ModSecurity rule id for domain d of account
// u: the "disable for the domain" of the client's audit log (customer
// decisions 43, 74). It is DisableRule with the client's checks: the
// rule must be one the client may remove, the server must leave the list
// to clients, and the change goes through ChangeClientDomain, which checks
// the owner and the access levels again under the lock. A rule already
// removed for the domain or the server changes nothing.
func ClientDisableRule(ctx context.Context, c Core, u model.User, d model.Domain, id model.RuleID, lockWait time.Duration) (*pipeline.ChangeResult, error) {
	if err := model.ClientMayRemove(id); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	state, err := LoadClientDomain(ctx, c, u, d)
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
	if !ClientRulesAllowed(srv) {
		return &pipeline.ChangeResult{}, ErrRulesNotClient
	}
	var server []model.RuleID
	if srv.ModSecurity.RemovedRules != nil {
		server = *srv.ModSecurity.RemovedRules
	}
	list := state.Effective.ModSecurity.RemovedRules.Value
	if state.Layer.ModSecRemovedRules != nil {
		list = *state.Layer.ModSecRemovedRules
	}
	if ruleCovered(server, id) || ruleCovered(list, id) {
		return &pipeline.ChangeResult{}, nil
	}
	v, err := json.Marshal(model.ModSecRemoved(nil, append(slices.Clone(list), id)))
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	return ChangeClientDomain(ctx, c, u, d, state.Version, []Edit{{Key: string(model.FieldModSecRemoveRule), Value: v}}, ClientChoices{}, lockWait)
}
