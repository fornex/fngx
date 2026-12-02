// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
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
	if slices.Contains(server, id) || slices.Contains(list, id) {
		return &pipeline.ChangeResult{}, nil
	}
	next := model.ModSecRemoved(nil, append(slices.Clone(list), id))
	v, err := json.Marshal(next)
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	return ChangeDomain(ctx, c, d, state.Version, []Edit{{Key: string(model.FieldModSecRemoveRule), Value: v}}, lockWait)
}
