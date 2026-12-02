// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
)

// Keys of the blocked addresses (row 26, U-3): the server list blocks on
// every domain, the domain list on one domain.
const (
	ServerDenyKey = "firewall.deny"
	DomainDenyKey = string(model.FieldFwDeny)
)

// ParseBlocks reads addresses and networks separated by spaces, commas or
// new lines and returns them in canonical form without repeats
// (model.ParseIPBlock, N-6).
func ParseBlocks(text string) ([]model.IPBlock, error) {
	var out []model.IPBlock
	var errs []error
	for _, s := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		b, err := model.ParseIPBlock(s)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	return out, errors.Join(errs...)
}

// EditBlocks returns list with add appended and remove taken out; an
// entry already in the list is not added twice. changed says whether the
// list differs from the one given.
func EditBlocks(list, add, remove []model.IPBlock) (out []model.IPBlock, changed bool) {
	for _, b := range list {
		if slices.Contains(remove, b) {
			changed = true
			continue
		}
		out = append(out, b)
	}
	for _, b := range add {
		if !slices.Contains(out, b) && !slices.Contains(remove, b) {
			out = append(out, b)
			changed = true
		}
	}
	return out, changed
}

// SearchBlocks returns the entries of list that contain text, or, when
// text is an address, the entries whose network holds it.
func SearchBlocks(list []model.IPBlock, text string) []model.IPBlock {
	text = strings.TrimSpace(text)
	if text == "" {
		return list
	}
	addr, aerr := model.ParseIPBlock(text)
	var out []model.IPBlock
	for _, b := range list {
		switch {
		case strings.Contains(string(b), text):
		case aerr == nil && !strings.Contains(string(addr), "/") && b.Prefix().Contains(addr.Prefix().Addr()):
		default:
			continue
		}
		out = append(out, b)
	}
	return out
}

// blocksEdit is the edit that sets key to list; an empty list removes the
// key, so the value is inherited again (for a domain) or none (server).
func blocksEdit(key string, list []model.IPBlock) (Edit, error) {
	if len(list) == 0 {
		return Edit{Key: key}, nil
	}
	raw, err := json.Marshal(list)
	return Edit{Key: key, Value: raw}, err
}

// ServerDeny returns the server's blocked addresses.
func ServerDeny(s model.Server) []model.IPBlock {
	if s.Firewall.Deny == nil {
		return nil
	}
	return *s.Firewall.Deny
}

// ServerDenyEdits returns the edits of the server layer that add and
// remove addresses of its list; none when nothing changes. The edits go
// to ChangeServer or to a background job (Jobs.Create), since the list
// is in every domain's configuration.
func ServerDenyEdits(s model.Server, add, remove []model.IPBlock) ([]Edit, error) {
	list, changed := EditBlocks(ServerDeny(s), add, remove)
	if !changed {
		return nil, nil
	}
	e, err := blocksEdit(ServerDenyKey, list)
	if err != nil {
		return nil, err
	}
	if _, err := EditServer(s, []Edit{e}); err != nil {
		return nil, err
	}
	return []Edit{e}, nil
}

// DomainDeny returns the domain layer's own blocked addresses; ok is false
// when the domain inherits the list.
func DomainDeny(s model.Settings) (list []model.IPBlock, ok bool) {
	if s.Deny == nil {
		return nil, false
	}
	return *s.Deny, true
}

// ErrDenyLocked is returned for a change of a domain's own list while the
// server locks fw_deny: the domain's list would have no effect.
var ErrDenyLocked = errors.New("the server locks the blocked addresses of domains; change the server's list or the access level on the firewall page")

// ChangeDomainDeny adds and removes addresses of the domain's own list and
// rebuilds the domain, as ChangeDomain does. A domain that inherits its
// list starts from the inherited one, since its own list replaces it.
// version is the Version of the domain layer; an empty version takes the
// current layer (the command line).
func ChangeDomainDeny(ctx context.Context, c Core, d model.Domain, version string, add, remove []model.IPBlock, lockWait time.Duration) (*pipeline.ChangeResult, error) {
	if err := d.Validate(); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	src, done, err := c.Source()
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	owner, err := src.Owner(ctx, d)
	done()
	if errors.Is(err, pipeline.ErrNotFound) {
		return &pipeline.ChangeResult{}, fmt.Errorf("%w: %s is not in the cPanel data", pipeline.ErrUnknownDomain, d)
	}
	if err != nil {
		return &pipeline.ChangeResult{}, err
	}
	return changeWithin(ctx, c, lockWait, pipeline.Target{Domains: []model.Domain{d}}, func(st *store.Store) (func(*store.Store) error, error) {
		before, err := st.LoadDomain(d)
		if err != nil {
			return nil, err
		}
		if version != "" && Version(before) != version {
			return nil, ErrConflict
		}
		srv, err := LoadServer(st)
		if err != nil {
			return nil, err
		}
		if srv.AccessFor(model.FieldFwDeny) == model.AccessLocked {
			return nil, ErrDenyLocked
		}
		user, err := st.LoadUser(owner)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		// What the domain gets without a list of its own.
		bare := before
		bare.Deny = nil
		inherited := model.Resolve(srv, user, bare).Firewall.Deny.Value
		cur, own := DomainDeny(before)
		if !own {
			cur = inherited
		}
		list, changed := EditBlocks(cur, add, remove)
		if !changed {
			return nil, nil
		}
		e, err := blocksEdit(DomainDenyKey, list)
		if err != nil {
			return nil, err
		}
		if len(list) == 0 && len(inherited) > 0 {
			// An empty list of its own, not the inherited one.
			e.Value = json.RawMessage("[]")
		}
		after, err := EditSettings(before, []Edit{e})
		if err != nil {
			return nil, err
		}
		if err := st.SaveDomain(d, after); err != nil {
			return nil, err
		}
		return func(st *store.Store) error { return st.SaveDomain(d, before) }, nil
	})
}
