// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
)

// The client's operations (A-7, U-8). The cPanel pages call them with the
// account name cPanel gave the admin module, never one from the request,
// and every other value from the client is treated as hostile: a domain
// must be a primary domain of that account, and only the settings the
// admin leaves to the client (access level "client") may change. The
// admin's operations above do not go through these checks.

// Errors of the client's operations.
var (
	// ErrNoDomain is returned for a domain that is not a domain of the
	// account. It is the same for a domain of another account and for
	// one that does not exist, so a client learns nothing about other
	// accounts.
	ErrNoDomain = errors.New("no such domain in this account")
	// ErrSuspended is returned for a change while the account is
	// suspended: its domains are served by Apache whatever their
	// settings say (customer decision 38).
	ErrSuspended = errors.New("the account is suspended; its settings cannot be changed")
)

// TabPHP is the client's tab of php.ini directives (U-9, PHP-3).
const TabPHP = "php"

// TabRules is the client's tab of own nginx rules (T-7); it has no
// fields, the page shows the rules text (LoadClientRules).
const TabRules = "rules"

// ClientTabs are the tabs of the client's domain page, in order (U-8,
// U-9, T-7).
var ClientTabs = []string{TabGeneral, TabFirewall, TabModules, TabModSec, TabPHP, TabRules}

// phpINIField is the client's php.ini list. The client's page shows it as
// a table of the directives the server allows (customer decision 71), not
// as a list (ClientINIRows, ClientINIEdit).
var phpINIField = Field{Key: string(model.FieldPHPINI), Kind: KindList}

// clientGroups are the groups of each tab of the client's domain page
// before the access levels are applied: what the client may see at most.
// The admin's own groups (proxy tuning, PHP-FPM pools) are not here.
func clientGroups(tab string) ([]Group, bool) {
	switch tab {
	case TabGeneral:
		tmpl := templateField
		tmpl.Kind, tmpl.AppTemplates = KindEnum, true
		return []Group{
			{ID: "general", Fields: append(slices.Clone(generalFields), tmpl)},
			{ID: "cache", Fields: slices.Clone(cacheFields)},
		}, true
	case TabFirewall:
		return []Group{
			{ID: "fw_limits", Fields: slices.Clone(fwLimitFields)},
			{ID: "fw_filters", Fields: slices.Clone(fwFilterFields)},
		}, true
	case TabModules:
		return []Group{{ID: "site", Fields: slices.Clone(siteFields)}}, true
	case TabModSec:
		return []Group{{ID: "modsec", Fields: slices.Clone(modsecFields)}}, true
	case TabPHP:
		return []Group{{ID: "php_ini", Fields: []Field{phpINIField}}}, true
	case TabRules:
		return nil, true
	}
	return nil, false
}

// ClientTab returns the groups of a tab of the client's domain page with
// only the fields the client may change under srv: a field whose access
// level is "admin" or "locked" is left out, so the client neither sees
// nor sends it (customer decision 73). Groups left without fields are
// dropped. ok is false for an unknown tab.
func ClientTab(srv model.Server, tab string) (groups []Group, ok bool) {
	all, ok := clientGroups(tab)
	if !ok {
		return nil, false
	}
	// Without the server's permission ModSecurity cannot be switched on
	// for a domain (decision 42): the tab would offer nothing that works.
	if tab == TabModSec && !srv.ModSecurity.Allowed() {
		return nil, true
	}
	// An empty client list of php.ini directives leaves the table without
	// rows (decision 37).
	if tab == TabPHP && len(srv.PHP.ClientININames()) == 0 {
		return nil, true
	}
	// The rules tab has no fields; it is a group of its own while the
	// server lets clients write rules.
	if tab == TabRules {
		if !srv.ClientRules.Allowed() {
			return nil, true
		}
		return []Group{{ID: "rules"}}, true
	}
	for _, g := range all {
		var fields []Field
		for _, f := range g.Fields {
			if clientField(srv, f) {
				fields = append(fields, f)
			}
		}
		if len(fields) > 0 {
			out := g
			out.Fields = fields
			groups = append(groups, out)
		}
	}
	return groups, true
}

// clientField reports whether the client may change f under srv.
func clientField(srv model.Server, f Field) bool {
	mf, ok := f.Setting()
	return ok && srv.AccessFor(mf) == model.AccessClient
}

// clientKeys returns the keys of every field of the client's pages the
// client may change under srv.
func clientKeys(srv model.Server) map[string]bool {
	keys := map[string]bool{}
	for _, tab := range ClientTabs {
		groups, _ := ClientTab(srv, tab)
		for _, g := range groups {
			for _, f := range g.Fields {
				keys[f.Key] = true
			}
		}
	}
	return keys
}

// ClientChoices are the values of the client's selects that only the
// caller knows. A change to a value that is not offered is refused, so a
// client cannot pick a PHP version that is not set up or a template the
// renderer does not have. A value already set may stay.
type ClientChoices struct {
	PHPVersions []model.PHPVersion
	// Templates are the application templates (T-4); "none" is always
	// a choice. Customer decision pending as an executor assumption:
	// every built-in and custom template is offered unless the admin
	// locks app_template.
	Templates []model.TemplateName
	// ClientRules, when set, is checked before the mode changes: a domain
	// whose rules have a location block stays in nginx mode (T-8,
	// customer decision 26).
	ClientRules *clientrules.Store
}

// ErrRulesHaveLocation is the error of the mode field while the domain's
// own rules have a location block (customer decision 26).
var ErrRulesHaveLocation = errors.New("the domain's own nginx rules have a location block, which works only in nginx mode; remove it from the rules first")

// ClientDomains returns the domains of account u with their effective
// settings, sorted by name (U-8).
func ClientDomains(ctx context.Context, c Core, u model.User) ([]DomainRow, error) {
	if err := u.Validate(); err != nil {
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
	src, done, err := c.Source()
	if err != nil {
		return nil, err
	}
	defer done()
	acct, err := src.Account(ctx, u)
	if err != nil {
		return nil, err
	}
	rows := accountRows(st, srv, acct)
	sortRows(rows)
	return rows, nil
}

// checkOwner fails with ErrNoDomain unless d is a primary domain of u in
// the cPanel data (A-7). It returns the account.
func checkOwner(ctx context.Context, src pipeline.Source, u model.User, d model.Domain) (pipeline.Account, error) {
	// Every error of Owner reads as "no such domain": its text may name
	// other accounts (a domain listed by several) or files. A domain that
	// cPanel lists for this account twice is not the client's to change
	// either.
	owner, err := src.Owner(ctx, d)
	if err != nil || owner != u {
		return pipeline.Account{}, ErrNoDomain
	}
	acct, err := src.Account(ctx, u)
	if err != nil {
		return pipeline.Account{}, err
	}
	for _, cd := range acct.Domains {
		if cd.Name == d {
			return acct, nil
		}
	}
	return pipeline.Account{}, ErrNoDomain
}

// LoadClientDomain reads the settings of d for account u (U-8). A domain
// of another account, or one that does not exist or has no settings file,
// is ErrNoDomain.
func LoadClientDomain(ctx context.Context, c Core, u model.User, d model.Domain) (*DomainState, error) {
	if err := u.Validate(); err != nil {
		return nil, err
	}
	if err := d.Validate(); err != nil {
		return nil, ErrNoDomain
	}
	src, done, err := c.Source()
	if err != nil {
		return nil, err
	}
	_, err = checkOwner(ctx, src, u, d)
	done()
	if err != nil {
		return nil, err
	}
	ds, err := LoadDomain(ctx, c, d)
	if errors.Is(err, pipeline.ErrUnknownDomain) {
		return nil, ErrNoDomain
	}
	if err != nil {
		return nil, err
	}
	if ds.User != u {
		// The domain moved to another account in the meantime.
		return nil, ErrNoDomain
	}
	return ds, nil
}

// ChangeClientDomain applies the client's edits to the domain layer of d
// and rebuilds d (U-8, A-7). It is ChangeDomain with the client's checks:
// d must be a primary domain of u, checked before and again under the
// lock; every edit must be a field the client may change under the
// server layer read under the lock; the result goes through
// model.CheckClientChange (the cache and ModSecurity must be allowed on
// the server, php.ini entries must be on the client list); and a PHP
// version or template that changes must be one of choices.
//
// A refused edit changes nothing. Errors for one field are an EditError
// with the field's key.
func ChangeClientDomain(ctx context.Context, c Core, u model.User, d model.Domain, version string, edits []Edit, choices ClientChoices, lockWait time.Duration) (*pipeline.ChangeResult, error) {
	if err := u.Validate(); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	if err := d.Validate(); err != nil {
		return &pipeline.ChangeResult{}, ErrNoDomain
	}
	owned := func() error { return clientOwned(ctx, c, u, d) }
	if err := owned(); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	return changeWithin(ctx, c, lockWait, pipeline.Target{Domains: []model.Domain{d}}, func(st *store.Store) (func(*store.Store) error, error) {
		// The owner and the server layer may have changed while the
		// change waited for the lock.
		if err := owned(); err != nil {
			return nil, err
		}
		srv, err := LoadServer(st)
		if err != nil {
			return nil, err
		}
		if err := checkClientKeys(srv, edits); err != nil {
			return nil, err
		}
		before, err := st.LoadDomain(d)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNoDomain
		}
		if err != nil {
			return nil, err
		}
		if Version(before) != version {
			return nil, ErrConflict
		}
		after, err := EditSettings(before, edits)
		if err != nil {
			return nil, err
		}
		if before.Mode != nil && after.Mode == nil {
			return nil, &EditError{Fields: map[string]error{string(model.FieldMode): ErrNoMode}}
		}
		if len(before.Diff(after)) == 0 {
			return nil, nil
		}
		if err := checkChoices(before, after, choices); err != nil {
			return nil, err
		}
		user, err := st.LoadUser(u)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if choices.ClientRules != nil {
			was, now := model.Resolve(srv, user, before).Mode.Value, model.Resolve(srv, user, after).Mode.Value
			if was != now && now != model.ModeNginx && ClientRulesLocation(srv, choices.ClientRules, u, d) {
				return nil, &EditError{Fields: map[string]error{string(model.FieldMode): ErrRulesHaveLocation}}
			}
		}
		if err := model.CheckClientChange(srv, before, after, inheritedRules(before, model.Resolve(srv, user, before))...); err != nil {
			return nil, err
		}
		if err := st.SaveDomain(d, after); err != nil {
			return nil, err
		}
		return func(st *store.Store) error { return st.SaveDomain(d, before) }, nil
	})
}

// clientOwned fails with ErrNoDomain unless d is a primary domain of u,
// and with ErrSuspended while u is suspended.
func clientOwned(ctx context.Context, c Core, u model.User, d model.Domain) error {
	src, done, err := c.Source()
	if err != nil {
		return err
	}
	defer done()
	acct, err := checkOwner(ctx, src, u, d)
	if err != nil {
		return err
	}
	if acct.Suspended {
		return ErrSuspended
	}
	return nil
}

// checkClientKeys refuses edits of fields the client may not change.
// The form only has the client's fields; anything else was forged, or the
// admin changed an access level after the page was loaded.
func checkClientKeys(srv model.Server, edits []Edit) error {
	allowed := clientKeys(srv)
	// A form names each field once; more edits than fields, or a field
	// twice, is not a form (and would make the edits retried one by one
	// under the lock).
	if len(edits) > len(allowed) {
		return fmt.Errorf("%w: %d edits", ErrBadValue, len(edits))
	}
	seen := make(map[string]bool, len(edits))
	var denied []string
	for _, e := range edits {
		if seen[e.Key] {
			return fmt.Errorf("%w: %s given twice", ErrBadValue, e.Key)
		}
		seen[e.Key] = true
		if !allowed[e.Key] {
			denied = append(denied, e.Key)
		}
	}
	if len(denied) == 0 {
		return nil
	}
	sort.Strings(denied)
	denied = slices.Compact(denied)
	return fmt.Errorf("%w: client may not change %s", model.ErrNotPermitted, strings.Join(denied, ", "))
}

// errNotOffered is the error of a select value that is not offered.
var errNotOffered = fmt.Errorf("%w: not one of the offered values", ErrBadValue)

// checkChoices refuses a PHP version or a template that changes to a
// value that is not offered.
func checkChoices(before, after model.Settings, choices ClientChoices) error {
	ee := &EditError{Fields: map[string]error{}}
	if v := after.PHPVersion; v != nil && (before.PHPVersion == nil || *before.PHPVersion != *v) && !slices.Contains(choices.PHPVersions, *v) {
		ee.Fields[string(model.FieldPHPVersion)] = errNotOffered
	}
	if t := after.AppTemplate; t != nil && (before.AppTemplate == nil || *before.AppTemplate != *t) &&
		*t != model.TemplateNone && !slices.Contains(choices.Templates, *t) {
		ee.Fields[string(model.FieldAppTemplate)] = errNotOffered
	}
	if len(ee.Fields) > 0 {
		return ee
	}
	return nil
}

// INIRow is one directive of the client's php.ini table (customer
// decision 71): the domain's own value, empty when it is inherited, and
// the value in force.
type INIRow struct {
	Name model.ININame
	// Value is the domain's own value; Set says whether it has one.
	Value string
	Set   bool
	// Effective is the value in force for the client's list; empty when
	// none is set on any layer.
	Effective string
	// Provider: the admin's own php.ini list sets the directive, which
	// wins over the client's value; the admin's value is not shown.
	Provider bool
}

// INIFormKey is the form key of a directive of the php.ini table.
func INIFormKey(n model.ININame) string { return "ini." + string(n) }

// clientININames returns the directives the client may set, sorted.
func clientININames(srv model.Server) []model.ININame {
	allowed := srv.PHP.ClientININames()
	names := make([]model.ININame, 0, len(allowed))
	for n := range allowed {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// ClientINIRows returns the php.ini table of a domain: one row for each
// directive the server lets clients set (decision 37). Entries of the
// layer for other directives are not shown; ClientINIEdit keeps them.
func ClientINIRows(srv model.Server, layer model.Settings, eff model.Effective) []INIRow {
	own := map[model.ININame]string{}
	if layer.INI != nil {
		for _, e := range *layer.INI {
			n, v := e.Split()
			own[n] = v
		}
	}
	inForce := map[model.ININame]string{}
	for _, e := range eff.PHP.INI {
		n, v := e.Split()
		inForce[n] = v
	}
	admin := map[model.ININame]bool{}
	for _, e := range eff.PHP.AdminINI {
		n, _ := e.Split()
		admin[n] = true
	}
	var rows []INIRow
	for _, n := range clientININames(srv) {
		v, set := own[n]
		row := INIRow{Name: n, Value: v, Set: set, Provider: admin[n]}
		if !row.Provider {
			row.Effective = inForce[n]
		}
		rows = append(rows, row)
	}
	return rows
}

// ClientINIEdit turns the php.ini table of a form into the edit of the
// domain's "php_ini" list, layer being the domain's stored layer: a
// directive with a value is set, an empty one is inherited. Entries of
// the layer for directives not on the client's list are kept as they
// are; the list is unset when nothing is left. Form keys other than the
// table's are ignored; the change is checked again in ChangeClientDomain,
// against the layer under the lock. Errors are keyed by form key.
func ClientINIEdit(srv model.Server, layer model.Settings, form map[string][]string) (Edit, map[string]error) {
	errs := map[string]error{}
	allowed := srv.PHP.ClientININames()
	var list []model.INIEntry
	if layer.INI != nil {
		for _, e := range *layer.INI {
			if n, _ := e.Split(); !allowed[n] {
				list = append(list, e)
			}
		}
	}
	for _, n := range clientININames(srv) {
		vals := form[INIFormKey(n)]
		if len(vals) > 1 {
			errs[INIFormKey(n)] = fmt.Errorf("%w: given twice", ErrBadValue)
			continue
		}
		v := ""
		if len(vals) == 1 {
			v = strings.TrimSpace(vals[0])
		}
		if v == "" {
			continue
		}
		e := model.INIEntry(string(n) + "=" + v)
		if err := e.Validate(); err != nil {
			errs[INIFormKey(n)] = err
			continue
		}
		list = append(list, e)
	}
	if len(errs) > 0 {
		return Edit{}, errs
	}
	value := json.RawMessage("null")
	if len(list) > 0 {
		data, err := json.Marshal(list)
		if err != nil {
			return Edit{}, map[string]error{"": err}
		}
		value = data
	}
	return Edit{Key: string(model.FieldPHPINI), Value: value}, nil
}

// inheritedRules returns the removed ModSecurity rules a domain without
// its own list inherits (the account's or the server defaults'), which
// the client's first list starts from (model.CheckClientChange).
func inheritedRules(layer model.Settings, eff model.Effective) []model.RuleID {
	if layer.ModSecRemovedRules != nil {
		return nil
	}
	return eff.ModSecurity.RemovedRules.Value
}

// ClientRuleErrors checks the rules a client's edits add to the list of
// removed ModSecurity rules of the domain whose settings are state
// (decision 43), so the form can say which rule cannot be removed;
// ChangeClientDomain refuses them again. Errors are keyed by field.
func ClientRuleErrors(state *DomainState, edits []Edit) map[string]error {
	had := inheritedRules(state.Layer, state.Effective)
	if state.Layer.ModSecRemovedRules != nil {
		had = *state.Layer.ModSecRemovedRules
	}
	key := string(model.FieldModSecRemoveRule)
	for _, e := range edits {
		if e.Key != key {
			continue
		}
		var ids []model.RuleID
		if err := json.Unmarshal(e.Value, &ids); err != nil {
			return nil // the change reports it
		}
		for _, id := range ids {
			if slices.Contains(had, id) {
				continue
			}
			if err := model.ClientMayRemove(id); err != nil {
				return map[string]error{key: err}
			}
		}
	}
	return nil
}
