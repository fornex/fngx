// SPDX-License-Identifier: GPL-3.0-or-later

package hooks

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// MaxInput bounds the hook input that is decoded. Certificate events
// carry the certificate, key and chain; anything larger is read to the
// end, as cPanel requires, and turned into a full reconcile.
const MaxInput = 4 << 20

// Entry is one queued event: what to reconcile. It holds no other event
// data: the data of Accounts::Create, for example, includes the account
// password (observed), so it is never stored or logged.
type Entry struct {
	Time time.Time `json:"time"`
	// Event is "Category::Name".
	Event string         `json:"event"`
	Users []model.User   `json:"users,omitempty"`
	Names []model.Domain `json:"names,omitempty"`
	// Domains are rebuilt by name (Event.Domains).
	Domains []model.Domain `json:"domains,omitempty"`
	// Full asks for a reconcile of every account.
	Full bool `json:"full,omitempty"`
	// Reason says why the entry is full when the event is not of
	// KindFull, for the journal.
	Reason string `json:"reason,omitempty"`
	// Rename is an account cPanel renamed (Event.Rename).
	Rename *Rename `json:"rename,omitempty"`
}

// Rename is an account's old and new name.
type Rename struct {
	From model.User `json:"from"`
	To   model.User `json:"to"`
}

type input struct {
	Context struct {
		Category string `json:"category"`
		Event    string `json:"event"`
		Stage    string `json:"stage"`
	} `json:"context"`
	Data map[string]json.RawMessage `json:"data"`
}

// Parse reads the hook input from r to the end and returns the entry to
// queue. An input it cannot use still gives an entry, a full one, so that
// a change is never lost because the data looked different than expected;
// the error is then nil and Reason says what was wrong. The error is
// non-nil only when r cannot be read.
func Parse(r io.Reader, now time.Time) (Entry, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxInput+1))
	if err != nil {
		return Entry{}, err
	}
	e := Entry{Time: now.UTC()}
	if len(data) > MaxInput {
		if _, err := io.Copy(io.Discard, r); err != nil {
			return Entry{}, err
		}
		e.Full, e.Reason = true, "input larger than the limit"
		return e, nil
	}
	var in input
	if err := json.Unmarshal(data, &in); err != nil {
		e.Full, e.Reason = true, "input is not JSON"
		return e, nil
	}
	c := in.Context
	e.Event = c.Category + "::" + c.Event
	ev, ok := Find(c.Category, c.Event)
	switch {
	case !ok:
		e.Full, e.Reason = true, "event not registered by "+product.Name
		return e, nil
	case c.Stage != "" && c.Stage != Stage:
		e.Full, e.Reason = true, "unexpected stage "+c.Stage
		return e, nil
	case ev.Kind == KindFull:
		e.Full = true
		e.Rename = rename(in.Data, ev.Rename)
		return e, nil
	}
	if sd := ev.SubDomain; sd != nil {
		// The subdomain is what the event changed (a removal): without it
		// only a full reconcile removes it.
		label, ok1 := field(in.Data, sd[0])
		root, ok2 := field(in.Data, sd[1])
		d, err := model.ParseDomain(label + "." + root)
		if !ok1 || !ok2 || err != nil {
			e.Full, e.Reason = true, fmt.Sprintf("no valid %s and %s in the event data", sd[0], sd[1])
			return e, nil
		}
		e.Domains = append(e.Domains, d)
	}
	for _, f := range ev.Domains {
		if s, ok := field(in.Data, f); ok {
			if d, err := model.ParseDomain(s); err == nil {
				e.Domains = append(e.Domains, d)
			}
		}
	}
	if ev.Kind == KindName && ev.Numbered {
		names, bad := numbered(in.Data, ev.Fields)
		switch {
		case bad != "":
			e.Domains = nil
			e.Full, e.Reason = true, "invalid "+bad+" in the event data"
			return e, nil
		case len(names) > 0:
			e.Names = names
			return e, nil
		}
	}
	for _, f := range ev.Fields {
		s, ok := field(in.Data, f)
		if !ok {
			continue
		}
		switch ev.Kind {
		case KindUser:
			if u, err := model.ParseUser(s); err == nil && s != "root" {
				e.Users = []model.User{u}
				return e, nil
			}
		case KindName:
			if d, err := model.ParseDomain(s); err == nil {
				e.Names = []model.Domain{d}
				return e, nil
			}
		}
	}
	e.Domains = nil
	e.Full, e.Reason = true, fmt.Sprintf("no valid %s in the event data", strings.Join(ev.Fields, " or "))
	return e, nil
}

// rename returns the rename the event data name at the paths of r, or nil
// when they are missing, invalid or the same name.
func rename(data map[string]json.RawMessage, r *[2]string) *Rename {
	if r == nil {
		return nil
	}
	from, ok1 := field(data, r[0])
	to, ok2 := field(data, r[1])
	if !ok1 || !ok2 || from == to || from == "root" || to == "root" {
		return nil
	}
	f, err1 := model.ParseUser(from)
	t, err2 := model.ParseUser(to)
	if err1 != nil || err2 != nil {
		return nil
	}
	return &Rename{From: f, To: t}
}

// numbered returns the domains named by the top-level keys "<field>-<n>"
// of the event data, in the order of n, or the first key whose value is
// not a domain.
func numbered(data map[string]json.RawMessage, fields []string) ([]model.Domain, string) {
	type item struct {
		n int
		d model.Domain
	}
	var items []item
	for k := range data {
		for _, f := range fields {
			num, ok := strings.CutPrefix(k, f+"-")
			if !ok {
				continue
			}
			n, err := strconv.Atoi(num)
			if err != nil || n < 0 || strconv.Itoa(n) != num {
				continue
			}
			s, ok := field(data, k)
			d, err := model.ParseDomain(s)
			if !ok || err != nil {
				return nil, k
			}
			items = append(items, item{n, d})
		}
	}
	slices.SortFunc(items, func(a, b item) int { return cmp.Compare(a.n, b.n) })
	var out []model.Domain
	for _, it := range items {
		if !slices.Contains(out, it.d) {
			out = append(out, it.d)
		}
	}
	return out, ""
}

// field returns the string at a dotted path of the event data.
func field(data map[string]json.RawMessage, path string) (string, bool) {
	keys := strings.Split(path, ".")
	cur := data
	for i, k := range keys {
		raw, ok := cur[k]
		if !ok {
			return "", false
		}
		if i == len(keys)-1 {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return "", false
			}
			return s, true
		}
		cur = nil
		if err := json.Unmarshal(raw, &cur); err != nil || cur == nil {
			return "", false
		}
	}
	return "", false
}
