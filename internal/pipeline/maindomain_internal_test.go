// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"reflect"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

func names(main string, sub []string, all ...string) accountNames {
	r := accountNames{Main: model.Domain(main)}
	for _, n := range append([]string{main}, sub...) {
		r.Names = append(r.Names, model.Domain(n))
		r.All = append(r.All, model.Domain(n))
	}
	for _, n := range all {
		r.All = append(r.All, model.Domain(n))
	}
	return r
}

func TestRenamedDomains(t *testing.T) {
	type pairs = [][2]model.Domain
	tests := []struct {
		name     string
		old, now accountNames
		want     pairs
	}{
		{"no record", accountNames{}, names("n.test", nil), nil},
		{"same main", names("a.test", nil), names("a.test", nil), nil},
		{"main and subdomain", names("a.test", []string{"blog.a.test", "shop.a.test"}), names("n.test", []string{"blog.n.test", "shop.a.test"}),
			pairs{{"a.test", "n.test"}, {"blog.a.test", "blog.n.test"}}},
		// shop.n.test was an addon domain of the account before: a domain
		// of its own, whose data must stay.
		{"new name was an addon", names("a.test", []string{"shop.a.test"}, "shop.n.test"), names("n.test", nil, "shop.n.test"),
			pairs{{"a.test", "n.test"}}},
		// The new main was an alias (a parked domain) before.
		{"new main was an alias", names("a.test", nil, "n.test"), names("n.test", nil), nil},
		// The old main is still a name of the account (now an alias).
		{"old main still used", names("a.test", nil), names("n.test", nil, "a.test"), nil},
		// The new main is a subdomain of the old one, which it was before.
		{"new main under the old", names("a.test", []string{"x.a.test"}), names("x.a.test", nil), nil},
		// The new main was not a domain before, but the old main's
		// subdomain names collide with nothing.
		{"new main above the old", names("x.a.test", []string{"y.x.a.test"}), names("a.test", []string{"y.a.test"}),
			pairs{{"x.a.test", "a.test"}, {"y.x.a.test", "y.a.test"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := renamedDomains(tt.old, tt.now); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("renamedDomains = %v, want %v", got, tt.want)
			}
		})
	}
}
