// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"fmt"
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// RuleParts are the names of the parts of the admin's rules of a domain
// (T-6), in the order a page shows them.
var RuleParts = []string{"http-rewrite", "http-include", "https-rewrite", "https-include"}

// RulePart returns the text of part in r, or an error for an unknown
// part.
func RulePart(r *render.AdminRules, part string) (*string, error) {
	switch part {
	case "http-rewrite":
		return &r.HTTPRewrite, nil
	case "http-include":
		return &r.HTTPInclude, nil
	case "https-rewrite":
		return &r.HTTPSRewrite, nil
	case "https-include":
		return &r.HTTPSInclude, nil
	}
	return nil, fmt.Errorf("unknown part %q: want one of %v", part, RuleParts)
}

// ChangeAdminRules replaces the admin's rules of d and rebuilds d (T-6,
// U-5). The rules are trusted text from root: the rebuild runs nginx -t,
// and rules nginx refuses are put back as they were (A-5). version is
// the Version of the rules the form was built from; empty takes the
// current ones. It waits at most lockWait for another operation.
func ChangeAdminRules(ctx context.Context, c Core, rules *adminrules.Store, d model.Domain, version string, after render.AdminRules, lockWait time.Duration) (*pipeline.ChangeResult, error) {
	if err := d.Validate(); err != nil {
		return &pipeline.ChangeResult{}, err
	}
	for _, p := range RuleParts {
		if text, _ := RulePart(&after, p); len(*text) > adminrules.MaxSize {
			return &pipeline.ChangeResult{}, fmt.Errorf("%s: larger than %d bytes", p, adminrules.MaxSize)
		}
	}
	return changeWithin(ctx, c, lockWait, pipeline.Target{Domains: []model.Domain{d}}, func(*store.Store) (func(*store.Store) error, error) {
		before, err := rules.Load(d)
		if err != nil {
			return nil, err
		}
		if version != "" && Version(before) != version {
			return nil, ErrConflict
		}
		if before == after {
			return nil, nil
		}
		if err := rules.Save(d, after); err != nil {
			return nil, err
		}
		return func(*store.Store) error { return rules.Save(d, before) }, nil
	})
}
