// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"fmt"

	"github.com/fornex/fngx/internal/logs"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// AccessLogSource is a cPanel data source that knows the access logs of a
// domain (cpanel.Source.AccessLogs). A source without it has none.
type AccessLogSource interface {
	AccessLogs(ctx context.Context, u model.User, d model.Domain) ([]string, error)
}

// DomainLogs returns what the logs of d depend on (U-7, decision 62): its
// names and home directory from the cPanel data, and its access logs.
func DomainLogs(ctx context.Context, c Core, d model.Domain) (logs.Domain, error) {
	out := logs.Domain{Name: d}
	if err := d.Validate(); err != nil {
		return out, err
	}
	src, done, err := c.Source()
	if err != nil {
		return out, err
	}
	defer done()
	u, err := src.Owner(ctx, d)
	if err != nil {
		return out, err
	}
	acct, err := src.Account(ctx, u)
	if err != nil {
		return out, err
	}
	found := false
	for _, dom := range acct.Domains {
		if dom.Name == d {
			found = true
			out.Names, out.Home = dom.Aliases, dom.HomeDir
			if dom.ServiceName != "" {
				out.Names = append(out.Names, dom.ServiceName)
			}
		}
	}
	if !found {
		return out, fmt.Errorf("%w: %s is not a domain of account %s (an alias or a parked name has the logs of its domain)", pipeline.ErrNotFound, d, u)
	}
	if a, ok := src.(AccessLogSource); ok {
		if out.AccessLogs, err = a.AccessLogs(ctx, u, d); err != nil {
			return out, err
		}
	}
	return out, nil
}
