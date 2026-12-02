// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"slices"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// U-7, decision 62: the logs of a domain are found by its names in the
// cPanel data; the service name counts as one of them.
func TestDomainLogs_U7(t *testing.T) {
	c := newFakeCore(t)
	d, err := DomainLogs(context.Background(), c, "addon.example")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(d.Names, "www.addon.example") || !slices.Contains(d.Names, model.Domain("addon.alice.example")) || d.AccessLogs != nil {
		t.Errorf("logs %+v", d)
	}
	if _, err := DomainLogs(context.Background(), c, "unknown.example"); err == nil {
		t.Error("unknown domain accepted")
	}
	if _, err := DomainLogs(context.Background(), c, "../x"); err == nil {
		t.Error("bad name accepted")
	}
}
