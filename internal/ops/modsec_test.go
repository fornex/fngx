// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// S-4, decisions 43 and 67: a rule is removed for one domain, starting
// from the list it inherits; a rule removed already changes nothing; a
// locked list is refused.
func TestDisableRule_S4(t *testing.T) {
	c := newFakeCore(t)
	srv, _ := c.st.LoadServer()
	inherited := []model.RuleID{"920350"}
	srv.Defaults.ModSecRemovedRules = &inherited
	server := []model.RuleID{"913100"}
	srv.ModSecurity.RemovedRules = &server
	if err := c.st.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	res, err := DisableRule(ctx, c, "alice.example", "942100", time.Second)
	if err != nil || !res.Changed {
		t.Fatalf("%+v %v", res, err)
	}
	layer, _ := c.st.LoadDomain("alice.example")
	if layer.ModSecRemovedRules == nil || !slices.Equal(*layer.ModSecRemovedRules, []model.RuleID{"920350", "942100"}) {
		t.Errorf("layer %v", layer.ModSecRemovedRules)
	}
	server = []model.RuleID{"913100", "930000-930999"}
	srv.ModSecurity.RemovedRules = &server
	if err := c.st.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	for _, id := range []model.RuleID{"942100", "920350", "913100", "930120"} {
		if res, err := DisableRule(ctx, c, "alice.example", id, time.Second); err != nil || res.Changed {
			t.Errorf("%s again: %+v %v", id, res, err)
		}
	}
	if _, err := DisableRule(ctx, c, "alice.example", "x", time.Second); err == nil {
		t.Error("bad rule accepted")
	}
	if _, err := DisableRule(ctx, c, "none.example", "942100", time.Second); !errors.Is(err, pipeline.ErrUnknownDomain) {
		t.Errorf("unknown domain: %v", err)
	}
	srv.Access = map[model.Field]model.Access{model.FieldModSecRemoveRule: model.AccessLocked}
	if err := c.st.SaveServer(srv); err != nil {
		t.Fatal(err)
	}
	if _, err := DisableRule(ctx, c, "bob.example", "942100", time.Second); !errors.Is(err, ErrRulesLocked) {
		t.Errorf("locked: %v", err)
	}
}

// Decision 66: a rule set change is a job that runs the supplied action;
// allowing ModSecurity sets up the audit log.
func TestCRSJob_S1(t *testing.T) {
	c := newFakeCore(t)
	jobs := Jobs{Dir: t.TempDir()}
	if _, err := jobs.CreateCRS("root", CRSInstall); !errors.Is(err, ErrNoCRS) {
		t.Errorf("without a runner: %v", err)
	}
	var got []string
	jobs.CRS = func(_ context.Context, action string) (*pipeline.ChangeResult, []string, error) {
		got = append(got, action)
		return &pipeline.ChangeResult{Changed: true}, []string{"careful"}, nil
	}
	if _, err := jobs.CreateCRS("root", "remove"); err == nil {
		t.Error("unknown action queued")
	}
	job, err := jobs.CreateCRS("root", CRSUpdate)
	if err != nil {
		t.Fatal(err)
	}
	if err := jobs.Run(ctx, c, job.ID); err != nil {
		t.Fatal(err)
	}
	job, _ = jobs.Load(job.ID)
	if !slices.Equal(got, []string{CRSUpdate}) || job.State != JobDone || !slices.Equal(job.Result.Warnings, []string{"careful"}) {
		t.Errorf("%v %+v", got, job.Result)
	}
	allowed := 0
	jobs.ModSecAllowed = func() []string { allowed++; return []string{"logrotate"} }
	srv, _ := c.st.LoadServer()
	job, err = jobs.CreateIn("modsecurity", "root", Version(srv), []Edit{{Key: "modsecurity.enabled", Value: json.RawMessage("true")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := jobs.Run(ctx, c, job.ID); err != nil {
		t.Fatal(err)
	}
	job, _ = jobs.Load(job.ID)
	if allowed != 1 || !slices.Equal(job.Result.Warnings, []string{"logrotate"}) {
		t.Errorf("allowed %d %+v", allowed, job.Result)
	}
}

// Decision 67: hosts of requests map to the registered domain that serves
// them, by name, alias or the www. and mail. names.
func TestHostDomains_S4(t *testing.T) {
	c := newFakeCore(t)
	got, err := HostDomains(ctx, c, []string{"alice.example", "www.alice.example", "mail.parked.example", "addon.alice.example", "nobody.example", "192.0.2.1", ""})
	if err != nil {
		t.Fatal(err)
	}
	if got["alice.example"] != "alice.example" || got["www.alice.example"] != "alice.example" || got["mail.parked.example"] != "alice.example" || got["addon.alice.example"] != "addon.example" {
		t.Errorf("%v", got)
	}
	for _, h := range []string{"nobody.example", "192.0.2.1", ""} {
		if _, ok := got[h]; ok {
			t.Errorf("%q mapped", h)
		}
	}
}
