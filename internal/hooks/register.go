// SPDX-License-Identifier: GPL-3.0-or-later

package hooks

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/fornex/fngx/internal/product"
)

// Default locations. Proposals of the developer, except the hook script
// directory, which cPanel recommends for hook scripts
// (docs/discovery/cpanel.md, section 2).
var (
	DefaultQueueDir = "/var/lib/" + product.Name + "/queue"
	DefaultQueueTmp = "/var/lib/" + product.Name + "/queue.tmp"
	// DefaultScript is the script registered with cPanel; it runs
	// "fngx hook event".
	DefaultScript = "/usr/local/cpanel/3rdparty/bin/" + product.Name + "-hook"
	// DefaultManageHooks is cPanel's hook registration tool.
	DefaultManageHooks = "/usr/local/cpanel/bin/manage_hooks"
)

// ScriptText is the hook script for the program at prog, which it runs
// as "prog hook event ARGS". manage_hooks runs the script with --describe
// when a hook is added (observed); the program answers that itself (see
// the cli package). args must not need quoting.
func ScriptText(prog string, args []string) string {
	a := ""
	if len(args) > 0 {
		a = " " + strings.Join(args, " ")
	}
	return "#!/bin/sh\n" +
		"# Installed by " + product.Name + ": runs on cPanel hook events (A-2).\n" +
		"exec " + prog + " hook event" + a + " \"$@\"\n"
}

// Runner runs a command without a shell and returns its standard output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Hook is one registration found in cPanel's hook list.
type Hook struct {
	Category string
	Event    string
	Stage    string
	Escalate bool
}

// listEntry is one hook of "manage_hooks list --output=JSON". Values were
// observed as strings ("1", "post"); numbers are accepted as well.
type listEntry struct {
	Hook          string          `json:"hook"`
	Stage         string          `json:"stage"`
	ExecType      string          `json:"exectype"`
	EscalatePrivs json.RawMessage `json:"escalateprivs"`
}

// Registered lists the hooks registered for script.
func Registered(ctx context.Context, run Runner, manageHooks, script string) ([]Hook, error) {
	out, err := run(ctx, manageHooks, "list", "--output=JSON")
	if err != nil {
		return nil, err
	}
	var all map[string]map[string][]listEntry
	if err := json.Unmarshal(out, &all); err != nil {
		return nil, fmt.Errorf("manage_hooks list: %w", err)
	}
	var hooks []Hook
	for cat, events := range all {
		for ev, list := range events {
			for _, h := range list {
				if h.Hook != script {
					continue
				}
				hooks = append(hooks, Hook{Category: cat, Event: ev, Stage: h.Stage, Escalate: truthy(h.EscalatePrivs)})
			}
		}
	}
	slices.SortFunc(hooks, func(a, b Hook) int {
		return cmp.Or(cmp.Compare(a.Category, b.Category), cmp.Compare(a.Event, b.Event))
	})
	return hooks, nil
}

func truthy(raw json.RawMessage) bool {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == "1"
	}
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return n == 1
	}
	return false
}

// Plan is what Register would change.
type Plan struct {
	// Add are the events to register.
	Add []Event
	// Remove are registrations of script that are not wanted: events no
	// longer in Events, a wrong stage or privilege setting, duplicates.
	Remove []Hook
}

// Empty reports whether nothing needs to change.
func (p Plan) Empty() bool { return len(p.Add) == 0 && len(p.Remove) == 0 }

// PlanRegister compares the registered hooks with Events.
func PlanRegister(have []Hook) Plan {
	var p Plan
	ok := map[string]bool{}
	for _, h := range have {
		ev, found := Find(h.Category, h.Event)
		key := h.Category + "::" + h.Event
		if found && h.Stage == Stage && h.Escalate == ev.Escalate && !ok[key] {
			ok[key] = true
			continue
		}
		p.Remove = append(p.Remove, h)
	}
	for _, ev := range Events {
		key := ev.Category + "::" + ev.Name
		if !ok[key] {
			p.Add = append(p.Add, ev)
		}
	}
	return p
}

// Register makes cPanel's registrations of script match Events: it adds
// the missing ones and deletes the wrong ones. Running it again changes
// nothing. "manage_hooks del" removes every registration of the script
// for an event, so an event with a wrong registration is deleted and
// added again.
func Register(ctx context.Context, run Runner, manageHooks, script string) (Plan, error) {
	have, err := Registered(ctx, run, manageHooks, script)
	if err != nil {
		return Plan{}, err
	}
	p := PlanRegister(have)
	readd := map[string]bool{}
	for _, h := range p.Remove {
		if err := del(ctx, run, manageHooks, script, h.Category, h.Event); err != nil {
			return p, err
		}
		readd[h.Category+"::"+h.Event] = true
	}
	for _, ev := range Events {
		key := ev.Category + "::" + ev.Name
		if readd[key] && !slices.ContainsFunc(p.Add, func(a Event) bool { return a.Category == ev.Category && a.Name == ev.Name }) {
			p.Add = append(p.Add, ev)
		}
	}
	for _, ev := range p.Add {
		args := []string{"add", "script", script, "--category=" + ev.Category, "--event=" + ev.Name, "--stage=" + Stage}
		if ev.Escalate {
			args = append(args, "--escalateprivs")
		}
		if _, err := run(ctx, manageHooks, args...); err != nil {
			return p, fmt.Errorf("register %s::%s: %w", ev.Category, ev.Name, err)
		}
	}
	return p, nil
}

// Unregister deletes every registration of script. It returns the events
// it deleted.
func Unregister(ctx context.Context, run Runner, manageHooks, script string) ([]Hook, error) {
	have, err := Registered(ctx, run, manageHooks, script)
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	var removed []Hook
	for _, h := range have {
		key := h.Category + "::" + h.Event
		if done[key] {
			continue
		}
		if err := del(ctx, run, manageHooks, script, h.Category, h.Event); err != nil {
			return removed, err
		}
		done[key] = true
		removed = append(removed, h)
	}
	return removed, nil
}

func del(ctx context.Context, run Runner, manageHooks, script, category, event string) error {
	if _, err := run(ctx, manageHooks, "del", "script", script, "--category="+category, "--event="+event); err != nil {
		return fmt.Errorf("unregister %s::%s: %w", category, event, err)
	}
	return nil
}
