// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"context"
	"slices"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
)

// option is one choice of a select or a set of checkboxes.
type option struct {
	Value, Label string
}

// groupView is a group of fields as a form shows it.
type groupView struct {
	ID, Title, Help string
	Rows            []fieldRow
}

// fieldRow is one field of the domain form.
type fieldRow struct {
	Key   string
	Kind  ops.Kind
	Label string
	Help  string
	// Values are the form values: the stored value, or what was submitted
	// when the form comes back with errors.
	Values  []string
	Options []option
	// Inherit is the text of the "not set" choice.
	Inherit string
	// NoInherit: the field must be set (the mode of a domain).
	NoInherit bool
	// Custom: a list is set here, possibly empty; otherwise inherited.
	Custom bool
	Error  string
	// Effective is the value in force and From where it comes from.
	Effective string
	From      string
}

// errorLink points to a field with an error, for the summary at the top
// of the form.
type errorLink struct {
	ID, Label string
}

func errorLinks(groups []groupView) []errorLink {
	var out []errorLink
	for _, g := range groups {
		for _, r := range g.Rows {
			if r.Error != "" {
				out = append(out, errorLink{ID: "f-" + r.Key, Label: r.Label})
			}
		}
	}
	return out
}

func (p *page) label(f ops.Field) string { return p.T("field." + f.Key) }

func (p *page) help(f ops.Field) string { return p.Opt("field." + f.Key + ".help") }

// optionLabel is the text of an option: its translation, else the value.
func (p *page) optionLabel(key, value string) string {
	if s := p.Opt("option." + key + "." + value); s != "" {
		return s
	}
	return value
}

// display formats an effective value.
func (p *page) display(f ops.Field, v any) string {
	s := ops.Format(v)
	switch {
	case f.Kind == ops.KindBool:
		return p.T("value." + s)
	case f.Key == string(model.FieldPHPVersion) && s == "":
		return p.T("value.account_php")
	case s == "":
		return p.T("value.empty")
	case f.Kind == ops.KindEnum:
		return p.optionLabel(f.Key, s)
	}
	return s
}

func (p *page) layerName(l model.Layer) string { return p.T("layer." + l.String()) }

// options returns the choices of an enum or set field: for the PHP
// version and the app template the ones the server offers (the client may
// choose only those, ops.ClientChoices), else the field's own. cur, the
// value set now, stays a choice of an enum even when it is no longer
// offered, so that saving another field does not change it.
func (p *page) options(f ops.Field, choices ops.ClientChoices, cur []string) []option {
	var vals []string
	switch {
	case f.PHPVersions:
		for _, v := range choices.PHPVersions {
			vals = append(vals, string(v))
		}
	case f.AppTemplates:
		vals = append(vals, string(model.TemplateNone))
		for _, v := range choices.Templates {
			if v != model.TemplateNone {
				vals = append(vals, string(v))
			}
		}
	default:
		vals = slices.Clone(f.Options)
	}
	if f.Kind == ops.KindEnum {
		for _, c := range cur {
			if c != "" && !slices.Contains(vals, c) {
				vals = append(vals, c)
			}
		}
	}
	out := make([]option, 0, len(vals))
	for _, v := range vals {
		out = append(out, option{Value: v, Label: p.optionLabel(f.Key, v)})
	}
	return out
}

// choices returns what the server offers the client for the PHP version
// and the app template. An error leaves a list empty: the client keeps
// the current value and cannot choose another.
func (h *Handler) choices(ctx context.Context) ops.ClientChoices {
	var c ops.ClientChoices
	php, err := h.Core.PHPVersions(ctx)
	if err != nil {
		h.logger().Warn("php versions", "error", err.Error())
	}
	c.PHPVersions = php
	c.ClientRules = h.ClientRules
	if h.Templates != nil {
		t, err := h.Templates()
		if err != nil {
			h.logger().Warn("app templates", "error", err.Error())
		}
		c.Templates = t
	}
	return c
}

// fieldArgs is the data of the "field" template.
type fieldArgs struct {
	P *page
	R fieldRow
}

// invalidArgs is the data of the "invalid" template.
type invalidArgs struct {
	P *page
	L []errorLink
}

var funcs = map[string]any{
	"join":     strings.Join,
	"contains": slices.Contains[[]string],
	"first": func(list []string) string {
		if len(list) == 0 {
			return ""
		}
		return list[0]
	},
	"lines": func(list []string) string { return strings.Join(list, "\n") },
	"args":  func(p *page, r fieldRow) fieldArgs { return fieldArgs{P: p, R: r} },
	"iargs": func(p *page, l []errorLink) invalidArgs { return invalidArgs{P: p, L: l} },
}
