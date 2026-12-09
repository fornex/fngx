// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"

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

// fieldRow is one field of a form.
type fieldRow struct {
	Key   string
	Kind  ops.Kind
	Label string
	Help  string
	// Values are the form values: the stored value, or what was
	// submitted when the form comes back with errors.
	Values  []string
	Options []option
	// Inherit is the text of the "not set" choice: what the value is
	// when it is not set here.
	Inherit string
	// NoInherit: the field must be set (the mode of a domain).
	NoInherit bool
	// Custom: a list is set here, possibly empty; otherwise inherited.
	Custom bool
	Error  string

	// Server page: the access level of a per-domain setting.
	PerDomain     bool
	Access        string
	AccessOptions []option
	AccessError   string

	// Domain page: the effective value and where it comes from.
	Effective string
	From      string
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

// display formats an effective value for a page.
func (p *page) display(f ops.Field, v any) string {
	s := ops.Format(v)
	switch {
	case f.Kind == ops.KindBool:
		return p.T("value." + s)
	case f.Key == string(model.FieldPHPVersion) && s == "":
		return p.T("value.account_php")
	case f.Key == string(model.FieldAppTemplate) && s == string(model.TemplateNone):
		return p.optionLabel(f.Key, s)
	case s == "":
		return p.T("value.empty")
	case f.Kind == ops.KindEnum:
		return p.optionLabel(f.Key, s)
	}
	return s
}

// shortList is how many entries of a list displayShort shows.
const shortList = 6

// displayShort is display for a value shown next to a field: a long list
// is cut to its first entries and its length.
func (p *page) displayShort(f ops.Field, v any) string {
	if rv := reflect.ValueOf(v); rv.Kind() == reflect.Slice && rv.Len() > shortList {
		return fmt.Sprintf("%s, … (%d)", p.display(f, rv.Slice(0, shortList).Interface()), rv.Len())
	}
	return p.display(f, v)
}

func (p *page) layerName(l model.Layer) string { return p.T("layer." + l.String()) }

// options returns the choices of an enum or set field. cur is the value
// set now, kept as a choice even when it is no longer offered (a PHP
// version that was removed, an application template that is gone).
func (p *page) options(f ops.Field, php []model.PHPVersion, apps []model.TemplateName, cur []string) []option {
	var vals []string
	switch {
	case f.PHPVersions:
		for _, v := range php {
			vals = append(vals, string(v))
		}
	case f.AppTemplates:
		vals = append(vals, string(model.TemplateNone))
		for _, v := range apps {
			if v != model.TemplateNone {
				vals = append(vals, string(v))
			}
		}
	default:
		vals = slices.Clone(f.Options)
	}
	for _, c := range cur {
		if c != "" && !slices.Contains(vals, c) && (f.Kind == ops.KindEnum) {
			vals = append(vals, c)
		}
	}
	out := make([]option, 0, len(vals))
	for _, v := range vals {
		out = append(out, option{Value: v, Label: p.optionLabel(f.Key, v)})
	}
	return out
}

// phpVersions lists the PHP versions for the selects; an error leaves the
// list empty, with a warning on the page.
func (p *page) phpVersions(ctx context.Context) []model.PHPVersion {
	list, err := p.h.Core.PHPVersions(ctx)
	if err != nil {
		p.h.logger().Warn("php versions", "error", err.Error())
		p.Flash = append(p.Flash, flash{Kind: "warning", Text: p.T("warn.php_versions", err.Error())})
	}
	return list
}

// appTemplates lists the application templates for the selects; an error
// leaves the list empty, with a warning on the page.
func (p *page) appTemplates() []model.TemplateName {
	if p.h.Templates == nil {
		return nil
	}
	list, err := p.h.Templates()
	if err != nil {
		p.h.logger().Warn("app templates", "error", err.Error())
		p.Flash = append(p.Flash, flash{Kind: "warning", Text: p.T("warn.app_templates", err.Error())})
	}
	return list
}

// errorLink points to a field with an error, for the summary at the top
// of a form.
type errorLink struct {
	ID, Label string
}

// errorLinks lists the fields of groups that have an error.
func errorLinks(groups []groupView) []errorLink {
	var out []errorLink
	for _, g := range groups {
		for _, r := range g.Rows {
			if r.Error != "" {
				out = append(out, errorLink{ID: "f-" + r.Key, Label: r.Label})
			}
			if r.AccessError != "" {
				out = append(out, errorLink{ID: "a-" + r.Key, Label: r.Label})
			}
		}
	}
	return out
}

// fieldErrors returns the errors of a refused edit by form key, and the
// rest as one text.
func fieldErrors(err error) (map[string]string, string) {
	out := map[string]string{}
	var ee *ops.EditError
	if !errors.As(err, &ee) {
		return out, err.Error()
	}
	for k, e := range ee.Fields {
		out[k] = e.Error()
	}
	rest := ""
	if ee.Err != nil {
		rest = ee.Err.Error()
	}
	return out, rest
}

// decode returns the form values of a stored JSON value.
func decode(f ops.Field, raw json.RawMessage) []string { return f.Decode(raw) }
