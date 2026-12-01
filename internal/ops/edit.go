// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/fornex/fngx/internal/model"
)

// Edit sets or removes one value of a settings layer.
type Edit struct {
	// Key is the JSON key in the layer file: "mode" in a user or domain
	// layer; "defaults.mode", "access.mode" or "cache.proxy" in the server
	// file.
	Key string `json:"key"`
	// Value is the JSON value; nil (or JSON null) removes the key, so the
	// value is inherited.
	Value json.RawMessage `json:"value,omitempty"`
}

// unset reports whether v removes the key.
func unset(v json.RawMessage) bool {
	t := bytes.TrimSpace(v)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

// EditError is a change the model refused. Fields holds the errors that
// belong to one form field, by its form key; Err the rest.
type EditError struct {
	Fields map[string]error
	Err    error
}

func (e *EditError) Error() string {
	var parts []string
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+": "+e.Fields[k].Error())
	}
	if e.Err != nil {
		parts = append(parts, e.Err.Error())
	}
	return strings.Join(parts, "; ")
}

// Unwrap returns every error, so errors.Is finds model.ErrInvalid.
func (e *EditError) Unwrap() []error {
	out := make([]error, 0, len(e.Fields)+1)
	for _, err := range e.Fields {
		out = append(out, err)
	}
	if e.Err != nil {
		out = append(out, e.Err)
	}
	return out
}

// toMap encodes a layer as its JSON object.
func toMap(v any) (map[string]json.RawMessage, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// lookup returns the value at key ("a" or "a.b") in m; nil if unset.
func lookup(m map[string]json.RawMessage, key string) json.RawMessage {
	obj, sub, nested := strings.Cut(key, ".")
	v, ok := m[obj]
	if !ok {
		return nil
	}
	if !nested {
		return v
	}
	inner := map[string]json.RawMessage{}
	if json.Unmarshal(v, &inner) != nil {
		return nil
	}
	return inner[sub]
}

// set sets or removes the value at key in m.
func set(m map[string]json.RawMessage, key string, value json.RawMessage) error {
	obj, sub, nested := strings.Cut(key, ".")
	if obj == "" || (nested && (sub == "" || strings.Contains(sub, "."))) {
		return fmt.Errorf("bad key %q", key)
	}
	if unset(value) {
		value = nil
	}
	if !nested {
		if value == nil {
			delete(m, obj)
		} else {
			m[obj] = value
		}
		return nil
	}
	inner := map[string]json.RawMessage{}
	if v, ok := m[obj]; ok {
		if err := json.Unmarshal(v, &inner); err != nil {
			return fmt.Errorf("%s: %w", obj, err)
		}
	}
	if value == nil {
		delete(inner, sub)
	} else {
		inner[sub] = value
	}
	if len(inner) == 0 {
		delete(m, obj)
		return nil
	}
	data, err := json.Marshal(inner)
	if err != nil {
		return err
	}
	m[obj] = data
	return nil
}

// apply edits the JSON of layer and parses the result with parse, which
// validates it as a settings file.
func apply[T any](layer T, edits []Edit, parse func([]byte) (T, error)) (T, error) {
	var zero T
	m, err := toMap(layer)
	if err != nil {
		return zero, err
	}
	for _, e := range edits {
		if err := set(m, e.Key, e.Value); err != nil {
			return zero, err
		}
	}
	m["version"] = json.RawMessage(fmt.Sprint(model.FormatVersion))
	data, err := json.Marshal(m)
	if err != nil {
		return zero, err
	}
	return parse(data)
}

// edit applies edits to layer. When the model refuses the result, every
// edit is tried alone on layer, and the edits that fail alone get the
// error as theirs; formKey maps an edit key to its form key.
func edit[T any](layer T, edits []Edit, parse func([]byte) (T, error), formKey func(string) string) (T, error) {
	out, err := apply(layer, edits, parse)
	if err == nil {
		return out, nil
	}
	ee := &EditError{Fields: map[string]error{}}
	for _, e := range edits {
		if _, err1 := apply(layer, []Edit{e}, parse); err1 != nil {
			ee.Fields[formKey(e.Key)] = err1
		}
	}
	if len(ee.Fields) == 0 {
		ee.Err = err
	}
	var zero T
	return zero, ee
}

// Changes returns the edits that change layer, so that a form that sends
// every field yields only what the admin changed. layer is a model.Server
// or a model.Settings, with keys as in Edit.
func Changes(layer any, edits []Edit) []Edit {
	m, err := toMap(layer)
	if err != nil {
		return edits
	}
	var out []Edit
	for _, e := range edits {
		cur := lookup(m, e.Key)
		if f, ok := strings.CutPrefix(e.Key, "access."); ok {
			// An access level set to its built-in value equals none.
			builtin, _ := json.Marshal(string(BuiltinAccess(model.Field(f))))
			if !unset(cur) && sameJSON(cur, builtin) {
				cur = nil
			}
		}
		if unset(cur) && unset(e.Value) {
			continue
		}
		if !unset(cur) && !unset(e.Value) && sameJSON(cur, e.Value) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// sameJSON reports whether a and b are the same JSON value.
func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// EditSettings applies edits to a user or domain layer.
func EditSettings(s model.Settings, edits []Edit) (model.Settings, error) {
	return edit(s, edits, model.ParseSettings, func(k string) string { return k })
}

// EditServer applies edits to the server layer. Form keys are the keys of
// ServerPage: "defaults." is dropped, "access.<key>" stays.
func EditServer(s model.Server, edits []Edit) (model.Server, error) {
	return edit(s, edits, model.ParseServer, func(k string) string { return strings.TrimPrefix(k, "defaults.") })
}

// SettingsValue returns the value of key in a user or domain layer; nil if
// it is not set.
func SettingsValue(s model.Settings, key string) json.RawMessage {
	m, err := toMap(s)
	if err != nil {
		return nil
	}
	return lookup(m, key)
}

// ServerValue returns the value of a field of ServerPage in the server
// layer: the default of a per-domain setting, or the server-only value.
func ServerValue(s model.Server, f Field) json.RawMessage {
	m, err := toMap(s)
	if err != nil {
		return nil
	}
	if _, ok := f.Setting(); ok {
		return lookup(m, "defaults."+f.Key)
	}
	return lookup(m, f.Key)
}

// AccessKey is the form key of the access level of a per-domain setting.
func AccessKey(f model.Field) string { return "access." + string(f) }

// Access levels in the order a form offers them.
var Access = []model.Access{model.AccessLocked, model.AccessAdmin, model.AccessClient}

// BuiltinAccess returns the access level of f when the server file sets
// none.
func BuiltinAccess(f model.Field) model.Access { return model.Server{}.AccessFor(f) }

// ServerEdits turns the form of the server page into edits. A field that
// is not in the form is left as it is. Errors are by form key.
func ServerEdits(form url.Values, groups []Group) ([]Edit, map[string]error) {
	var edits []Edit
	errs := map[string]error{}
	for _, g := range groups {
		for _, f := range g.Fields {
			key := f.Key
			if mf, ok := f.Setting(); ok {
				key = "defaults." + f.Key
				if vs, present := form[AccessKey(mf)]; present {
					e, err := accessEdit(mf, vs)
					if err != nil {
						errs[AccessKey(mf)] = err
					} else {
						edits = append(edits, e)
					}
				}
			}
			v, present, err := f.EncodeForm(form)
			if !present {
				continue
			}
			if err != nil {
				errs[f.Key] = err
				continue
			}
			edits = append(edits, Edit{Key: key, Value: v})
		}
	}
	return edits, errs
}

func accessEdit(f model.Field, vs []string) (Edit, error) {
	a := model.Access("")
	if len(vs) > 0 {
		a = model.Access(vs[0])
	}
	if !slices.Contains(Access, a) {
		return Edit{}, fmt.Errorf("%w: want locked, admin or client", ErrBadValue)
	}
	if a == BuiltinAccess(f) {
		return Edit{Key: AccessKey(f)}, nil
	}
	v, _ := json.Marshal(string(a))
	return Edit{Key: AccessKey(f), Value: v}, nil
}
