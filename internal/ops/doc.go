// SPDX-License-Identifier: GPL-3.0-or-later

// Package ops holds the operations the interfaces run on the core: the
// settings each page edits and how a form value becomes a setting, the
// domain list, and changes that go through the model's validation and the
// pipeline (A-5, A-6). The WHM pages (package whm) use it today; the cPanel
// pages for clients (U-8, U-9) are meant to use the same operations, with
// model.CheckClientChange in front.
//
// Nothing here knows about HTTP or HTML. Every value that comes from a form
// is turned into the JSON of a settings file and parsed by package model,
// so the interface accepts exactly what the settings files accept (N-6)
// and never duplicates a check.
package ops
