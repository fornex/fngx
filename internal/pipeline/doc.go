// SPDX-License-Identifier: GPL-3.0-or-later

// Package pipeline rebuilds the nginx configuration of one or more domains,
// accounts or the whole server (U-11) by joining the packages that do each
// step:
//
//	Source (cPanel data, A-1) ─┐
//	store (settings, A-3) ─────┼─> render (templates, A-4) ─> apply (nginx -t, swap, reload, A-5)
//	Extras (PHP-FPM, rules) ───┘
//
// One call to Pipeline.Rebuild is one operation: it holds a lock from
// reading the settings until nginx has reloaded, so operations run one at a
// time and in order (A-6), and everything it rebuilds goes to the engine as
// one change, tested and reloaded once.
//
// A domain that fails at any step keeps its live configuration and does not
// stop the others (N-4): bad cPanel data, a missing or broken settings file,
// an input the generator refuses, or a configuration nginx -t refuses (the
// engine isolates it). The engine never leaves nginx with a configuration
// that failed the test (A-5, N-3).
//
// Removal: a domain that is configured but no longer in the cPanel data is
// removed by "rebuild all", and by a rebuild of that domain by name. A
// rebuild of an account does not remove anything, because the live
// configuration does not record which account a domain belonged to. "all"
// removes nothing while some account cannot be listed, and refuses to
// remove more than half of the configured domains unless forced
// (ErrMassRemoval).
//
// The pipeline reads the live state before it builds the change, so every
// writer of the same apply engine must go through a Pipeline (and its
// lock); a direct Engine.Apply in between could be overwritten.
//
// Every operation is written to the journal (N-9): its start and target,
// each domain that failed and why, each removal, and a summary with the
// generation, reload state and counts. The engine adds its own records
// (test runs, swap, reload, rollback) to the same journal.
package pipeline
