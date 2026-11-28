// SPDX-License-Identifier: GPL-3.0-or-later

// Package install installs, enables, disables and removes the plugin on a
// cPanel server (I-1, I-4 to I-7).
//
// Lifecycle:
//
//	install    checks the server (I-4), registers the existing sites in
//	           proxy mode (M-5, I-5), writes the systemd unit and enables
//	           nginx
//	enable     applies a full rebuild, makes Apache take the visitor
//	           address from nginx (mod_remoteip), moves Apache to internal
//	           ports through cPanel's Tweak Settings, starts nginx on
//	           80/443 and adds it to cPanel's service monitor (I-6, M-6)
//	disable    stops nginx, removes the mod_remoteip file and returns
//	           Apache to its original ports, so the sites are served by
//	           Apache alone (I-6)
//	uninstall  disables, saves the settings and generated configuration in
//	           a backup archive and removes what install created (I-7)
//
// Every operation is a list of steps. A step checks the current state
// first, so running an operation twice is harmless, and records how to undo
// what it did. When a step fails, the steps done so far are undone in
// reverse order. Each step, its outcome and each undo is written to the
// operation journal (N-9).
//
// All side effects go through System, which tests replace with fixtures.
package install
