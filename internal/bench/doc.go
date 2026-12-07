// SPDX-License-Identifier: GPL-3.0-or-later

// Package bench measures the plugin on a synthetic server with many
// domains (N-1, N-2, Q-8); docs/scale.md describes the steps and records
// the results.
//
// A run writes, inside its own work directory only, a cPanel data tree
// in the layout internal/cpanel reads (accounts of DomainsPerAccount
// domains, each with a certificate), the settings of every domain and
// some client rules. It then runs the real pipeline, renderer and apply
// engine against its own nginx, started on its own ports, and times full
// rebuilds, a change of one domain, nginx -t, reloads and the domain
// lists of WHM and cPanel. No cPanel account, nginx or setting of the
// server is touched, so the same binary can run on a test server next to
// the installed plugin.
package bench
