// SPDX-License-Identifier: GPL-3.0-or-later

// Package whm serves the WHM pages of the plugin (U-1, U-2; docs/whm.md).
// cPanel runs a short wrapper (package whm/plugin) as the plugin's CGI; the
// wrapper checks the WHM user and runs "fngx whm cgi", which serves one
// request with Handler and returns HTML the wrapper puts into WHM's own
// header and footer.
//
// The pages read and change settings only through package ops, so every
// change is checked by the model and applied by the pipeline (A-5, A-6).
// Requests are checked three times: cPanel lets only users with the
// AppConfig ACL reach the CGI, the wrapper checks the ACL with cPanel's
// own call, and Handler checks it again. Changing requests are POST with
// a form token bound to the WHM session (CSRF).
package whm
