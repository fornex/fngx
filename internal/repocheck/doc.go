// SPDX-License-Identifier: GPL-3.0-or-later

// Package repocheck holds only tests: checks of the repository itself
// rather than of the program. They check that the GitHub Actions workflows
// pin every action by commit, that every relative link in the
// documentation of the release archive (make dist) works inside the
// unpacked archive, and that make fmt and make fmt-check work on the same
// Go files and skip hidden directories.
package repocheck
