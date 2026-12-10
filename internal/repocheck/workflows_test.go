// SPDX-License-Identifier: GPL-3.0-or-later

package repocheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// repoRoot is the repository root, seen from this package's directory.
const repoRoot = "../.."

// usesLine matches a "uses:" line of a workflow: the reference and the
// comment after it, if any.
var usesLine = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*["']?([^"'\s#]+)["']?\s*(?:#\s*(.*))?$`)

// pinned is an action reference pinned by a full commit SHA, or a Docker
// image pinned by digest.
var pinned = regexp.MustCompile(`^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}|docker://[^@\s]+@sha256:[0-9a-f]{64})$`)

// releaseComment is the comment that names the pinned release.
var releaseComment = regexp.MustCompile(`^v[0-9]+(\.[0-9]+){0,2}(-[0-9A-Za-z.-]+)?$`)

// TestWorkflowActionsPinned checks that every action a workflow uses is
// pinned by a full commit SHA with a "# vX.Y.Z" comment that names the
// release, and that every workflow pins an action to the same commit and
// release. Local actions ("./...") are exempt.
func TestWorkflowActionsPinned(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*.y*ml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no workflows found")
	}
	type pin struct{ ref, where string }
	pins := map[string]pin{} // action → "sha # release"
	count := 0
	for _, f := range files {
		data, err := os.ReadFile(f) // #nosec G304 -- a workflow of this repository
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if !strings.Contains(line, "uses:") || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			where := filepath.Base(f) + ":" + strconv.Itoa(i+1)
			m := usesLine.FindStringSubmatch(line)
			if m == nil {
				t.Errorf("%s: cannot parse %q", where, strings.TrimSpace(line))
				continue
			}
			ref, comment := m[1], strings.TrimSpace(m[2])
			if strings.HasPrefix(ref, "./") {
				continue
			}
			count++
			if !pinned.MatchString(ref) {
				t.Errorf("%s: %s is not pinned by a full commit SHA (or a Docker digest)", where, ref)
				continue
			}
			if strings.HasPrefix(ref, "docker://") {
				continue // the digest is the pin
			}
			if !releaseComment.MatchString(comment) {
				t.Errorf("%s: %s: the comment %q does not name the release (# vX.Y.Z)", where, ref, comment)
				continue
			}
			action, sha, _ := strings.Cut(ref, "@")
			got := sha + " # " + comment
			if p, ok := pins[action]; ok && p.ref != got {
				t.Errorf("%s: %s@%s, but %s pins %s", where, action, got, p.where, p.ref)
			} else if !ok {
				pins[action] = pin{got, where}
			}
		}
	}
	if count == 0 {
		t.Fatal("no actions found in the workflows")
	}
}
