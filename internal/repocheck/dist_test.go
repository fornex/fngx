// SPDX-License-Identifier: GPL-3.0-or-later

package repocheck

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// TestDistLinks runs make dist into a temporary directory and checks the
// archive: it holds README.md and every Markdown file under docs/, and
// every relative link in its Markdown files points to a file or directory
// in the archive and, for a link to a heading of a Markdown file, to a
// heading that exists there.
func TestDistLinks(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the release archive")
	}
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make not found")
	}
	tmp := t.TempDir()
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	dist := filepath.Join(tmp, "out", "fngx-check")
	cmd := exec.Command("make", "-C", root, "dist", // #nosec G204 -- fixed arguments
		"BIN="+filepath.Join(tmp, "bin"), "DIST="+dist,
		"VERSION=check", "COMMIT=check", "SOURCE_DATE_EPOCH=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make dist: %v\n%s", err, out)
	}
	files := readArchive(t, dist+".tar.gz")

	// The archive holds README.md and all the documentation.
	want := []string{"README.md"}
	err = filepath.WalkDir(filepath.Join(root, "docs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		rel, err := filepath.Rel(root, p)
		want = append(want, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range want {
		if _, ok := files[f]; !ok {
			t.Errorf("the archive lacks %s", f)
		}
	}

	checked := 0
	for name, data := range files {
		if strings.HasSuffix(name, ".md") {
			checked += checkLinks(t, name, data, files)
		}
	}
	if checked == 0 {
		t.Error("no relative links checked")
	}
}

// readArchive returns the regular files of a release archive by their
// path below its top directory, and its directories with nil contents.
func readArchive(t *testing.T, name string) map[string][]byte {
	t.Helper()
	f, err := os.Open(name) // #nosec G304 -- the archive this test built
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	files := map[string][]byte{}
	top := ""
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		first, rest, _ := strings.Cut(strings.TrimPrefix(h.Name, "./"), "/")
		if top == "" {
			top = first
		} else if first != top {
			t.Fatalf("%s is outside the top directory %s", h.Name, top)
		}
		rest = strings.TrimSuffix(rest, "/")
		if rest == "" {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			files[rest] = nil
		case tar.TypeReg:
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			files[rest] = data
		default:
			t.Errorf("%s: unexpected entry type %c", h.Name, h.Typeflag)
		}
	}
	if len(files) == 0 {
		t.Fatal("empty archive")
	}
	return files
}

var (
	// fence matches a fenced code block.
	fence = regexp.MustCompile("(?ms)^ {0,3}(```|~~~).*?^ {0,3}(```|~~~)[ \t]*$")
	// codeSpan matches an inline code span on one line, so that a stray
	// backtick cannot hide the links up to the next one.
	codeSpan = regexp.MustCompile("`+[^`\n]*`+")
	// inlineLink matches the target of an inline link or image.
	inlineLink = regexp.MustCompile(`\]\(\s*<?([^)\s>]*)>?(?:\s+"[^"]*")?\s*\)`)
	// refDef matches the target of a link reference definition, not a
	// footnote ("[^1]: text").
	refDef = regexp.MustCompile(`(?m)^ {0,3}\[[^\]^][^\]]*\]:\s*<?([^\s>]+)>?`)
	// scheme matches an absolute URL.
	scheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	// heading matches an ATX heading.
	heading = regexp.MustCompile(`(?m)^ {0,3}#{1,6}[ \t]+(.*?)[ \t#]*$`)
	// htmlAnchor matches an explicit HTML anchor.
	htmlAnchor = regexp.MustCompile(`<a\s+(?:name|id)="([^"]+)"`)
	// linkText replaces a link in a heading by its text.
	linkText = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
)

// stripCode removes code blocks and code spans, whose text is not
// Markdown.
func stripCode(s string) string {
	return codeSpan.ReplaceAllString(fence.ReplaceAllString(s, ""), "")
}

// checkLinks checks the relative links of one Markdown file of the archive
// and returns how many it checked.
func checkLinks(t *testing.T, name string, data []byte, files map[string][]byte) int {
	t.Helper()
	text := stripCode(string(data))
	var targets []string
	for _, m := range inlineLink.FindAllStringSubmatch(text, -1) {
		targets = append(targets, m[1])
	}
	for _, m := range refDef.FindAllStringSubmatch(text, -1) {
		targets = append(targets, m[1])
	}
	n := 0
	for _, target := range targets {
		if target == "" || scheme.MatchString(target) {
			continue
		}
		n++
		p, frag, _ := strings.Cut(target, "#")
		p, _, _ = strings.Cut(p, "?")
		if u, err := url.PathUnescape(p); err == nil {
			p = u
		}
		file := name
		if p != "" {
			if strings.HasPrefix(p, "/") {
				t.Errorf("%s: link %s is absolute", name, target)
				continue
			}
			file = path.Join(path.Dir(name), p)
			if file == ".." || strings.HasPrefix(file, "../") {
				t.Errorf("%s: link %s leaves the archive", name, target)
				continue
			}
			if _, ok := files[file]; !ok {
				t.Errorf("%s: link %s: %s is not in the archive", name, target, file)
				continue
			}
		}
		if frag == "" {
			continue
		}
		if u, err := url.PathUnescape(frag); err == nil {
			frag = u
		}
		if !strings.HasSuffix(file, ".md") || files[file] == nil {
			t.Errorf("%s: link %s: %s has no headings", name, target, file)
			continue
		}
		if !anchors(files[file])[frag] {
			t.Errorf("%s: link %s: %s has no heading #%s", name, target, file, frag)
		}
	}
	return n
}

// anchors returns the anchors of a Markdown file as GitHub makes them for
// its headings, and its explicit HTML anchors.
func anchors(data []byte) map[string]bool {
	text := fence.ReplaceAllString(string(data), "")
	out := map[string]bool{}
	seen := map[string]int{}
	for _, m := range heading.FindAllStringSubmatch(text, -1) {
		s := slug(m[1])
		if k := seen[s]; k > 0 {
			out[s+"-"+strconv.Itoa(k)] = true
		} else {
			out[s] = true
		}
		seen[s]++
	}
	for _, m := range htmlAnchor.FindAllStringSubmatch(text, -1) {
		out[m[1]] = true
	}
	return out
}

// slug makes a heading's anchor the way GitHub does: the text in lower
// case without punctuation, spaces replaced by hyphens.
func slug(h string) string {
	h = linkText.ReplaceAllString(h, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(h) {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}
