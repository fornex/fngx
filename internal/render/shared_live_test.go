// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

// docExample returns the example of docs/templates.md that follows the
// marker comment, so that the documented templates are the tested ones.
func docExample(t *testing.T, doc, marker string) string {
	t.Helper()
	_, rest, ok := strings.Cut(doc, "<!-- "+marker+" -->\n\n```nginx\n")
	text, _, end := strings.Cut(rest, "```\n")
	if !ok || !end {
		t.Fatalf("docs/templates.md has no example %q", marker)
	}
	return text
}

// TestSharedTemplatesLive starts a real nginx with the landing page
// templates of docs/templates.md (decision 95): unknown names get the
// landing page over HTTP and HTTPS, the server's name serves the error
// pages itself, an http-level file works, and everything else still
// reaches Apache.
func TestSharedTemplatesLive(t *testing.T) {
	te := newTestEnv(t)
	pages := filepath.Join(te.work, "landings")
	for _, p := range []string{"index", "403/index", "404/index", "503/index"} {
		writeFile(t, filepath.Join(pages, filepath.FromSlash(p)+".html"), "page "+p)
	}
	serve(t, te.apache.String(), nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "apache")
	}))
	docText, err := os.ReadFile(filepath.Join("..", "..", "docs", "templates.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(docText)
	example := func(marker string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(strings.ReplaceAll(docExample(t, doc, marker), "/var/www/landings", pages))}
	}
	r, err := New(Config{Custom: fstest.MapFS{
		DefaultTemplate:  example("example: default.conf.tmpl"),
		HostnameTemplate: example("example: hostname.conf.tmpl"),
		"http/test.conf": {Data: []byte("add_header X-Insert yes always;\n")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	s := te.baseServer()
	s.Dedicated = nil
	hostPEM := filepath.Join(te.certDir, "host.pem")
	selfSignedCombined(t, hostPEM, "host.example")
	s.Hostname = &Hostname{Name: "host.example", TLS: &TLS{Cert: hostPEM, Key: hostPEM}}
	res, err := r.All(&s, nil)
	if err != nil || len(res.Broken) > 0 {
		t.Fatal(err, res)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)
	c := httpClient("127.0.0.1")
	for url, want := range map[string]string{
		fmt.Sprintf("http://unknown.example:%d/", te.httpPort):      "page index",
		fmt.Sprintf("https://unknown.example:%d/", te.httpsPort):    "page index",
		fmt.Sprintf("http://unknown.example:%d/404/", te.httpPort):  "page 404/index",
		fmt.Sprintf("http://host.example:%d/404/", te.httpPort):     "page 404/index",
		fmt.Sprintf("https://host.example:%d/403/", te.httpsPort):   "page 403/index",
		fmt.Sprintf("http://host.example:%d/anything", te.httpPort): "apache",
	} {
		st := get(t, c, url)
		if st.status != http.StatusOK || st.body != want {
			t.Errorf("%s: %d %q, want %q", url, st.status, st.body, want)
		}
	}
	resp, err := c.Get(fmt.Sprintf("http://unknown.example:%d/", te.httpPort))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("X-Insert") != "yes" {
		t.Error("the http-level file has no effect")
	}
}
