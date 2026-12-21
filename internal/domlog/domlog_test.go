// SPDX-License-Identifier: GPL-3.0-or-later

package domlog

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const tag = "fngx_domlog"

// line is a datagram as nginx 1.30 sent it on the test server.
const line = `<190>Dec  9 19:34:02 fngx_domlog: example.com 443 1796844842.239 77 149 203.0.113.7 - - [09/Dec/2026:19:34:02 +0000] "GET /p?q=x%20y HTTP/2.0" 200 2 "-" "ua \x22q\x22 \xC3\xA9"`

func TestParse(t *testing.T) { // N-8
	l, err := Parse([]byte(line), tag)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(l.Access()), `example.com:443 203.0.113.7 - - [09/Dec/2026:19:34:02 +0000] "GET /p?q=x%20y HTTP/2.0" 200 2 "-" "ua \x22q\x22 \xC3\xA9"`+"\n"; got != want {
		t.Errorf("access line\n got %q\nwant %q", got, want)
	}
	if got, want := string(l.Bytes()), "example.com 1796844842 77 .\nexample.com 1796844842 149 .\n"; got != want {
		t.Errorf("bytes lines\n got %q\nwant %q", got, want)
	}
}

func TestParseRefuses(t *testing.T) { // N-8
	head := "<190>Dec  9 19:34:02 fngx_domlog: "
	for name, d := range map[string]string{
		"empty":         "",
		"no syslog":     "example.com 80 1.0 1 2 x",
		"other tag":     "<190>Dec  9 19:34:02 nginx: example.com 80 1.0 1 2 x",
		"few fields":    head + "example.com 80 1.0 1 2",
		"empty line":    head + "example.com 80 1.0 1 2 ",
		"no name":       head + "- 80 1.0 1 2 x",
		"path":          head + "../etc 80 1.0 1 2 x",
		"slash":         head + "a/b 80 1.0 1 2 x",
		"upper case":    head + "Example.com 80 1.0 1 2 x",
		"port":          head + "example.com 9443 1.0 1 2 x",
		"time":          head + "example.com 80 x.0 1 2 x",
		"bytes":         head + "example.com 80 1.0 - 2 x",
		"newline":       head + "example.com 80 1.0 1 2 x\ny",
		"carriage ret.": head + "example.com 80 1.0 1 2 x\ry",
	} {
		if _, err := Parse([]byte(d), tag); err == nil {
			t.Errorf("%s: accepted %q", name, d)
		}
	}
	// A final newline is not part of the line.
	if _, err := Parse([]byte(head+"example.com 80 1.0 1 2 x\n"), tag); err != nil {
		t.Errorf("final newline: %v", err)
	}
}

// fakeSplitlogs writes a script that appends its input to dir/access or
// dir/bytes, by its --suffix option, and logs its arguments.
func fakeSplitlogs(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "splitlogs")
	script := `#!/bin/sh
out=access
for a in "$@"; do
	case "$a" in --suffix=*) out=bytes ;; esac
done
echo "$*" >> "` + dir + `/args"
exec cat >> "` + dir + `/$out"
`
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil { //nolint:gosec // test script
		t.Fatal(err)
	}
	return p
}

func listen(t *testing.T) (*net.UnixConn, string) {
	t.Helper()
	// Socket paths are short on every system; t.TempDir may not be.
	dir, err := os.MkdirTemp("", "domlog")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p := filepath.Join(dir, "s")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: p, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, p
}

func send(t *testing.T, sock string, msgs ...string) {
	t.Helper()
	c, err := net.Dial("unixgram", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	for _, m := range msgs {
		if _, err := c.Write([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // test file
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func TestRelay(t *testing.T) { // N-8
	dir := t.TempDir()
	conn, sock := listen(t)
	r, err := New(Config{Splitlogs: fakeSplitlogs(t, dir), Dir: "/logs", Tag: tag})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx, Plain(conn)) }()

	other := strings.Replace(line, "example.com 443", "www.example.org 80", 1)
	send(t, sock, line, "garbage", other)
	deadline := time.Now().Add(5 * time.Second)
	for r.Stats.Lines.Load()+r.Stats.Bad.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n, bad := r.Stats.Lines.Load(), r.Stats.Bad.Load(); n != 2 || bad != 1 {
		t.Errorf("lines %d, bad %d; want 2, 1", n, bad)
	}
	access := readFile(t, filepath.Join(dir, "access"))
	if !strings.HasPrefix(access, "example.com:443 203.0.113.7 ") || !strings.Contains(access, "\nwww.example.org:80 203.0.113.7 ") {
		t.Errorf("access input:\n%s", access)
	}
	if got, want := readFile(t, filepath.Join(dir, "bytes")),
		"example.com 1796844842 77 .\nexample.com 1796844842 149 .\nwww.example.org 1796844842 77 .\nwww.example.org 1796844842 149 .\n"; got != want {
		t.Errorf("bytes input:\n%s\nwant\n%s", got, want)
	}
	args := readFile(t, filepath.Join(dir, "args"))
	for _, want := range []string{"--dir=/logs --sslport=443\n", "--dir=/logs --suffix=-bytes_log\n"} {
		if !strings.Contains(args, want) {
			t.Errorf("splitlogs arguments %q lack %q", args, want)
		}
	}
}

// endedLog is a log handler that sends the name of each splitlogs the relay
// starts again ("access", "bytes") to the channel.
type endedLog chan string

func (e endedLog) Enabled(context.Context, slog.Level) bool { return true }
func (e endedLog) WithAttrs([]slog.Attr) slog.Handler       { return e }
func (e endedLog) WithGroup(string) slog.Handler            { return e }

func (e endedLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message != "splitlogs stopped taking lines; starting it again" {
		return nil
	}
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "log" {
			select {
			case e <- a.Value.String():
			default: // a restart the test does not wait for
			}
		}
		return true
	})
	return nil
}

// TestRelayRestartsSplitlogs checks that a splitlogs that ended is started
// again and gets the lines that came meanwhile.
func TestRelayRestartsSplitlogs(t *testing.T) { // N-8
	if runtime.GOOS != "linux" {
		// The shell of the fake splitlogs may read ahead from a pipe on
		// other systems and take later lines with it when it ends.
		t.Skip("needs Linux")
	}
	dir := t.TempDir()
	conn, sock := listen(t)
	p := filepath.Join(dir, "splitlogs")
	// The first run of each takes one line and ends; the next one marks
	// that it runs.
	script := `#!/bin/sh
out=access
for a in "$@"; do case "$a" in --suffix=*) out=bytes ;; esac; done
if [ ! -e "` + dir + `/$out.started" ]; then
	touch "` + dir + `/$out.started"
	IFS= read -r l
	printf '%s\n' "$l" >> "` + dir + `/$out"
	exit 0
fi
touch "` + dir + `/$out.restarted"
exec cat >> "` + dir + `/$out"
`
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil { //nolint:gosec // test script
		t.Fatal(err)
	}
	ended := make(endedLog, 4)
	// The pause is long enough for the next lines to come while
	// splitlogs is down.
	r, err := New(Config{Splitlogs: p, Dir: "/logs", Tag: tag, Logger: slog.New(ended), Restart: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx, Plain(conn)) }()
	request := func(i int) string { return strings.Replace(line, "/p?", "/n"+strconv.Itoa(i)+"?", 1) }
	send(t, sock, request(0))
	// The next lines wait until the relay has seen both first runs end: a
	// line written to the pipe of a run that is still ending is lost with
	// it, as with any process that ends with lines in its pipe. Under load
	// a run takes hundreds of milliseconds to end.
	for seen := map[string]bool{}; !seen["access"] || !seen["bytes"]; {
		select {
		case name := <-ended:
			seen[name] = true
		case <-time.After(10 * time.Second):
			t.Fatalf("the relay did not see the first runs end: %v", seen)
		}
	}
	for i := 1; i < 5; i++ {
		send(t, sock, request(i))
	}
	// Stopping earlier would leave lines unread in the socket, or drop the
	// queued ones of a splitlogs not yet started again.
	restarted := func(out string) bool {
		_, err := os.Stat(filepath.Join(dir, out+".restarted"))
		return err == nil
	}
	deadline := time.Now().Add(10 * time.Second)
	for r.Stats.Lines.Load() < 5 || !restarted("access") || !restarted("bytes") {
		if time.Now().After(deadline) {
			t.Fatalf("%d lines read; started again: access %v, bytes %v", r.Stats.Lines.Load(), restarted("access"), restarted("bytes"))
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	access := readFile(t, filepath.Join(dir, "access"))
	for i := range 5 {
		if !strings.Contains(access, "GET /n"+string(rune('0'+i))+"?") {
			t.Errorf("request %d missing:\n%s", i, access)
		}
	}
	if d := r.Stats.Dropped.Load(); d != 0 {
		t.Errorf("%d lines dropped", d)
	}
}

func TestRelayAllowed(t *testing.T) { // N-8
	dir := t.TempDir()
	conn, sock := listen(t)
	r, err := New(Config{Splitlogs: fakeSplitlogs(t, dir), Dir: "/logs", Tag: tag, Allowed: func(uid uint32) bool { return uid == 42 }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx, Plain(conn)) }() // every datagram has uid 0
	send(t, sock, line)
	deadline := time.Now().Add(5 * time.Second)
	for r.Stats.Refused.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r.Stats.Refused.Load() != 1 || r.Stats.Lines.Load() != 0 || readFile(t, filepath.Join(dir, "access")) != "" {
		t.Errorf("a line of a user not allowed was passed on")
	}
}
