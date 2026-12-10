// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/fornex/fngx/internal/domlog"
	"github.com/fornex/fngx/internal/install"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

func domlogUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s domlog [options]

Writes the requests nginx answers itself into cPanel's access logs of the
domains (N-8): reads the lines nginx sends to a datagram socket and hands
them to cPanel's splitlogs, as Apache does. It runs until it is stopped;
systemd starts it as %[2]s with the socket of %[3]s.
Only lines from root and nginx's user are taken.

Options:
`, product.Name, install.DomLogServiceName, install.DomLogSocketName)
}

func runDomLog(args []string, _, stderr io.Writer) int {
	fs := newCmdFlags("domlog", stderr, domlogUsage)
	socket := fs.String("socket", install.DefaultPaths().DomLogSocket, "socket to create when systemd passes none")
	splitlogs := fs.String("splitlogs", domlog.DefaultSplitlogs, "cPanel's splitlogs")
	dir := fs.String("dir", domlog.DefaultDir, "directory of the access logs")
	nginxUser := fs.String("user", render.NginxUser, "account of nginx's worker processes")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	fail := func(code int, err error) int {
		fmt.Fprintf(stderr, "%s domlog: %v\n", product.Name, err)
		return code
	}
	if fs.NArg() > 0 {
		return fail(ExitUsage, errors.New("unexpected arguments"))
	}
	for name, p := range map[string]string{"-socket": *socket, "-splitlogs": *splitlogs, "-dir": *dir} {
		if !filepath.IsAbs(p) {
			return fail(ExitUsage, fmt.Errorf("%s: %q is not an absolute path", name, p))
		}
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	conn, err := domLogSocket(*socket)
	if err != nil {
		return fail(ExitError, err)
	}
	defer func() { _ = conn.Close() }()
	reader, err := domlog.WithCredentials(conn)
	if err != nil {
		return fail(ExitError, err)
	}
	r, err := domlog.New(domlog.Config{
		Splitlogs: *splitlogs, Dir: *dir, Tag: render.DomLogTag, Logger: log,
		Allowed: newUIDFilter(*nginxUser).allowed,
	})
	if err != nil {
		return fail(ExitError, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	log.Info("started", "dir", *dir, "splitlogs", *splitlogs)
	if err := r.Run(ctx, reader); err != nil {
		return fail(ExitError, err)
	}
	log.Info("stopped", "lines", r.Stats.Lines.Load(), "dropped", r.Stats.Dropped.Load())
	return ExitOK
}

// domLogSocket returns the socket systemd passed (socket activation,
// sd_listen_fds(3): LISTEN_PID is this process, the first descriptor is
// 3), or else creates one at path. systemd keeps its socket, and the
// lines nginx sends meanwhile, while the relay restarts. A socket created
// here may be written by anyone; the relay takes only the lines of the
// allowed users.
func domLogSocket(path string) (*net.UnixConn, error) {
	if os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) && os.Getenv("LISTEN_FDS") != "" {
		n, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
		if err != nil || n < 1 {
			return nil, fmt.Errorf("LISTEN_FDS %q: want a positive number", os.Getenv("LISTEN_FDS"))
		}
		f := os.NewFile(3, "systemd socket")
		pc, err := net.FilePacketConn(f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("socket from systemd: %w", err)
		}
		conn, ok := pc.(*net.UnixConn)
		if !ok {
			_ = pc.Close()
			return nil, errors.New("socket from systemd: not a Unix datagram socket")
		}
		return conn, nil
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // senders are checked by user ID
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// uidFilter allows root and nginx's user. It never allows "nobody", the
// user of Apache and of CGI scripts without suEXEC on cPanel; the
// rebuild does not send lines while nginx's workers run as "nobody"
// (rebuild.go). A refused user ID makes it look the account up again:
// at most once a second while the account does not exist, at most once
// a minute once it does. On a first install the relay starts before
// "enable" creates the account and nginx starts a few seconds later
// (observed on the test server: 13 s), so a minute's wait dropped
// nginx's lines of that minute (docs/testing/n8-domlogs.md).
type uidFilter struct {
	user   string
	ok     map[uint32]bool
	found  bool
	looked time.Time
	look   func(string) (*user.User, error)
	now    func() time.Time
}

func newUIDFilter(name string) *uidFilter {
	f := &uidFilter{user: name, look: user.Lookup, now: time.Now}
	f.lookup()
	return f
}

func (f *uidFilter) lookup() {
	f.ok = map[uint32]bool{0: true}
	f.found = false
	f.looked = f.now()
	if u, err := f.look(f.user); err == nil && u.Uid != "0" {
		if id, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			f.ok[uint32(id)] = true
			f.found = true
		}
	}
}

func (f *uidFilter) allowed(uid uint32) bool {
	wait := time.Minute
	if !f.found {
		wait = time.Second
	}
	if !f.ok[uid] && f.now().Sub(f.looked) >= wait {
		f.lookup()
	}
	return f.ok[uid]
}
