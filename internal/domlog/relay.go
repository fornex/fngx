// SPDX-License-Identifier: GPL-3.0-or-later

package domlog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

// Defaults on a cPanel server.
const (
	// DefaultSplitlogs is cPanel's splitlogs, which Apache's piped logs
	// run (httpd.conf on the test server).
	DefaultSplitlogs = "/usr/local/cpanel/bin/splitlogs"
	// DefaultDir is the directory of the access logs, the --dir of
	// Apache's splitlogs (cPanel's log files documentation:
	// https://docs.cpanel.net/knowledge-base/cpanel-product/the-cpanel-log-files/).
	DefaultDir = "/etc/apache2/logs/domlogs"
)

// Config is the relay's setup.
type Config struct {
	// Splitlogs is cPanel's splitlogs program, Dir its --dir.
	Splitlogs, Dir string
	// Tag is the syslog tag of nginx's access log.
	Tag string
	// Allowed reports whether a datagram from the process with user ID
	// uid is taken; nil takes every datagram.
	Allowed func(uid uint32) bool
	// Queue is the number of lines that may wait for each splitlogs
	// process; more are dropped and counted. 0: 65536.
	Queue int
	// Logger gets errors and the counts of dropped lines.
	Logger *slog.Logger
	// Restart is the pause before a splitlogs that ended is started
	// again; 0: one second.
	Restart time.Duration
}

// Stats are the relay's counters.
type Stats struct {
	// Lines were handed on, Bad could not be read, Refused came from a
	// user not allowed, Dropped did not fit in a queue.
	Lines, Bad, Refused, Dropped atomic.Uint64
}

// Relay reads nginx's datagrams and feeds the splitlogs processes.
type Relay struct {
	cfg    Config
	access *child
	bytes  *child
	Stats  Stats
}

// New returns a relay; Run starts it.
func New(cfg Config) (*Relay, error) {
	if cfg.Splitlogs == "" || cfg.Dir == "" || cfg.Tag == "" {
		return nil, errors.New("domlog: splitlogs, directory and tag are required")
	}
	if cfg.Queue <= 0 {
		cfg.Queue = 1 << 16
	}
	if cfg.Restart <= 0 {
		cfg.Restart = time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	r := &Relay{cfg: cfg}
	r.access = newChild(cfg, "access", []string{"--dir=" + cfg.Dir, "--sslport=443"}, &r.Stats)
	r.bytes = newChild(cfg, "bytes", []string{"--dir=" + cfg.Dir, "--suffix=-bytes_log"}, &r.Stats)
	return r, nil
}

// Run reads datagrams from conn until ctx ends or conn fails, then closes
// the input of the splitlogs processes, so that they write out their
// buffers, and waits for them.
func (r *Relay) Run(ctx context.Context, conn PacketReader) error {
	var wg sync.WaitGroup
	for _, c := range []*child{r.access, r.bytes} {
		wg.Add(1)
		go func() { defer wg.Done(); c.run() }()
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go r.report(rctx)

	// One byte more than MaxDatagram: a datagram that fills the buffer
	// was cut by the read and is refused, not written without its end.
	buf := make([]byte, MaxDatagram+1)
	var err error
	for {
		n, uid, rerr := conn.ReadFrom(buf)
		if rerr != nil {
			if ctx.Err() == nil {
				err = rerr
			}
			break
		}
		if r.cfg.Allowed != nil && !r.cfg.Allowed(uid) {
			r.Stats.Refused.Add(1)
			continue
		}
		if n > MaxDatagram {
			if r.Stats.Bad.Add(1) <= 10 {
				r.cfg.Logger.Warn("line too long", "max", MaxDatagram)
			}
			continue
		}
		l, perr := Parse(buf[:n], r.cfg.Tag)
		if perr != nil {
			if r.Stats.Bad.Add(1) <= 10 {
				r.cfg.Logger.Warn("unreadable line", "error", perr)
			}
			continue
		}
		r.Stats.Lines.Add(1)
		r.access.send(l.Access())
		r.bytes.send(l.Bytes())
	}
	r.access.close()
	r.bytes.close()
	wg.Wait()
	return err
}

// report logs the counts of lost lines once a minute while they grow.
func (r *Relay) report(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var last [3]uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := [3]uint64{r.Stats.Dropped.Load(), r.Stats.Bad.Load(), r.Stats.Refused.Load()}
		if now != last {
			r.cfg.Logger.Warn("lines lost", "dropped", now[0], "unreadable", now[1], "refused", now[2])
			last = now
		}
	}
}

// PacketReader is the socket nginx writes to: ReadFrom returns one
// datagram and the user ID of the process that sent it.
type PacketReader interface {
	ReadFrom(b []byte) (n int, uid uint32, err error)
	SetReadDeadline(t time.Time) error
}

// child is one splitlogs process and the queue of its lines.
type child struct {
	cfg   Config
	name  string
	args  []string
	stats *Stats
	mu    sync.Mutex
	queue chan []byte
	done  bool
}

func newChild(cfg Config, name string, args []string, st *Stats) *child {
	return &child{cfg: cfg, name: name, args: args, stats: st, queue: make(chan []byte, cfg.Queue)}
}

func (c *child) send(b []byte) {
	select {
	case c.queue <- b:
	default:
		c.stats.Dropped.Add(1)
	}
}

func (c *child) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.done {
		c.done = true
		close(c.queue)
	}
}

// errExited is a splitlogs that ended while the relay ran.
var errExited = errors.New("splitlogs ended")

// run starts splitlogs and writes the queue to it until the queue is
// closed. A splitlogs that ends or cannot be written to is started again
// after cfg.Restart, and the line that failed is written to the new one.
// The end of the process is watched with Wait, not only through write
// errors: on some systems a write to a pipe whose reader has gone still
// succeeds (seen on macOS).
func (c *child) run() {
	var pending []byte
	for {
		cmd := exec.Command(c.cfg.Splitlogs, c.args...) //nolint:gosec // path from the configuration
		in, err := cmd.StdinPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			c.cfg.Logger.Error("cannot start splitlogs", "log", c.name, "error", err)
			if !c.wait(&pending) {
				return
			}
			continue
		}
		exited := make(chan struct{})
		var werr error
		go func() { werr = cmd.Wait(); close(exited) }()
		ended, err := c.feed(in, exited, &pending)
		_ = in.Close()
		<-exited
		if ended {
			if werr != nil {
				c.cfg.Logger.Error("splitlogs ended", "log", c.name, "error", werr)
			}
			return
		}
		c.cfg.Logger.Error("splitlogs stopped taking lines; starting it again", "log", c.name,
			"error", fmt.Sprint(err), "exit", fmt.Sprint(werr))
		if !c.wait(&pending) {
			return
		}
	}
}

// feed writes pending, then the queue, to w until exited is closed. It
// returns true when the queue was closed and emptied, false with the
// error of a failed write, whose line stays in pending, or errExited.
func (c *child) feed(w io.Writer, exited <-chan struct{}, pending *[]byte) (bool, error) {
	if *pending != nil {
		if _, err := w.Write(*pending); err != nil {
			return false, err
		}
		*pending = nil
	}
	for {
		select {
		case <-exited:
			return false, errExited
		case b, ok := <-c.queue:
			if !ok {
				return true, nil
			}
			if _, err := w.Write(b); err != nil {
				*pending = b
				return false, err
			}
		}
	}
}

// wait pauses before a restart. While splitlogs is down the queue fills
// and further lines are dropped. It returns false when the relay is
// stopping: the lines still queued are given up rather than waiting for
// a splitlogs that does not run.
func (c *child) wait(pending *[]byte) bool {
	time.Sleep(c.cfg.Restart)
	c.mu.Lock()
	done := c.done
	c.mu.Unlock()
	if done {
		n := uint64(len(c.queue))
		if *pending != nil {
			n++
		}
		c.stats.Dropped.Add(n)
		return false
	}
	return true
}

// unixConn adapts a *net.UnixConn without credentials (tests, other
// systems): every datagram has user ID 0.
type unixConn struct{ *net.UnixConn }

func (u unixConn) ReadFrom(b []byte) (int, uint32, error) {
	n, _, err := u.ReadFromUnix(b)
	return n, 0, err
}

// Plain returns conn as a PacketReader that reports user ID 0 for every
// datagram; Allowed is then pointless.
func Plain(conn *net.UnixConn) PacketReader { return unixConn{conn} }
