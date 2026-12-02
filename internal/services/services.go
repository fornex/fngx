// SPDX-License-Identifier: GPL-3.0-or-later

// Package services reloads and restarts the plugin's nginx and restarts
// the PHP-FPM masters of nginx mode (U-6, U-11).
// Every action takes the operation lock of the pipeline first (A-6), so
// it never runs while a rebuild swaps the live configuration, and tests
// the live configuration with "nginx -t" before it touches nginx (A-5,
// N-3): a configuration nginx would not start with never stops a running
// nginx.
//
// A reload keeps the connections (N-5); a restart stops nginx and starts
// it again through systemd, which ends the connections in progress.
package services

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/phpfpm"
)

// Runner runs a command without a shell (apply.ExecRunner).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Nginx controls the plugin's nginx.
type Nginx struct {
	// Nginx tests and reloads the configuration (the engine's).
	Nginx apply.Nginx
	// Conf is the live main file nginx runs with (apply.Engine.LiveConf).
	Conf string
	// Unit is the systemd unit of nginx (install.UnitName).
	Unit string
	// Run runs systemctl.
	Run Runner
	// LockPath is the pipeline's operation lock (pipeline.LockName in
	// the settings directory).
	LockPath string
	// LockWait bounds the wait for another operation; 0 waits until ctx
	// ends.
	LockWait time.Duration
	// Logger receives one record per action (N-9); nil discards.
	Logger *slog.Logger
}

// ErrBusy is returned when another operation held the lock for longer
// than LockWait; nothing was done.
var ErrBusy = errors.New("another operation is running (a rebuild, a cPanel hook or another change); try again in a moment")

// TestError is a live configuration that fails "nginx -t"; nginx was not
// touched.
type TestError struct {
	Output string
	Err    error
}

func (e *TestError) Error() string {
	return fmt.Sprintf("nginx -t failed, nginx was left as it is: %v: %s", e.Err, e.Output)
}

func (e *TestError) Unwrap() error { return e.Err }

func (n Nginx) log() *slog.Logger {
	if n.Logger != nil {
		return n.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// lock takes the operation lock at path, waiting at most wait (0: until
// ctx ends).
func lock(ctx context.Context, path string, wait time.Duration) (func() error, error) {
	lctx := ctx
	if wait > 0 {
		var cancel context.CancelFunc
		lctx, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	unlock, err := apply.Lock(lctx, path)
	if err != nil {
		if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("lock: %w", err)
	}
	return unlock, nil
}

// test runs nginx -t on the live configuration.
func (n Nginx) test(ctx context.Context) error {
	out, err := n.Nginx.Test(ctx, n.Conf)
	if err != nil {
		return &TestError{Output: out, Err: err}
	}
	return nil
}

// Reload tests the live configuration and makes nginx re-read it, keeping
// the connections (N-5).
func (n Nginx) Reload(ctx context.Context) error {
	return n.do(ctx, "reload", func() error {
		if _, err := n.Nginx.Reload(ctx, n.Conf); err != nil {
			return fmt.Errorf("reload: %w", err)
		}
		return nil
	})
}

// Restart tests the live configuration and restarts nginx with systemd.
// It also starts an nginx that was not running.
func (n Nginx) Restart(ctx context.Context) error {
	return n.do(ctx, "restart", func() error {
		if _, err := n.Run.Run(ctx, "systemctl", "restart", n.Unit); err != nil {
			return fmt.Errorf("systemctl restart %s: %w", n.Unit, err)
		}
		return nil
	})
}

func (n Nginx) do(ctx context.Context, action string, act func() error) error {
	unlock, err := lock(ctx, n.LockPath, n.LockWait)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	log := n.log().With("action", action)
	if err := n.test(ctx); err != nil {
		log.Warn("nginx "+action+" refused", "error", err.Error())
		return err
	}
	if err := act(); err != nil {
		log.Error("nginx "+action+" failed", "error", err.Error())
		return err
	}
	log.Info("nginx " + action)
	return nil
}

// PHPManager restarts PHP-FPM masters (phpfpm.Manager).
type PHPManager interface {
	Restart(ctx context.Context, v phpfpm.Version) error
	RestartAll(ctx context.Context) ([]phpfpm.Version, error)
}

// PHP restarts the PHP-FPM masters under the operation lock: the pipeline
// starts, reloads and stops masters while it applies (A-6).
type PHP struct {
	Manager  PHPManager
	LockPath string
	LockWait time.Duration
	Logger   *slog.Logger
}

// Restart restarts the masters of versions, or every master with domains
// when versions is empty. Each master is tested with "php-fpm -t" first
// (phpfpm.Manager.Restart); every version is tried.
func (p PHP) Restart(ctx context.Context, versions []phpfpm.Version) ([]phpfpm.Version, error) {
	unlock, err := lock(ctx, p.LockPath, p.LockWait)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unlock() }()
	log := p.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if len(versions) == 0 {
		done, err := p.Manager.RestartAll(ctx)
		log.Info("php-fpm restart", "versions", len(done), "error", errString(err))
		return done, err
	}
	var done []phpfpm.Version
	var errs []error
	for _, v := range versions {
		if err := p.Manager.Restart(ctx, v); err != nil {
			errs = append(errs, err)
			continue
		}
		done = append(done, v)
	}
	err = errors.Join(errs...)
	log.Info("php-fpm restart", "versions", len(done), "error", errString(err))
	return done, err
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
