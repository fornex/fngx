// SPDX-License-Identifier: GPL-3.0-or-later

package services

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/phpfpm"
)

type fakeNginx struct {
	calls   []string
	testErr error
}

func (f *fakeNginx) Test(_ context.Context, conf string) (string, error) {
	f.calls = append(f.calls, "test "+conf)
	if f.testErr != nil {
		return "unknown directive \"bad\"", f.testErr
	}
	return "syntax is ok", nil
}

func (f *fakeNginx) Reload(_ context.Context, conf string) (string, error) {
	f.calls = append(f.calls, "reload "+conf)
	return "", nil
}

type fakeRun struct{ calls []string }

func (f *fakeRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	return nil, nil
}

func newNginx(t *testing.T) (Nginx, *fakeNginx, *fakeRun) {
	fn, fr := &fakeNginx{}, &fakeRun{}
	return Nginx{
		Nginx: fn, Conf: "/etc/fngx/nginx/live/nginx.conf", Unit: "fngx-nginx.service", Run: fr,
		LockPath: filepath.Join(t.TempDir(), ".lock"), LockWait: 50 * time.Millisecond,
	}, fn, fr
}

// U-6, N-5: a reload tests the live configuration and signals nginx; a
// restart tests it and restarts the unit.
func TestReloadRestart_U6(t *testing.T) {
	n, fn, fr := newNginx(t)
	ctx := context.Background()
	if err := n.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if err := n.Restart(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"test " + n.Conf, "reload " + n.Conf, "test " + n.Conf}
	if strings.Join(fn.calls, "|") != strings.Join(want, "|") {
		t.Errorf("nginx calls %v", fn.calls)
	}
	if len(fr.calls) != 1 || fr.calls[0] != "systemctl restart fngx-nginx.service" {
		t.Errorf("run calls %v", fr.calls)
	}
}

// A-5, N-3: a configuration that fails nginx -t never stops nginx.
func TestTestFails_N3(t *testing.T) {
	n, fn, fr := newNginx(t)
	fn.testErr = apply.ErrConfigInvalid
	err := n.Restart(context.Background())
	var te *TestError
	if !errors.As(err, &te) || !errors.Is(err, apply.ErrConfigInvalid) || !strings.Contains(err.Error(), "unknown directive") {
		t.Fatalf("err = %v", err)
	}
	if err := n.Reload(context.Background()); !errors.As(err, &te) {
		t.Fatalf("reload err = %v", err)
	}
	if len(fr.calls) != 0 || len(fn.calls) != 2 {
		t.Errorf("calls %v %v", fn.calls, fr.calls)
	}
}

// A-6: while another operation holds the lock, nothing is done.
func TestBusy_A6(t *testing.T) {
	n, fn, fr := newNginx(t)
	unlock, err := apply.Lock(context.Background(), n.LockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Restart(context.Background()); !errors.Is(err, ErrBusy) {
		t.Errorf("err = %v", err)
	}
	if len(fn.calls)+len(fr.calls) != 0 {
		t.Errorf("calls %v %v", fn.calls, fr.calls)
	}
	_ = unlock()
	if err := n.Restart(context.Background()); err != nil {
		t.Errorf("after unlock: %v", err)
	}
}

type fakePHP struct{ calls []string }

func (f *fakePHP) Restart(_ context.Context, v phpfpm.Version) error {
	f.calls = append(f.calls, v.String())
	if v.String() == "ea-php74" {
		return errors.New("php-fpm -t failed")
	}
	return nil
}

func (f *fakePHP) RestartAll(context.Context) ([]phpfpm.Version, error) {
	f.calls = append(f.calls, "all")
	return nil, nil
}

// U-6, A-6: PHP-FPM masters restart under the lock; every version is
// tried.
func TestPHPRestart_U6(t *testing.T) {
	f := &fakePHP{}
	p := PHP{Manager: f, LockPath: filepath.Join(t.TempDir(), ".lock"), LockWait: 50 * time.Millisecond}
	v74, _ := phpfpm.ParseVersion("ea-php74")
	v83, _ := phpfpm.ParseVersion("ea-php83")
	done, err := p.Restart(context.Background(), []phpfpm.Version{v74, v83})
	if err == nil || len(done) != 1 || done[0] != v83 {
		t.Errorf("done %v, err %v", done, err)
	}
	if _, err := p.Restart(context.Background(), nil); err != nil || f.calls[len(f.calls)-1] != "all" {
		t.Errorf("all: %v %v", err, f.calls)
	}
	unlock, _ := apply.Lock(context.Background(), p.LockPath)
	defer func() { _ = unlock() }()
	n := len(f.calls)
	if _, err := p.Restart(context.Background(), nil); !errors.Is(err, ErrBusy) || len(f.calls) != n {
		t.Errorf("busy: %v %v", err, f.calls)
	}
}
