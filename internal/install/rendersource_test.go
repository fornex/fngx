// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// listenSource is the cPanel data of a disabled plugin: Apache on 80 and
// 443, with the Listen directives cPanel writes for them, and one of
// another port that is not Apache's.
type listenSource struct {
	fakeSource
	apache render.Apache
}

func (s *listenSource) Server(context.Context) (pipeline.ServerData, error) {
	a := s.apache
	return pipeline.ServerData{Apache: &a}, nil
}

func disabledApache() render.Apache {
	return render.Apache{
		HTTP:  netip.MustParseAddrPort("192.0.2.10:80"),
		HTTPS: netip.MustParseAddrPort("192.0.2.10:443"),
		Listen: []netip.AddrPort{
			netip.MustParseAddrPort("0.0.0.0:80"), netip.MustParseAddrPort("[::]:80"),
			netip.MustParseAddrPort("0.0.0.0:443"), netip.MustParseAddrPort("[::]:443"),
			netip.MustParseAddrPort("127.0.0.1:8081"),
		},
	}
}

// D4: while the plugin is disabled, rebuilds outside the installer render
// for Apache's internal ports, not for the 80 and 443 cPanel lists then.
func TestRenderSource(t *testing.T) {
	internal := &ApachePorts{HTTP: "0.0.0.0:9080", HTTPS: "0.0.0.0:9443"}
	src := &listenSource{fakeSource: *newFakeSource(), apache: disabledApache()}
	for _, tc := range []struct {
		name        string
		st          State
		wrapped     bool
		http, https uint16
	}{
		{name: "enabled", st: State{Installed: true, Enabled: true, ApacheInternal: internal}},
		{name: "not installed", st: State{}},
		{name: "disabled", st: State{Installed: true, ApacheInternal: internal}, wrapped: true, http: 9080, https: 9443},
		{name: "custom ports", st: State{Installed: true, ApacheInternal: &ApachePorts{HTTP: "8880", HTTPS: "192.0.2.10:8443"}}, wrapped: true, http: 8880, https: 8443},
		{name: "never enabled", st: State{Installed: true}, wrapped: true, http: DefaultApacheHTTPPort, https: DefaultApacheHTTPSPort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RenderSource(src, tc.st)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.wrapped {
				if got != pipeline.Source(src) {
					t.Fatalf("source wrapped: %#v", got)
				}
				return
			}
			sd, err := got.Server(ctx)
			if err != nil {
				t.Fatal(err)
			}
			a := sd.Apache
			if a.HTTP != netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), tc.http) ||
				a.HTTPS != netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), tc.https) {
				t.Errorf("apache = %s, %s", a.HTTP, a.HTTPS)
			}
			want := []netip.AddrPort{
				netip.AddrPortFrom(netip.IPv4Unspecified(), tc.http), netip.AddrPortFrom(netip.IPv6Unspecified(), tc.http),
				netip.AddrPortFrom(netip.IPv4Unspecified(), tc.https), netip.AddrPortFrom(netip.IPv6Unspecified(), tc.https),
				netip.MustParseAddrPort("127.0.0.1:8081"),
			}
			if !slices.Equal(a.Listen, want) {
				t.Errorf("listen = %v, want %v", a.Listen, want)
			}
			// The data of the source itself is not changed.
			if !slices.Equal(src.apache.Listen, disabledApache().Listen) {
				t.Errorf("source listen changed: %v", src.apache.Listen)
			}
			// The rest of the source is passed through.
			if us, err := got.Users(ctx); err != nil || len(us) != 2 {
				t.Errorf("users = %v, %v", us, err)
			}
			// What render checks: nginx does not listen where Apache is.
			srv := render.DefaultServer()
			srv.Apache = a
			if err := srv.Validate(); err != nil && strings.Contains(err.Error(), "nginx listens there itself") {
				t.Errorf("validate: %v", err)
			}
		})
	}
	// Without the wrapper, the same data is what failed every domain.
	srv := render.DefaultServer()
	a := disabledApache()
	srv.Apache = &a
	if err := srv.Validate(); err == nil || !strings.Contains(err.Error(), "nginx listens there itself") {
		t.Errorf("validate unwrapped: %v", err)
	}
}

// A state with internal ports that enable could not have written is
// refused, rather than rendered.
func TestRenderSourceBadState(t *testing.T) {
	src := newFakeSource()
	for _, p := range []ApachePorts{
		{HTTP: "0.0.0.0:80", HTTPS: "0.0.0.0:9443"},
		{HTTP: "0.0.0.0:9080", HTTPS: "0.0.0.0:9080"},
		{HTTP: "0.0.0.0:0", HTTPS: "0.0.0.0:9443"},
		{HTTP: "nonsense", HTTPS: "0.0.0.0:9443"},
	} {
		if _, err := RenderSource(src, State{Installed: true, ApacheInternal: &p}); err == nil {
			t.Errorf("%+v: accepted", p)
		}
	}
}

// D4: uninstall clears the "failed" state systemd keeps for the units it
// removes (a reconcile that failed while the plugin was disabled), so
// they are not listed by "systemctl --failed" until the next boot.
func TestUninstallResetsFailedUnits(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	failed := []string{ReconcileServiceName, QueueServiceName, UnitName}
	for _, name := range failed {
		r.srv.unit(name).failed = true
	}
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, r.out)
	}
	for _, name := range failed {
		if u := r.srv.units[name]; u.failed || u.loaded {
			t.Errorf("%s = %+v", name, u)
		}
	}
	// Repeatable: nothing is failed any more, nothing to reset.
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatalf("uninstall again: %v\n%s", err, r.out)
	}
}

// Clearing the failed state is cosmetic: a unit whose state cannot be
// read is reported and skipped, and uninstall still succeeds.
func TestUninstallResetFailedShowFails(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.srv.fail["systemctl show --property=LoadState,ActiveState,UnitFileState,FragmentPath,ExecStart -- "+ReconcileServiceName] = -1
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, r.out)
	}
	if !strings.Contains(r.out.String(), "warning: "+ReconcileServiceName) {
		t.Errorf("no warning:\n%s", r.out)
	}
}
