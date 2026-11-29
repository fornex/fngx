// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"slices"
	"testing"
)

func fullTuning() TuningSettings {
	sz := func(s Size) *Size { return &s }
	b, v := Buffers("32 64k"), HTTP10
	return TuningSettings{
		MaxBodySize: sz("2000m"), BodyBufferSize: sz("512k"), ProxyBuffering: ptr(false),
		ProxyConnTimeout: ptr(60), ProxySendTimeout: ptr(300), ProxyReadTimeout: ptr(300),
		ProxyBufferSize: sz("64k"), ProxyBuffers: &b, ProxyBusyBuffers: sz("128k"),
		ProxyTempFileSize: sz("128k"), ProxyHTTPVersion: &v,
	}
}

func TestResolveTuning_U2(t *testing.T) { // U-2, A-3
	e := Resolve(Server{}, Settings{}, Settings{}).Tuning
	if e.MaxBodySize != (Resolved[Size]{"2000m", LayerBuiltin}) || e.ProxyReadTimeout.Value != 300 ||
		e.ProxySendTimeout.Value != 300 || e.ProxyConnTimeout.Value != 300 || !e.ProxyBuffering.Value ||
		e.ProxyHTTPVersion.Value != HTTP11 || e.BodyBufferSize.Value != "" || e.ProxyBuffers.Value != "" {
		t.Errorf("built-in: %+v", e)
	}
	if err := e.Validate(); err != nil {
		t.Errorf("built-in values invalid: %v", err)
	}
	big := Size("4g")
	srv := Server{Defaults: Settings{TuningSettings: TuningSettings{ProxyReadTimeout: ptr(600)}}}
	dom := Settings{TuningSettings: TuningSettings{MaxBodySize: &big}}
	e = Resolve(srv, Settings{}, dom).Tuning
	if e.ProxyReadTimeout != (Resolved[int]{600, LayerServer}) || e.MaxBodySize != (Resolved[Size]{"4g", LayerDomain}) {
		t.Errorf("layers: %+v", e)
	}
}

func TestTuningAccess_U2(t *testing.T) { // U-2: the admin's, as in Cpnginx's admin file
	for _, f := range tuningFields() {
		if a := (Server{}).AccessFor(f); a != AccessAdmin {
			t.Errorf("%s: access %s, want admin", f, a)
		}
	}
	big := Size("4g")
	if err := CheckClientChange(Server{}, Settings{}, Settings{TuningSettings: TuningSettings{MaxBodySize: &big}}); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("client changed the body size: %v", err)
	}
}

func TestSize(t *testing.T) {
	for s, want := range map[Size]int64{"0": 0, "512": 512, "512k": 512 << 10, "2000m": 2000 << 20, "1g": 1 << 30, "1024g": 1 << 40} {
		if n, err := s.Bytes(); err != nil || n != want {
			t.Errorf("%q: %d, %v; want %d", s, n, err, want)
		}
	}
	for _, s := range []Size{"", "1K", "1M", "01m", "1.5m", "-1", "1t", "1025g", "k", "1 m", "1m;", "99999999999999"} {
		if err := s.Validate(); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestTuningValidate_N6(t *testing.T) { // N-6
	bad := []TuningSettings{
		{BodyBufferSize: ptr(Size("0"))},
		{ProxyReadTimeout: ptr(0)},
		{ProxyConnTimeout: ptr(MaxProxyTimeout + 1)},
		{ProxyBufferSize: ptr(Size("x"))},
		{ProxyBuffers: ptr(Buffers("1 64k"))},
		{ProxyBuffers: ptr(Buffers("32"))},
		{ProxyBuffers: ptr(Buffers("32  64k"))},
		{ProxyBuffers: ptr(Buffers("32 0"))},
		{ProxyHTTPVersion: ptr(HTTPVersion("2"))},
	}
	for _, s := range bad {
		if err := (Settings{TuningSettings: s}).Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v accepted: %v", s, err)
		}
	}
	if err := (Settings{TuningSettings: fullTuning()}).Validate(); err != nil {
		t.Errorf("valid settings refused: %v", err)
	}
}

// The relations nginx enforces between buffer sizes are checked on the
// resolved values, between the values that are set.
func TestTuningBuffers(t *testing.T) {
	res := func(ts TuningSettings) error {
		return Resolve(Server{}, Settings{}, Settings{TuningSettings: ts}).Tuning.Validate()
	}
	if err := res(fullTuning()); err != nil {
		t.Errorf("Cpnginx's values refused: %v", err)
	}
	sz := func(s Size) *Size { return &s }
	b := Buffers("4 64k")
	for _, ts := range []TuningSettings{
		{ProxyBufferSize: sz("64k"), ProxyBusyBuffers: sz("32k")},
		{ProxyBuffers: &b, ProxyBusyBuffers: sz("256k")},
		{ProxyBuffers: &b, ProxyTempFileSize: sz("8k")},
	} {
		if err := res(ts); err == nil {
			t.Errorf("%+v accepted", ts)
		}
	}
	// Unset values take nginx's defaults (proxy_buffers 8 4k, the busy and
	// temp-file sizes twice the larger buffer): these fail nginx -t.
	two := Buffers("2 8k")
	for _, ts := range []TuningSettings{
		{ProxyBufferSize: sz("64k")},
		{ProxyBuffers: &two},
		{ProxyBusyBuffers: sz("64k")},
		{ProxyBufferSize: sz("32m"), ProxyBuffers: ptr(Buffers("4 32m"))},
		{ProxyBuffers: ptr(Buffers("1024 16m"))},
	} {
		if err := res(ts); err == nil {
			t.Errorf("%+v accepted", ts)
		}
	}
	for _, ts := range []TuningSettings{
		{ProxyBusyBuffers: sz("8k")},
		{ProxyBufferSize: sz("8k")},
		{ProxyBuffers: ptr(Buffers("32 64k"))},
		{ProxyBufferSize: sz("64k"), ProxyBuffers: ptr(Buffers("4 64k"))},
	} {
		if err := res(ts); err != nil {
			t.Errorf("%+v refused: %v", ts, err)
		}
	}
}

func TestServerTLS_M1(t *testing.T) { // M-1
	if got := (ServerTLS{}).ProtocolList(); !slices.Equal(got, []TLSProtocol{TLSv12, TLSv13}) {
		t.Errorf("built-in: %v", got)
	}
	all := []TLSProtocol{TLSv1, TLSv11, TLSv12, TLSv13}
	if err := (Server{TLS: ServerTLS{Protocols: &all}}).Validate(); err != nil {
		t.Errorf("all protocols refused: %v", err)
	}
	for _, bad := range [][]TLSProtocol{{}, {"SSLv3"}, {TLSv12, TLSv12}, {"tlsv1.2"}} {
		if err := (ServerTLS{Protocols: &bad}).Validate(); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if !TLSv1.Legacy() || !TLSv11.Legacy() || TLSv12.Legacy() {
		t.Error("Legacy")
	}
}
