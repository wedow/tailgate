package policy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/filter/filtertype"
)

const (
	accessCap = "example.com/cap/access"
	emptyCap  = "example.com/cap/open"
)

var testNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type fixture struct {
	nm         *netmap.NetworkMap
	self, peer *tailcfg.Node
	src        netip.Addr
	dst        netip.AddrPort
	peerKey    [32]byte
}

func newFixture() fixture {
	self := &tailcfg.Node{
		ID: 1, StableID: "node-self", Key: key.NewNode().Public(),
		MachineAuthorized: true,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.1/32"),
			netip.MustParsePrefix("fd7a:115c:a1e0::1/128"),
		},
	}
	peer := &tailcfg.Node{
		ID: 2, StableID: "node-alice", User: 42, Key: key.NewNode().Public(),
		MachineAuthorized: true,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.2/32"),
			netip.MustParsePrefix("fd7a:115c:a1e0::2/128"),
		},
		// Routes do not establish the identity of hosts behind a subnet router.
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	}
	profile := (&tailcfg.UserProfile{ID: 42, LoginName: "alice@example.com", DisplayName: "Alice"}).View()
	nm := &netmap.NetworkMap{
		SelfNode: self.View(), NodeKey: self.Key, Peers: []tailcfg.NodeView{peer.View()},
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{42: profile},
		PacketFilter: []filtertype.Match{{
			IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}),
			Srcs:    append([]netip.Prefix(nil), peer.Addresses...),
			Dsts: []filtertype.NetPortRange{
				{Net: self.Addresses[0], Ports: filtertype.PortRange{First: 443, Last: 443}},
				{Net: self.Addresses[1], Ports: filtertype.PortRange{First: 443, Last: 443}},
			},
		}},
	}
	return fixture{nm, self, peer, peer.Addresses[0].Addr(), netip.AddrPortFrom(self.Addresses[0].Addr(), 443), peer.Key.Raw32()}
}

func mustView(t *testing.T, f fixture) *View {
	t.Helper()
	v, err := New(f.nm)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (f fixture) grant(cap string, dst netip.Prefix, values ...string) {
	vals := make([]tailcfg.RawMessage, len(values))
	for i, value := range values {
		vals[i] = tailcfg.RawMessage(value)
	}
	f.nm.PacketFilter = append(f.nm.PacketFilter, filtertype.Match{
		Srcs: append([]netip.Prefix(nil), f.peer.Addresses...),
		Caps: []filtertype.CapMatch{{Cap: peercap.Cap(cap), Dst: dst, Values: vals}},
	})
}

func TestHumanAndWorkloadIdentity(t *testing.T) {
	for _, workload := range []bool{false, true} {
		name := "human"
		if workload {
			name = "workload"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture()
			if workload {
				f.peer.Tags = []string{"tag:build", "tag:automation"}
			}
			p, err := mustView(t, f).Principal(f.peerKey, f.src, f.dst, nil, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if p.NodeID != "node-alice" {
				t.Fatalf("node = %q", p.NodeID)
			}
			if workload {
				if p.Kind != "workload" || p.Subject != "node:node-alice" || p.Login != "" || p.DisplayName != "" || !reflect.DeepEqual(p.Tags, f.peer.Tags) {
					t.Fatalf("tagged node inherited its owner's human identity: %+v", p)
				}
				p.Tags[0] = "tag:changed"
				if f.peer.Tags[0] != "tag:build" {
					t.Fatal("principal aliases immutable node tags")
				}
			} else if p.Kind != "user" || p.Subject != "user:42" || p.Login != "alice@example.com" || p.DisplayName != "Alice" || len(p.Tags) != 0 {
				t.Fatalf("incorrect user identity: %+v", p)
			}
		})
	}
	for _, name := range []string{"missing-profile", "mismatched-profile", "zero-user", "missing-stable-id"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture()
			switch name {
			case "missing-profile":
				delete(f.nm.UserProfiles, 42)
			case "mismatched-profile":
				f.nm.UserProfiles[42] = (&tailcfg.UserProfile{ID: 43, LoginName: "bob@example.com"}).View()
			case "zero-user":
				f.peer.User = 0
				f.nm.UserProfiles[0] = (&tailcfg.UserProfile{}).View()
			case "missing-stable-id":
				f.peer.StableID = ""
			}
			if _, err := mustView(t, f).Principal(f.peerKey, f.src, f.dst, nil, testNow); !errors.Is(err, ErrDenied) {
				t.Fatalf("ambiguous identity was accepted: %v", err)
			}
		})
	}
}

func TestTransportIdentityAndNetworkScope(t *testing.T) {
	tests := []struct {
		name   string
		change func(*fixture)
		allow  bool
	}{
		{"allowed-v4", func(*fixture) {}, true},
		{"allowed-v6", func(f *fixture) {
			f.src = f.peer.Addresses[1].Addr()
			f.dst = netip.AddrPortFrom(f.self.Addresses[1].Addr(), 443)
		}, true},
		{"foreign-key", func(f *fixture) { f.peerKey = key.NewNode().Public().Raw32() }, false},
		{"spoofed-source", func(f *fixture) { f.src = netip.MustParseAddr("100.64.0.9") }, false},
		{"routed-source", func(f *fixture) {
			f.src = netip.MustParseAddr("10.0.0.7")
			f.nm.PacketFilter[0].Srcs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
		}, false},
		{"foreign-destination", func(f *fixture) {
			f.dst = netip.MustParseAddrPort("100.64.0.9:443")
			f.nm.PacketFilter[0].Dsts[0].Net = netip.MustParsePrefix("0.0.0.0/0")
		}, false},
		{"wrong-port", func(f *fixture) { f.dst = netip.AddrPortFrom(f.dst.Addr(), 8443) }, false},
		{"udp-only", func(f *fixture) { f.nm.PacketFilter[0].IPProto = views.SliceOf([]ipproto.Proto{ipproto.UDP}) }, false},
		{"no-protocol", func(f *fixture) { f.nm.PacketFilter[0].IPProto = views.Slice[ipproto.Proto]{} }, false},
		{"no-network-rules", func(f *fixture) { f.nm.PacketFilter = nil }, false},
		{"source-predicate", func(f *fixture) {
			f.nm.PacketFilter[0].SrcsContains = func(ip netip.Addr) bool { return ip == f.src }
			f.nm.PacketFilter[0].Srcs = nil
		}, true},
		{"source-predicate-denies", func(f *fixture) { f.nm.PacketFilter[0].SrcsContains = func(netip.Addr) bool { return false } }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture()
			tt.change(&f)
			if got := mustView(t, f).Allowed(f.peerKey, f.src, f.dst, testNow); got != tt.allow {
				t.Fatalf("Allowed = %v, want %v", got, tt.allow)
			}
		})
	}
}

func TestRevokedAndExpiredNodes(t *testing.T) {
	changes := map[string]func(*tailcfg.Node){
		"unauthorized":      func(n *tailcfg.Node) { n.MachineAuthorized = false },
		"expired-flag":      func(n *tailcfg.Node) { n.Expired = true },
		"expired-time":      func(n *tailcfg.Node) { n.KeyExpiry = testNow.Add(-time.Second) },
		"expiry-boundary":   func(n *tailcfg.Node) { n.KeyExpiry = testNow },
		"jailed":            func(n *tailcfg.Node) { n.IsJailed = true },
		"unsigned-peer-api": func(n *tailcfg.Node) { n.UnsignedPeerAPIOnly = true },
	}
	for name, change := range changes {
		for _, which := range []string{"peer", "self"} {
			t.Run(which+"/"+name, func(t *testing.T) {
				f := newFixture()
				if which == "peer" {
					change(f.peer)
				} else {
					change(f.self)
				}
				v := mustView(t, f)
				if v.Allowed(f.peerKey, f.src, f.dst, testNow) {
					t.Fatal("revoked node retained packet access")
				}
				if _, err := v.Principal(f.peerKey, f.src, f.dst, nil, testNow); !errors.Is(err, ErrDenied) {
					t.Fatalf("revoked node retained request authority: %v", err)
				}
			})
		}
	}
	f := newFixture()
	f.peer.KeyExpiry = testNow.Add(time.Second)
	v := mustView(t, f)
	if !v.Allowed(f.peerKey, f.src, f.dst, testNow) || v.Allowed(f.peerKey, f.src, f.dst, testNow.Add(time.Second)) {
		t.Fatal("key expiration requires a control update to revoke access")
	}
}

func TestAppCapabilityScopesRemainSeparate(t *testing.T) {
	f := newFixture()
	read := `{"project":"alpha","actions":["read"]}`
	write := `{"project":"beta","actions":["write"]}`
	f.grant(accessCap, f.self.Addresses[0], read)
	f.grant(accessCap, netip.MustParsePrefix("100.64.0.0/24"), write)
	f.grant(accessCap, f.self.Addresses[1], `{"project":"ipv6-only","actions":["admin"]}`)
	f.grant(emptyCap, f.self.Addresses[0])
	f.grant("unaccepted.example/admin", f.self.Addresses[0], `{"admin":true}`)
	f.grant("", f.self.Addresses[0], `{"invalid":true}`)
	p, err := mustView(t, f).Principal(f.peerKey, f.src, f.dst, []string{accessCap, emptyCap, ""}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Capabilities[accessCap]; len(got) != 2 || string(got[0]) != read || string(got[1]) != write {
		t.Fatalf("scoped grants were dropped, merged or widened: %s", mustJSON(t, p.Capabilities))
	}
	if got, ok := p.Capabilities[emptyCap]; !ok || got == nil || len(got) != 0 {
		t.Fatalf("empty capability must be present as an array: %s", mustJSON(t, p.Capabilities))
	}
	if len(p.Capabilities) != 2 {
		t.Fatalf("capability allowlist bypassed: %s", mustJSON(t, p.Capabilities))
	}
	// Returning mutable JSON buffers must not corrupt the next request's grants.
	p.Capabilities[accessCap][0][0] = 'x'
	again, err := mustView(t, f).Principal(f.peerKey, f.src, f.dst, []string{accessCap}, testNow)
	if err != nil || string(again.Capabilities[accessCap][0]) != read {
		t.Fatal("principal aliases control capability values")
	}
}

func TestNetworkAccessAndAppGrantsAreIndependent(t *testing.T) {
	f := newFixture()
	f.nm.PacketFilter = nil
	f.grant(accessCap, f.self.Addresses[0], `{"role":"reader"}`)
	if _, err := mustView(t, f).Principal(f.peerKey, f.src, f.dst, []string{accessCap}, testNow); !errors.Is(err, ErrDenied) {
		t.Fatal("an application grant opened a network port")
	}
	f = newFixture()
	p, err := mustView(t, f).Principal(f.peerKey, f.src, f.dst, []string{accessCap}, testNow)
	if err != nil || len(p.Capabilities) != 0 {
		t.Fatal("network access manufactured app authority")
	}
	f.grant(accessCap, f.self.Addresses[0], `{"role":"reader"}`)
	// App grants match source and destination address; their protocol/port
	// fields do not constrain the separate application capability list.
	f.nm.PacketFilter[1].IPProto = views.SliceOf([]ipproto.Proto{ipproto.UDP})
	f.nm.PacketFilter[1].Dsts = []filtertype.NetPortRange{{Net: f.self.Addresses[0], Ports: filtertype.PortRange{First: 53, Last: 53}}}
	p, err = mustView(t, f).Principal(f.peerKey, f.src, f.dst, []string{accessCap}, testNow)
	if err != nil || len(p.Capabilities[accessCap]) != 1 {
		t.Fatal("application grant incorrectly used network port/protocol")
	}
}

func TestNodeCapabilitiesDoNotBecomeAppCapabilities(t *testing.T) {
	f := newFixture()
	nodeCap := nodecap.Cap("example.com/node/trusted")
	f.peer.CapMap = tailcfg.NodeCapMap{nodeCap: nil}
	f.nm.PacketFilter[0].Srcs = nil
	f.nm.PacketFilter[0].SrcCaps = []nodecap.Cap{nodeCap}
	f.nm.PacketFilter[0].Caps = []filtertype.CapMatch{{Cap: peercap.Cap(accessCap), Dst: f.self.Addresses[0], Values: []tailcfg.RawMessage{`{"admin":true}`}}}
	v := mustView(t, f)
	p, err := v.Principal(f.peerKey, f.src, f.dst, []string{accessCap}, testNow)
	if err != nil {
		t.Fatal("node capability did not satisfy its network rule", err)
	}
	if len(p.Capabilities) != 0 {
		t.Fatal("SrcCaps erroneously satisfied an application grant")
	}
}

func TestMalformedCapabilitiesFailClosedOnlyWhenApplicable(t *testing.T) {
	f := newFixture()
	f.grant(accessCap, f.self.Addresses[0], `{"broken":`)
	if _, err := mustView(t, f).Principal(f.peerKey, f.src, f.dst, []string{accessCap}, testNow); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted malformed capability context")
	}
	if _, err := mustView(t, f).Principal(f.peerKey, f.src, f.dst, nil, testNow); err != nil {
		t.Fatal("unaccepted capability changed access", err)
	}
	f.nm.PacketFilter[1].Caps[0].Dst = f.self.Addresses[1]
	if _, err := mustView(t, f).Principal(f.peerKey, f.src, f.dst, []string{accessCap}, testNow); err != nil {
		t.Fatal("unmatched destination capability changed access", err)
	}
}

func TestSeparateViewsKeepOverlappingAddressesIsolated(t *testing.T) {
	a, b := newFixture(), newFixture()
	a.grant(accessCap, a.self.Addresses[0], `{"tenant":"a"}`)
	b.grant(accessCap, b.self.Addresses[0], `{"tenant":"b"}`)
	va, vb := mustView(t, a), mustView(t, b)
	if va.Allowed(b.peerKey, b.src, b.dst, testNow) || vb.Allowed(a.peerKey, a.src, a.dst, testNow) {
		t.Fatal("overlapping tailnet addresses bypassed peer-key binding")
	}
	for _, test := range []struct {
		v    *View
		f    fixture
		want string
	}{{va, a, `{"tenant":"a"}`}, {vb, b, `{"tenant":"b"}`}} {
		p, err := test.v.Principal(test.f.peerKey, test.f.src, test.f.dst, []string{accessCap}, testNow)
		if err != nil || len(p.Capabilities[accessCap]) != 1 || string(p.Capabilities[accessCap][0]) != test.want {
			t.Fatal("policy escaped its view")
		}
	}
}

func TestMatchesUpstreamFilter(t *testing.T) {
	f := newFixture()
	f.grant(accessCap, f.self.Addresses[0], `{"project":"one","actions":["read"]}`)
	f.grant(accessCap, netip.MustParsePrefix("100.64.0.0/24"), `{"project":"two","actions":["write"]}`)
	f.grant(emptyCap, f.self.Addresses[0])
	f.grant(accessCap, f.self.Addresses[1], `{"project":"ipv6"}`)
	var local netipx.IPSetBuilder
	for _, p := range f.self.Addresses {
		local.AddPrefix(p)
	}
	localSet, err := local.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	// A full filter is used only as an independent test oracle. Production
	// policy uses its immutable Match types and allocates no conntrack table.
	oracle := filter.New(f.nm.PacketFilter, nil, localSet, nil, nil, logger.Discard)
	v := mustView(t, f)
	for _, src := range []netip.Addr{f.src, f.peer.Addresses[1].Addr()} {
		for _, dst := range f.self.Addresses {
			for _, port := range []uint16{443, 8443} {
				to := netip.AddrPortFrom(dst.Addr(), port)
				got := v.Allowed(f.peerKey, src, to, testNow)
				want := oracle.CheckTCP(src, dst.Addr(), port) == filter.Accept
				if got != want {
					t.Fatalf("TCP %s -> %s: got %v, oracle %v", src, to, got, want)
				}
				if !got {
					continue
				}
				p, err := v.Principal(f.peerKey, src, to, []string{accessCap, emptyCap}, testNow)
				if err != nil {
					t.Fatal(err)
				}
				caps := oracle.CapsWithValues(src, dst.Addr())
				if len(p.Capabilities) != len(caps) {
					t.Fatal("capability key presence differs from upstream")
				}
				for name, values := range caps {
					gotValues, ok := p.Capabilities[string(name)]
					if !ok || len(gotValues) != len(values) {
						t.Fatal("capability value count differs from upstream")
					}
					for i, value := range values {
						if string(gotValues[i]) != string(value) {
							t.Fatal("capability scope differs from upstream")
						}
					}
				}
			}
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
