package control

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
)

func testPool() *Pool {
	return NewPoolWithMonitor(eventbus.New(), netmon.NewStatic())
}

func TestNoiseEnrollmentMapUpdatesAndStableRestart(t *testing.T) {
	// This is the real Tailscale Noise/HTTP2 coordination protocol, backed by
	// upstream's local test control server. No production credentials or relay
	// services are used.
	ts := &testcontrol.Server{Logf: logger.Discard, DERPMap: &tailcfg.DERPMap{}, RequireAuthKey: "test-enrollment-key", AllOnline: true}
	hs := httptest.NewServer(ts)
	ts.HTTPTestServer = hs
	defer hs.Close()
	p := testPool()
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	updates := make(chan Snapshot, 32)
	newClient := func(id uint64, path string) *Client {
		c, err := New(p, Config{
			TenantID: id, StatePath: path, Hostname: "tailgate-test", ControlURL: hs.URL,
			AllowHTTPControl: true, AuthKey: "test-enrollment-key",
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:43123")},
			OnMap: func(s Snapshot) error {
				select {
				case updates <- s:
				case <-ctx.Done():
				}
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	path1 := filepath.Join(t.TempDir(), "one.json")
	c1 := newClient(1, path1)
	defer c1.Close()
	firstKey := c1.Keys().NodePrivate.Public()
	errs := make(chan error, 3)
	go func() { errs <- c1.Run(ctx) }()
	first := awaitSnapshot(t, ctx, updates, errs, func(s Snapshot) bool { return s.TenantID == 1 })
	if first.Map.NodeKey != firstKey || first.Keys.NodePrivate.Public() != firstKey {
		t.Fatal("registration changed initial key unexpectedly")
	}
	if first.Map.SelfNode.StableID() == "" || !first.Map.SelfNode.MachineAuthorized() {
		t.Fatal("registration did not produce authorized stable identity")
	}
	c2 := newClient(2, filepath.Join(t.TempDir(), "two.json"))
	defer c2.Close()
	go func() { errs <- c2.Run(ctx) }()
	paired := awaitSnapshot(t, ctx, updates, errs, func(s Snapshot) bool { return s.TenantID == 1 && len(s.Map.Peers) == 1 })
	if paired.Map.Peers[0].Key() != c2.Keys().NodePrivate.Public() {
		t.Fatal("wrong peer key")
	}
	if len(paired.Map.UserProfiles) < 2 {
		t.Fatal("missing peer profiles")
	}
	if len(paired.Map.PacketFilterRules.AsSlice()) == 0 {
		t.Fatal("missing network policy")
	}
	ts.SetGlobalAppCaps(tailcfg.PeerCapMap{"example.com/cap/access": {tailcfg.RawMessage(`{"role":"reader"}`)}})
	awaitSnapshot(t, ctx, updates, errs, func(s Snapshot) bool {
		if s.TenantID != 1 {
			return false
		}
		for _, rule := range s.Map.PacketFilterRules.All() {
			for _, grant := range rule.CapGrant {
				if len(grant.CapMap) > 0 {
					return true
				}
			}
		}
		return false
	})
	if err := c1.SetEndpoints([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:43124")}); err != nil {
		t.Fatal(err)
	}
	awaitSnapshot(t, ctx, updates, errs, func(s Snapshot) bool {
		if s.TenantID != 2 || len(s.Map.Peers) != 1 {
			return false
		}
		for _, ep := range s.Map.Peers[0].Endpoints().All() {
			if ep.Port() == 43124 {
				return true
			}
		}
		return false
	})
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errs:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	restartStart := time.Now()
	restarted := newClient(1, path1)
	defer restarted.Close()
	if restarted.Keys().NodePrivate.Public() != firstKey {
		t.Fatal("restart lost node identity")
	}
	go func() { errs <- restarted.Run(ctx) }()
	awaitSnapshot(t, ctx, updates, errs, func(s Snapshot) bool {
		return s.TenantID == 1 && s.Map.NodeKey == firstKey && s.ReceivedAt.After(restartStart)
	})
	if ts.NumNodes() != 2 {
		t.Fatalf("restart enrolled duplicate node, got %d nodes", ts.NumNodes())
	}
}

func TestKeyExpiryInterruptsIdleControlStream(t *testing.T) {
	p := testPool()
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ts := &testcontrol.Server{
		Logf: logger.Discard, DERPMap: &tailcfg.DERPMap{},
		ModifyFirstMapResponse: func(m *tailcfg.MapResponse, req *tailcfg.MapRequest) {
			if req.Stream {
				m.Node.KeyExpiry = time.Now().Add(100 * time.Millisecond)
			}
		},
	}
	hs := httptest.NewServer(ts)
	ts.HTTPTestServer = hs
	defer hs.Close()
	maps := 0
	c, err := New(p, Config{
		TenantID: 1, StatePath: filepath.Join(t.TempDir(), "state"),
		Hostname: "expiring", ControlURL: hs.URL, AllowHTTPControl: true,
		OnMap: func(Snapshot) error { maps++; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Run(ctx); !errors.Is(err, ErrNodeKeyExpired) {
		t.Fatalf("Run = %v", err)
	}
	if maps != 1 {
		t.Fatalf("want one valid map before its deadline, got %d", maps)
	}
}

func awaitSnapshot(t *testing.T, ctx context.Context, updates <-chan Snapshot, errs <-chan error, predicate func(Snapshot) bool) Snapshot {
	t.Helper()
	for {
		select {
		case s := <-updates:
			if predicate(s) {
				return s
			}
		case err := <-errs:
			t.Fatalf("control stopped: %v", err)
		case <-ctx.Done():
			t.Fatalf("waiting for coordination update: %v", ctx.Err())
		}
	}
}

func TestRejectInsecureControlAndTailnetLock(t *testing.T) {
	p := testPool()
	defer p.Close()
	for _, target := range []string{"http://control.example", "http://127.0.0.1:1234", "https://user:pass@example.com", "https://example.com/?token=secret"} {
		c, err := New(p, Config{TenantID: 1, StatePath: filepath.Join(t.TempDir(), "state"), Hostname: "x", ControlURL: target, OnMap: func(Snapshot) error { return nil }})
		if err == nil {
			c.Close()
			t.Errorf("accepted unsafe control URL %s", target)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ts := &testcontrol.Server{Logf: logger.Discard, DERPMap: &tailcfg.DERPMap{}, ModifyFirstMapResponse: func(m *tailcfg.MapResponse, _ *tailcfg.MapRequest) { m.TKAInfo = &tailcfg.TKAInfo{Disabled: false} }}
	hs := httptest.NewServer(ts)
	ts.HTTPTestServer = hs
	defer hs.Close()
	c, err := New(p, Config{TenantID: 1, StatePath: filepath.Join(t.TempDir(), "state"), Hostname: "locked", ControlURL: hs.URL, AllowHTTPControl: true, OnMap: func(Snapshot) error { t.Error("delivered unverified locked map"); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Run(ctx); !errors.Is(err, ErrTailnetLockUnsupported) {
		t.Fatalf("Run = %v", err)
	}
}
