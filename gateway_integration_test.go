//go:build linux

package tailgate

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	wgconn "github.com/tailscale/wireguard-go/conn"
	wgdevice "github.com/tailscale/wireguard-go/device"
	wgtun "github.com/tailscale/wireguard-go/tun"
	"github.com/wedow/tailgate/internal/control"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/wgengine/filter/filtertype"
)

const testAppCap = "example.com/cap/access"

// This test exercises actual UDP, the unmodified upstream WireGuard initiator,
// the gateway responder, the shared TCP stack, HTTP identity propagation, and
// real HTTP backends (Unix sockets when permitted). Only coordination snapshots
// are injected: the separate control package tests use upstream's Noise test
// control server.
func TestGatewayReferenceWireGuardHTTP(t *testing.T) {
	g, err := New(Config{
		BindIP: netip.MustParseAddr("127.0.0.1"), StaticNetwork: true,
		DisableDERP: true, MaxFlows: 64, MaxSessions: 16,
		UDPWorkers: 2, PacketQueue: 64,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })

	// Deliberately use the very same peer identity and both tailnet IPs in
	// two independent tenants. Each tenant has a different gateway node key.
	peerPrivate := key.NewNode()
	fixtures := make([]*gatewayFixture, 2)
	for i := range fixtures {
		fixtures[i] = newGatewayFixture(t, g, uint64(i+1), peerPrivate)
	}

	t.Run("overlapping_tailnets_and_spoofed_headers", func(t *testing.T) {
		type result struct {
			fixture *gatewayFixture
			body    string
			got     backendObservation
			err     error
		}
		results := make(chan result, len(fixtures))
		for _, fixture := range fixtures {
			go func(f *gatewayFixture) {
				// Cross multiple MSS boundaries in both directions, including
				// the final partial segment and an HTTP request body.
				body := strings.Repeat("tenant-"+strconv.FormatUint(f.tenant.cfg.ID, 10)+"/", 8192) + "end"
				req, _ := http.NewRequest(http.MethodPost, "http://100.64.0.1/echo", strings.NewReader(body))
				req.Host = f.tenant.cfg.Hostname
				for name, value := range map[string]string{
					"Tailgate-Tenant-ID": "999", "Tailgate-Context": "forged",
					"Tailgate-Principal-Kind": "workload", "Tailgate-Subject": "user:999",
					"Tailgate-Node-ID": "forged", "Tailgate-Unrecognized": "forged",
					"Tailscale-User-Login": "mallory@example.com", "Tailscale-User-Name": "Mallory",
					"Tailscale-App-Capabilities": `{"admin":[true]}`, "X-Tailscale-User": "forged",
					"Forwarded": "for=192.0.2.1", "X-Forwarded-For": "192.0.2.1",
					"X-Forwarded-Host": "other-tenant.example", "X-Forwarded-Proto": "forged",
				} {
					req.Header.Set(name, value)
				}
				resp, err := f.client.Do(req)
				if err != nil {
					results <- result{fixture: f, err: err}
					return
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					b, _ := io.ReadAll(resp.Body)
					results <- result{fixture: f, err: fmt.Errorf("HTTP %s: %s", resp.Status, b)}
					return
				}
				var got backendObservation
				err = json.NewDecoder(resp.Body).Decode(&got)
				results <- result{fixture: f, body: body, got: got, err: err}
			}(fixture)
		}
		for range fixtures {
			r := <-results
			if r.err != nil {
				t.Errorf("tenant %d: %v; gateway stats: %+v", r.fixture.tenant.cfg.ID, r.err, g.Stats())
				continue
			}
			f, got := r.fixture, r.got
			if got.Backend != f.tenant.cfg.Hostname || got.Body != r.body {
				t.Errorf("tenant %d reached wrong backend or payload changed: backend=%q, bytes=%d", f.tenant.cfg.ID, got.Backend, len(got.Body))
			}
			for name, want := range map[string]string{
				"Tailgate-Tenant-ID":      strconv.FormatUint(f.tenant.cfg.ID, 10),
				"Tailgate-Principal-Kind": "user", "Tailgate-Subject": "user:" + strconv.FormatUint(f.tenant.cfg.ID+10, 10),
				"Tailgate-Node-ID":     "peer-" + strconv.FormatUint(f.tenant.cfg.ID, 10),
				"Tailscale-User-Login": f.login, "Tailscale-User-Name": f.name,
				"X-Forwarded-For": "100.64.0.2", "X-Forwarded-Host": f.tenant.cfg.Hostname,
				"X-Forwarded-Proto": "http",
			} {
				value, err := new(mime.WordDecoder).DecodeHeader(got.Headers.Get(name))
				if err != nil || value != want {
					t.Errorf("tenant %d %s = %q (decode %v), want %q", f.tenant.cfg.ID, name, value, err, want)
				}
			}
			for _, name := range []string{"Tailgate-Unrecognized", "X-Tailscale-User", "Forwarded"} {
				if got.Headers.Get(name) != "" {
					t.Errorf("untrusted %s survived: %q", name, got.Headers.Get(name))
				}
			}
			encoded, err := base64.RawURLEncoding.DecodeString(got.Headers.Get("Tailgate-Context"))
			if err != nil {
				t.Errorf("decode context: %v", err)
				continue
			}
			var authority requestAuthority
			if err := json.Unmarshal(encoded, &authority); err != nil {
				t.Errorf("parse context: %v", err)
				continue
			}
			if authority.Tenant != strconv.FormatUint(f.tenant.cfg.ID, 10) || authority.Principal.Login != f.login || time.Since(authority.ObservedAt) > time.Minute {
				t.Errorf("wrong immutable transport authority: %+v", authority)
			}
			if len(authority.Principal.Capabilities) != 1 || len(authority.Principal.Capabilities[testAppCap]) != 1 || string(authority.Principal.Capabilities[testAppCap][0]) != `{"role":"editor"}` {
				t.Errorf("wrong app grants or unaccepted grant leaked: %s", encoded)
			}
			caps, err := new(mime.WordDecoder).DecodeHeader(got.Headers.Get("Tailscale-App-Capabilities"))
			if err != nil || caps != `{"example.com/cap/access":[{"role":"editor"}]}` {
				t.Errorf("wrong capability header: %q, %v", caps, err)
			}
		}
		stats := g.Stats()
		if stats.WireGuard.Sessions != 2 || stats.TCP.Accepted != 2 {
			t.Errorf("expected two independent authenticated sessions and flows: %+v", stats)
		}
	})

	t.Run("host_cannot_select_another_tenant", func(t *testing.T) {
		before1, before2 := fixtures[0].calls.Load(), fixtures[1].calls.Load()
		req, _ := http.NewRequest(http.MethodGet, "http://100.64.0.1/echo", nil)
		req.Host = fixtures[1].tenant.cfg.Hostname
		resp, err := fixtures[0].client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("cross-tenant Host got %s", resp.Status)
		}
		if fixtures[0].calls.Load() != before1 || fixtures[1].calls.Load() != before2 {
			t.Fatal("cross-tenant Host reached a backend")
		}
	})

	t.Run("unauthorized_port_allocates_no_tcp_flow", func(t *testing.T) {
		before := g.Stats()
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		c, err := fixtures[0].network.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("100.64.0.1:81"))
		if c != nil {
			c.Close()
		}
		if err == nil {
			t.Fatal("unauthorized port accepted a TCP connection")
		}
		after := g.Stats()
		if after.TCP.Accepted != before.TCP.Accepted || after.TCP.Flows != before.TCP.Flows || after.DroppedPackets <= before.DroppedPackets {
			t.Fatalf("unauthorized SYN was not rejected ahead of stack admission: before=%+v after=%+v", before, after)
		}
	})

	t.Run("app_cap_revocation_closes_live_stream", func(t *testing.T) {
		responses := make([]*http.Response, len(fixtures))
		readers := make([]*bufio.Reader, len(fixtures))
		for i, f := range fixtures {
			req, _ := http.NewRequest(http.MethodGet, "http://100.64.0.1/events", nil)
			req.Host = f.tenant.cfg.Hostname
			resp, err := f.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			responses[i] = resp
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("SSE status: %s", resp.Status)
			}
			readers[i] = bufio.NewReader(resp.Body)
			if got := readEvent(t, readers[i]); got != f.tenant.cfg.Hostname {
				t.Fatalf("wrong initial streamed event: %q", got)
			}
		}
		f := fixtures[0]
		revoked := f.snapshot
		// Snapshots are immutable. Publish a new map with the same transport
		// permission but no app capabilities; do not edit a live backing slice.
		nm := *f.snapshot.Map
		nm.PacketFilter = []filtertype.Match{f.snapshot.Map.PacketFilter[0]}
		revoked.Map = &nm
		revoked.ReceivedAt = time.Now()
		if err := g.applySnapshot(f.tenant, revoked); err != nil {
			t.Fatal(err)
		}
		ended := make(chan error, 1)
		go func() { _, err := io.Copy(io.Discard, readers[0]); ended <- err }()
		select {
		case <-ended:
		case <-time.After(2 * time.Second):
			t.Fatal("revoked app grant left SSE open")
		}
		select {
		case <-f.streamClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("revocation did not cancel the HTTP backend request")
		}
		fixtures[1].events <- "still-authorized"
		if got := readEvent(t, readers[1]); got != "still-authorized" {
			t.Fatalf("revoking tenant one disrupted tenant two: %q", got)
		}
		// A new connection can still establish TCP under the network rule,
		// but the now-missing required app grant must reject its request.
		req, _ := http.NewRequest(http.MethodGet, "http://100.64.0.1/echo", nil)
		req.Host = f.tenant.cfg.Hostname
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked app grant got %s on a new request", resp.Status)
		}
	})
}

// This opt-in oracle crosses WireGuard's actual timer boundary; shortening the
// timeout would test a different protocol. It stays out of routine unit runs.
func TestGatewayQuietStreamRekeys(t *testing.T) {
	if os.Getenv("TAILGATE_SLOW_REKEY") != "1" {
		t.Skip("set TAILGATE_SLOW_REKEY=1 to run the 185-second reference rekey test")
	}
	g, err := New(Config{BindIP: netip.MustParseAddr("127.0.0.1"), StaticNetwork: true,
		DisableDERP: true, MaxFlows: 8, MaxSessions: 8, UDPWorkers: 1, PacketQueue: 32,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	f := newGatewayFixture(t, g, 1, key.NewNode())
	f.client.Timeout = 0
	ctx, cancel := context.WithTimeout(context.Background(), 210*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://100.64.0.1/events", nil)
	req.Host = f.tenant.cfg.Hostname
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.Status)
	}
	reader := bufio.NewReader(resp.Body)
	if got := readEvent(t, reader); got != f.tenant.cfg.Hostname {
		t.Fatalf("wrong initial event %q", got)
	}
	t.Log("keeping the application stream quiet for 185 seconds across reference WireGuard rekey/expiry timers")
	timer := time.NewTimer(185 * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	f.events <- "after-real-rekey-window"
	if got := readEvent(t, reader); got != "after-real-rekey-window" {
		t.Fatalf("quiet stream failed after rekey boundary: %q", got)
	}
	if got := g.Stats().WireGuard.Handshakes; got < 2 {
		t.Fatalf("stream survived without the required observed reference rekey; handshakes=%d", got)
	}
}

type backendObservation struct {
	Backend string
	Headers http.Header
	Body    string
}

type gatewayFixture struct {
	tenant       *tenant
	snapshot     control.Snapshot
	client       *http.Client
	network      *gatewayTestNetwork
	device       *wgdevice.Device
	login, name  string
	calls        atomic.Int64
	events       chan string
	streamClosed chan struct{}
}

func newGatewayFixture(t *testing.T, g *Gateway, id uint64, peerPrivate key.NodePrivate) *gatewayFixture {
	t.Helper()
	return newGatewayFixtureWithOptions(t, g, id, peerPrivate, gatewayFixtureOptions{})
}

type gatewayFixtureOptions struct {
	DERPMap         *tailcfg.DERPMap
	PeerDisco       key.DiscoPublic
	Bind            func(key.NodePublic) wgconn.Bind
	Port            uint16
	TLSConfig       *tls.Config
	TLSClientConfig *tls.Config
}

func newGatewayFixtureWithOptions(t *testing.T, g *Gateway, id uint64, peerPrivate key.NodePrivate, opts gatewayFixtureOptions) *gatewayFixture {
	t.Helper()
	if opts.Port == 0 {
		opts.Port = 80
	}
	f := &gatewayFixture{
		login: fmt.Sprintf("tenant-%d@example.com", id), name: fmt.Sprintf("Tenant %d User", id),
		events: make(chan string, 1), streamClosed: make(chan struct{}),
	}
	hostname := fmt.Sprintf("tenant-%d.example.test", id)
	socket := filepath.Join(t.TempDir(), "backend.sock")
	backend := "unix:" + socket
	ln, err := net.Listen("unix", socket)
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		// Some CI seccomp profiles disallow AF_UNIX socket creation. Preserve
		// the real packet and HTTP path while reporting that limitation.
		t.Logf("Unix sockets unavailable (%v); using a real loopback TCP backend", err)
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err == nil {
			backend = "http://" + ln.Addr().String()
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if r.URL.Path == "/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: %s\n\n", hostname)
			w.(http.Flusher).Flush()
			defer close(f.streamClosed)
			for {
				select {
				case event := <-f.events:
					fmt.Fprintf(w, "data: %s\n\n", event)
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				}
			}
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(backendObservation{Backend: hostname, Headers: r.Header, Body: string(b)})
	})}
	go server.Serve(ln)
	t.Cleanup(func() { server.Close() })

	keys := control.Keys{NodePrivate: key.NewNode(), DiscoPrivate: key.NewDisco()}
	selfAddr := netip.MustParsePrefix("100.64.0.1/32")
	peerAddr := netip.MustParsePrefix("100.64.0.2/32")
	userID := tailcfg.UserID(id + 10)
	self := &tailcfg.Node{ID: tailcfg.NodeID(id * 100), StableID: tailcfg.StableNodeID(fmt.Sprintf("gateway-%d", id)),
		Name: hostname + ".", Key: keys.NodePrivate.Public(), DiscoKey: keys.DiscoPrivate.Public(), Addresses: []netip.Prefix{selfAddr}, MachineAuthorized: true}
	peer := &tailcfg.Node{ID: tailcfg.NodeID(id*100 + 1), StableID: tailcfg.StableNodeID(fmt.Sprintf("peer-%d", id)),
		Name: "overlapping-peer.test.", Key: peerPrivate.Public(), Addresses: []netip.Prefix{peerAddr},
		MachineAuthorized: true, User: userID, DiscoKey: opts.PeerDisco}
	profile := &tailcfg.UserProfile{ID: userID, LoginName: f.login, DisplayName: f.name}
	f.snapshot = control.Snapshot{TenantID: id, Keys: keys, ReceivedAt: time.Now(), Map: &netmap.NetworkMap{
		SelfNode: self.View(), NodeKey: keys.NodePrivate.Public(), Peers: []tailcfg.NodeView{peer.View()}, DERPMap: opts.DERPMap,
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{userID: profile.View()},
		PacketFilter: []filtertype.Match{
			{IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}), Srcs: []netip.Prefix{peerAddr},
				Dsts: []filtertype.NetPortRange{{Net: selfAddr, Ports: filtertype.PortRange{First: opts.Port, Last: opts.Port}}}},
			{Srcs: []netip.Prefix{peerAddr}, Caps: []filtertype.CapMatch{
				{Dst: selfAddr, Cap: peercap.Cap(testAppCap), Values: []tailcfg.RawMessage{`{"role":"editor"}`}},
				{Dst: selfAddr, Cap: "unaccepted.example/admin", Values: []tailcfg.RawMessage{`true`}},
			}},
		},
	}}
	f.tenant = &tenant{cfg: TenantConfig{ID: id, Hostname: hostname, Port: opts.Port, Backend: backend, TLSConfig: opts.TLSConfig,
		AcceptCaps: []string{testAppCap}, RequireCaps: []string{testAppCap}}, keys: keys, routes: make(map[[32]byte]peerRoute)}
	if err := g.configureProxy(f.tenant); err != nil {
		t.Fatal(err)
	}
	addr, err := g.udp.Add(id, netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	f.tenant.udpAddress = addr
	if err := g.wg.AddIdentity(id, keys.NodePrivate.Raw32()); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.tenants[id] = f.tenant
	g.mu.Unlock()
	if err := g.applySnapshot(f.tenant, f.snapshot); err != nil {
		t.Fatal(err)
	}

	network := newGatewayTestNetwork(t, peerAddr.Addr())
	f.network = network
	var bind wgconn.Bind = &gatewayTestBind{}
	if opts.Bind != nil {
		bind = opts.Bind(keys.NodePrivate.Public())
	}
	dev := wgdevice.NewDevice(network, bind, wgdevice.NewLogger(wgdevice.LogLevelError, "gateway interop: "))
	f.device = dev
	t.Cleanup(dev.Close)
	config := fmt.Sprintf("private_key=%x\nreplace_peers=true\npublic_key=%x\nendpoint=%s\nallowed_ip=100.64.0.1/32\n", peerPrivate.Raw32(), keys.NodePrivate.Public().Raw32(), addr)
	if err := dev.IpcSet(config); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: nil, DialContext: network.DialContext, MaxConnsPerHost: 4, DisableCompression: true, TLSClientConfig: opts.TLSClientConfig, ForceAttemptHTTP2: true}
	t.Cleanup(transport.CloseIdleConnections)
	f.client = &http.Client{Transport: transport, Timeout: 8 * time.Second}
	return f
}

func readEvent(t *testing.T, reader *bufio.Reader) string {
	t.Helper()
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	empty, err := reader.ReadString('\n')
	if err != nil || empty != "\n" || !strings.HasPrefix(line, "data: ") {
		t.Fatalf("invalid SSE framing: %q %q, %v", line, empty, err)
	}
	return strings.TrimSuffix(strings.TrimPrefix(line, "data: "), "\n")
}

// An ordinary gVisor client stack exposed as a test TUN. The upstream
// wireguard-go/tun/netstack helper currently targets a different gVisor
// PacketBuffer API, so this small adapter avoids changing either dependency.
// It also binds predictable source ports: the first connection in both
// tenants has exactly the same original IP/port tuple.
type gatewayTestNetwork struct {
	ip       *stack.Stack
	link     *channel.Endpoint
	address  netip.Addr
	ctx      context.Context
	cancel   context.CancelFunc
	events   chan wgtun.Event
	close    sync.Once
	nextPort atomic.Uint32
}

func newGatewayTestNetwork(t *testing.T, address netip.Addr) *gatewayTestNetwork {
	t.Helper()
	c := &gatewayTestNetwork{address: address, events: make(chan wgtun.Event, 1)}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.ip = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	c.link = channel.New(256, 1280, "")
	t.Cleanup(func() { c.Close() })
	if err := c.ip.CreateNIC(1, c.link); err != nil {
		t.Fatal(err)
	}
	if err := c.ip.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFromSlice(address.AsSlice()).WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	c.ip.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	c.nextPort.Store(49999)
	c.events <- wgtun.EventUp
	return c
}

func (c *gatewayTestNetwork) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" {
		return nil, fmt.Errorf("test client supports only TCP: %s", network)
	}
	dst, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	return c.DialContextTCPAddrPort(ctx, dst)
}

func (c *gatewayTestNetwork) DialContextTCPAddrPort(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	conn, err := gonet.DialTCPWithBind(ctx, c.ip,
		tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(c.address.AsSlice()), Port: uint16(c.nextPort.Add(1))},
		tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(dst.Addr().AsSlice()), Port: dst.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *gatewayTestNetwork) File() *os.File             { return nil }
func (c *gatewayTestNetwork) MTU() (int, error)          { return 1280, nil }
func (c *gatewayTestNetwork) Name() (string, error)      { return "gateway-test", nil }
func (c *gatewayTestNetwork) BatchSize() int             { return 1 }
func (c *gatewayTestNetwork) Events() <-chan wgtun.Event { return c.events }

func (c *gatewayTestNetwork) Read(slab []byte, packets []wgtun.ReadPacket) (int, error) {
	pkt := c.link.ReadContext(c.ctx)
	if pkt == nil {
		return 0, net.ErrClosed
	}
	defer pkt.DecRef()
	v := pkt.ToView()
	defer v.Release()
	p := v.AsSlice()
	if len(slab) < len(p)+2*wgtun.ReadPacketSpacing {
		return 0, io.ErrShortBuffer
	}
	copy(slab[wgtun.ReadPacketSpacing:], p)
	packets[0] = wgtun.ReadPacket{Offset: wgtun.ReadPacketSpacing, Size: len(p)}
	return 1, nil
}

func (c *gatewayTestNetwork) Write(bufs [][]byte, offset int) (int, error) {
	for _, p := range bufs {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), p[offset:]...))})
		c.link.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

func (c *gatewayTestNetwork) Close() error {
	c.close.Do(func() {
		c.cancel()
		c.ip.Close()
		c.link.Close()
		c.ip.Wait()
		close(c.events)
		for {
			p := c.link.Read()
			if p == nil {
				break
			}
			p.DecRef()
		}
	})
	return nil
}

// Only the upstream device's OS socket adapter is replaced. This avoids Linux
// privileged bind options in restricted test containers; all WireGuard Noise,
// transport encryption, replay logic, queues and packet handling are upstream.
type gatewayTestBind struct {
	mu   sync.Mutex
	conn *net.UDPConn
}

type gatewayTestEndpoint struct{ address netip.AddrPort }

func (p *gatewayTestEndpoint) ClearSrc()           {}
func (p *gatewayTestEndpoint) SrcToString() string { return "" }
func (p *gatewayTestEndpoint) DstToString() string { return p.address.String() }
func (p *gatewayTestEndpoint) DstToBytes() []byte  { b, _ := p.address.MarshalBinary(); return b }
func (p *gatewayTestEndpoint) DstIP() netip.Addr   { return p.address.Addr() }
func (p *gatewayTestEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (b *gatewayTestBind) BatchSize() int          { return 1 }
func (b *gatewayTestBind) SetMark(uint32) error    { return nil }
func (b *gatewayTestBind) ParseEndpoint(s string) (wgconn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &gatewayTestEndpoint{address: a}, nil
}
func (b *gatewayTestBind) Open(port uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.conn = c
	recv := func(slab []byte, packets []wgconn.ReceivedPacket) (int, error) {
		n, a, err := c.ReadFromUDPAddrPort(slab)
		if err != nil {
			return 0, err
		}
		packets[0] = wgconn.ReceivedPacket{Offset: 0, Size: n, Endpoint: &gatewayTestEndpoint{address: a}}
		return 1, nil
	}
	return []wgconn.ReceiveFunc{recv}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}
func (b *gatewayTestBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	err := b.conn.Close()
	b.conn = nil
	return err
}
func (b *gatewayTestBind) Send(bufs [][]byte, endpoint wgconn.Endpoint, offset int) error {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	for _, p := range bufs {
		if _, err := c.WriteToUDPAddrPort(p[offset:], endpoint.(*gatewayTestEndpoint).address); err != nil {
			return err
		}
	}
	return nil
}
