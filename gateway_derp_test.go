//go:build linux

package tailgate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wgconn "github.com/tailscale/wireguard-go/conn"
	"github.com/wedow/tailgate/internal/policy"
	"golang.org/x/net/http2"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/disco"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter/filtertype"
)

// All ciphertext traverses a real local TLS DERP server. The reference
// WireGuard device uses a test Bind that sends frames to that DERP server;
// there is no direct UDP fallback and no call into gateway.receive here.
func TestGatewayDERPHTTP(t *testing.T) {
	for _, withTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("frontend_tls_http2=%v", withTLS), func(t *testing.T) {
			relay := derpserver.New(key.NewNode(), logger.Discard)
			t.Cleanup(func() { relay.Close() })
			hs := httptest.NewTLSServer(derpserver.Handler(relay))
			t.Cleanup(hs.Close)
			region := &tailcfg.DERPRegion{RegionID: 901, RegionCode: "local", Nodes: []*tailcfg.DERPNode{{
				Name: "901a", RegionID: 901, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
				DERPPort: hs.Listener.Addr().(*net.TCPAddr).Port, STUNPort: -1, InsecureForTests: true,
			}}}
			g, err := New(Config{BindIP: netip.MustParseAddr("127.0.0.1"), StaticNetwork: true,
				HomeDERP: 901, MaxFlows: 32, MaxSessions: 16, UDPWorkers: 2, PacketQueue: 64,
				Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { g.Close() })
			peerPrivate, peerDisco := key.NewNode(), key.NewDisco()
			var bind *gatewayDERPBind
			opts := gatewayFixtureOptions{
				DERPMap:   &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{901: region}},
				PeerDisco: peerDisco.Public(),
				Bind: func(remote key.NodePublic) wgconn.Bind {
					bind = &gatewayDERPBind{private: peerPrivate, remote: remote, region: region, discoPackets: make(chan derp.ReceivedPacket, 8)}
					return bind
				},
			}
			if withTLS {
				opts.Port = 443
				opts.TLSConfig, opts.TLSClientConfig = gatewayTestTLS(t, "tenant-7.example.test")
			}
			f := newGatewayFixtureWithOptions(t, g, 7, peerPrivate, opts)
			awaitDERPCondition(t, "gateway and reference peer registration", func() bool {
				return relay.IsClientConnectedForTest(f.snapshot.Keys.NodePrivate.Public()) && relay.IsClientConnectedForTest(peerPrivate.Public())
			})
			checkEcho := func(marker string) {
				t.Helper()
				scheme := "http"
				if withTLS {
					scheme = "https"
				}
				req, _ := http.NewRequest(http.MethodPost, scheme+"://100.64.0.1/echo", strings.NewReader(marker))
				req.Host = f.tenant.cfg.Hostname
				req.Header.Set("Tailgate-Tenant-ID", "attacker")
				req.Header.Set("Tailscale-User-Login", "attacker@example.com")
				resp, err := f.client.Do(req)
				if err != nil {
					t.Fatalf("DERP HTTP request: %v; stats=%+v", err, g.Stats())
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					body, _ := io.ReadAll(resp.Body)
					t.Fatalf("DERP response %s: %s", resp.Status, body)
				}
				if withTLS && (resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2") {
					t.Fatalf("TLS frontend did not negotiate HTTP/2: %s %+v", resp.Proto, resp.TLS)
				}
				var got backendObservation
				if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, resp.Body)
				if got.Body != marker || got.Backend != f.tenant.cfg.Hostname || got.Headers.Get("Tailgate-Tenant-ID") != "7" || got.Headers.Get("Tailscale-User-Login") != f.login || got.Headers.Get("Tailgate-Subject") != "user:17" {
					t.Fatalf("wrong HTTP body or authenticated identity over DERP: %+v", got)
				}
				if !strings.Contains(got.Headers.Get("Tailscale-App-Capabilities"), testAppCap) {
					t.Fatalf("missing app capability over DERP: %+v", got.Headers)
				}
			}

			checkEcho("first-packet-through-real-derp")
			if bind.sent.Load() == 0 || bind.received.Load() == 0 || g.Stats().UDP.Received != 0 {
				t.Fatalf("traffic did not exclusively traverse DERP: sent=%d received=%d stats=%+v", bind.sent.Load(), bind.received.Load(), g.Stats())
			}
			checkDERPDisco(t, bind, f, peerPrivate.Public(), peerDisco)

			// Break the actual gateway DERP connection. Its production receive
			// loop must reconnect before another request can cross the relay.
			f.tenant.mu.Lock()
			oldRelay := f.tenant.relay
			f.tenant.mu.Unlock()
			if oldRelay == nil {
				t.Fatal("missing live gateway relay")
			}
			oldRelay.Close()
			awaitDERPCondition(t, "gateway DERP reconnection", func() bool {
				f.tenant.mu.Lock()
				current := f.tenant.relay
				f.tenant.mu.Unlock()
				return current != nil && current != oldRelay && relay.IsClientConnectedForTest(f.snapshot.Keys.NodePrivate.Public())
			})
			checkEcho("after-relay-reconnection")

			// Rotation must terminate the old relay identity and register the
			// new node key, even though the DERP region itself did not change.
			oldKey := f.snapshot.Keys.NodePrivate.Public()
			rotated := f.snapshot
			rotated.Keys.NodePrivate = key.NewNode()
			rotated.ReceivedAt = time.Now()
			nm := *f.snapshot.Map
			self := nm.SelfNode.AsStruct()
			self.Key = rotated.Keys.NodePrivate.Public()
			nm.SelfNode, nm.NodeKey = self.View(), self.Key
			rotated.Map = &nm
			if err := g.applySnapshot(f.tenant, rotated); err != nil {
				t.Fatal(err)
			}
			f.snapshot = rotated
			awaitDERPCondition(t, "rotated DERP identity registration", func() bool {
				return relay.IsClientConnectedForTest(nm.NodeKey) && !relay.IsClientConnectedForTest(oldKey)
			})
			config := fmt.Sprintf("replace_peers=true\npublic_key=%x\nendpoint=%s\nallowed_ip=100.64.0.1/32\n", nm.NodeKey.Raw32(), nm.NodeKey.String())
			if err := f.device.IpcSet(config); err != nil {
				t.Fatal(err)
			}
			f.client.Transport.(*http.Transport).CloseIdleConnections()
			checkEcho("after-node-key-rotation")
			checkDERPDisco(t, bind, f, peerPrivate.Public(), peerDisco)
			if g.Stats().WireGuard.Handshakes < 2 {
				t.Fatalf("new identity did not perform a fresh WireGuard handshake: %+v", g.Stats())
			}

			// A control update withdrawing the configured region must close
			// its existing relay connection, even while the node key is stable.
			withdrawn := f.snapshot
			withoutRelay := *f.snapshot.Map
			withoutRelay.DERPMap = &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}
			withdrawn.Map = &withoutRelay
			withdrawn.ReceivedAt = time.Now()
			if err := g.applySnapshot(f.tenant, withdrawn); err != nil {
				t.Fatal(err)
			}
			awaitDERPCondition(t, "withdrawn DERP region disconnect", func() bool {
				return !relay.IsClientConnectedForTest(f.snapshot.Keys.NodePrivate.Public())
			})
			f.tenant.mu.Lock()
			regionCleared := f.tenant.relay == nil && f.tenant.relayRegion == 0
			f.tenant.mu.Unlock()
			if !regionCleared {
				t.Fatal("withdrawing the DERP region retained gateway relay state")
			}
			restored := f.snapshot
			restored.ReceivedAt = time.Now()
			if err := g.applySnapshot(f.tenant, restored); err != nil {
				t.Fatal(err)
			}
			awaitDERPCondition(t, "restored DERP region reconnect", func() bool {
				return relay.IsClientConnectedForTest(restored.Keys.NodePrivate.Public())
			})
			checkEcho("after-withdrawn-region-restored")
		})
	}
}

// Reproduce the precise publication/recheck window without a scheduling race:
// an existing HTTP/2 stream has editor authority, a new policy grants reader,
// and another request arrives on that exact same authenticated connection
// before the policy sweep. Updating a connection's remembered authority on
// each request used to let the new request hide the older stream's stale grant.
func TestGatewayHTTP2AuthorityFrozenAcrossStreams(t *testing.T) {
	g, err := New(Config{BindIP: netip.MustParseAddr("127.0.0.1"), StaticNetwork: true,
		DisableDERP: true, MaxFlows: 8, MaxSessions: 8, UDPWorkers: 1, PacketQueue: 64,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	serverTLS, clientTLS := gatewayTestTLS(t, "tenant-7.example.test")
	clientTLS.NextProtos = []string{"h2"}
	f := newGatewayFixtureWithOptions(t, g, 7, key.NewNode(), gatewayFixtureOptions{Port: 443, TLSConfig: serverTLS, TLSClientConfig: clientTLS})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := f.network.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("100.64.0.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	tlsConn := tls.Client(raw, clientTLS)
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("test connection did not negotiate HTTP/2")
	}
	// ClientConn.RoundTrip cannot retry on a fresh connection. Both requests
	// below are guaranteed to share this one TLS connection and TCP flow.
	cc, err := new(http2.Transport).NewClientConn(tlsConn)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://100.64.0.1/events", nil)
	req.Host = f.tenant.cfg.Hostname
	stream, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if stream.StatusCode != http.StatusOK || stream.ProtoMajor != 2 {
		t.Fatalf("initial stream: %s %s", stream.Proto, stream.Status)
	}
	reader := bufio.NewReader(stream.Body)
	if got := readEvent(t, reader); got != f.tenant.cfg.Hostname {
		t.Fatalf("wrong first event %q", got)
	}
	var fc *flowConn
	g.connections.Range(func(k, _ any) bool {
		c := k.(*flowConn)
		if c.flow.TenantID == f.tenant.cfg.ID {
			fc = c
			return false
		}
		return true
	})
	if fc == nil {
		t.Fatal("missing authenticated server connection")
	}
	defer fc.Close()
	fc.mu.Lock()
	originalAuthority := append([]byte(nil), fc.authority...)
	fc.mu.Unlock()
	if len(originalAuthority) == 0 || f.calls.Load() != 1 {
		t.Fatal("initial request did not establish a single backend stream and authority")
	}

	// Suspend only the maintenance lookup, so its background sweep cannot
	// close the connection before this regression reaches serveHTTP. Its real
	// authenticated ConnContext and all packet/TLS/HTTP handling stay intact.
	// The exclusive gateway lock also waits out any sweep already in flight.
	g.mu.Lock()
	g.connections.Delete(fc)
	g.mu.Unlock()
	nm := *f.snapshot.Map
	nm.PacketFilter = []filtertype.Match{f.snapshot.Map.PacketFilter[0], {
		Srcs: f.snapshot.Map.PacketFilter[1].Srcs,
		Caps: []filtertype.CapMatch{{Dst: netip.MustParsePrefix("100.64.0.1/32"), Cap: testAppCap, Values: []tailcfg.RawMessage{`{"role":"reader"}`}}},
	}}
	updatedPolicy, err := policy.New(&nm)
	if err != nil {
		t.Fatal(err)
	}
	previous := f.tenant.view.Load()
	f.tenant.view.Store(&tenantView{policy: updatedPolicy, nm: &nm, keys: previous.keys, updated: time.Now()})
	second, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://100.64.0.1/echo", strings.NewReader("must-not-reach-backend"))
	second.Host = f.tenant.cfg.Hostname
	response, requestErr := cc.RoundTrip(second)
	if response != nil {
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	if requestErr == nil {
		t.Error("changed authority was accepted on the existing HTTP/2 connection")
	}
	if f.calls.Load() != 1 {
		t.Errorf("second request with different grants reached backend; calls=%d", f.calls.Load())
	}
	fc.mu.Lock()
	unchanged := bytes.Equal(originalAuthority, fc.authority)
	fc.mu.Unlock()
	if !unchanged {
		t.Error("new HTTP/2 stream overwrote the connection's original authority")
	}
	// Complete the same sweep that follows production map publication.
	g.connections.Store(fc, struct{}{})
	g.recheckConnections(f.tenant)
	g.connections.Delete(fc)
	ended := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, reader); ended <- err }()
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Error("older HTTP/2 stream retained stale authority after the second request")
	}
	select {
	case <-f.streamClosed:
	case <-time.After(time.Second):
		t.Error("older backend request survived the HTTP/2 authority transition")
	}
	if g.Stats().TCP.Accepted != 1 {
		t.Fatalf("test did not stay on exactly one TCP connection: %+v", g.Stats())
	}
}

func checkDERPDisco(t *testing.T, bind *gatewayDERPBind, f *gatewayFixture, peerKey key.NodePublic, peerDisco key.DiscoPrivate) {
	t.Helper()
	var transaction [12]byte
	if _, err := rand.Read(transaction[:]); err != nil {
		t.Fatal(err)
	}
	ping := &disco.Ping{TxID: transaction, NodeKey: peerKey}
	packet := peerDisco.Public().AppendTo([]byte(disco.Magic))
	shared := peerDisco.Shared(f.snapshot.Keys.DiscoPrivate.Public())
	packet = append(packet, shared.Seal(ping.AppendMarshal(nil))...)
	bind.mu.Lock()
	c := bind.client
	bind.mu.Unlock()
	if err := c.Send(f.snapshot.Keys.NodePrivate.Public(), packet); err != nil {
		t.Fatal(err)
	}
	select {
	case received := <-bind.discoPackets:
		if received.Source != f.snapshot.Keys.NodePrivate.Public() {
			t.Fatal("DERP discovery reply came from the wrong node identity")
		}
		plain, ok := shared.Open(received.Data[len(disco.Magic)+32:])
		if !ok {
			t.Fatal("DERP discovery reply did not authenticate")
		}
		message, err := disco.Parse(plain)
		pong, ok := message.(*disco.Pong)
		if err != nil || !ok || pong.TxID != transaction || pong.Src != netip.MustParseAddrPort("127.3.3.40:901") {
			t.Fatalf("wrong discovery Pong over DERP: %+v, %v", message, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no authenticated discovery Pong through DERP")
	}
}

func awaitDERPCondition(t *testing.T, description string, condition func() bool) {
	t.Helper()
	timeout := time.NewTimer(6 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for !condition() {
		select {
		case <-timeout.C:
			t.Fatalf("timed out awaiting %s", description)
		case <-tick.C:
		}
	}
}

func gatewayTestTLS(t *testing.T, hostname string) (*tls.Config, *tls.Config) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hostname}, DNSNames: []string{hostname},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	client := &tls.Config{RootCAs: roots, ServerName: hostname, MinVersion: tls.VersionTLS12}
	return server, client
}

type gatewayDERPBind struct {
	private      key.NodePrivate
	remote       key.NodePublic
	region       *tailcfg.DERPRegion
	mu           sync.Mutex
	client       *derphttp.Client
	discoPackets chan derp.ReceivedPacket
	sent         atomic.Uint64
	received     atomic.Uint64
}

type gatewayDERPEndpoint struct{ public key.NodePublic }

func (p *gatewayDERPEndpoint) ClearSrc()           {}
func (p *gatewayDERPEndpoint) SrcToString() string { return "" }
func (p *gatewayDERPEndpoint) DstToString() string { return p.public.String() }
func (p *gatewayDERPEndpoint) DstToBytes() []byte  { return p.public.AppendTo(nil) }
func (p *gatewayDERPEndpoint) DstIP() netip.Addr   { return netip.MustParseAddr("127.3.3.40") }
func (p *gatewayDERPEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (b *gatewayDERPBind) BatchSize() int          { return 1 }
func (b *gatewayDERPBind) SetMark(uint32) error    { return nil }
func (b *gatewayDERPBind) ParseEndpoint(s string) (wgconn.Endpoint, error) {
	public := b.remote
	if strings.HasPrefix(s, "nodekey:") {
		if err := public.UnmarshalText([]byte(s)); err != nil {
			return nil, err
		}
	}
	return &gatewayDERPEndpoint{public: public}, nil
}
func (b *gatewayDERPBind) Open(uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := derphttp.NewRegionClient(b.private, logger.Discard, netmon.NewStatic(), func() *tailcfg.DERPRegion { return b.region })
	c.SetCanAckPings(true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		c.Close()
		return nil, 0, err
	}
	b.client = c
	recv := func(slab []byte, packets []wgconn.ReceivedPacket) (int, error) {
		for {
			message, err := c.Recv()
			if err != nil {
				return 0, err
			}
			switch m := message.(type) {
			case derp.PingMessage:
				if err := c.SendPong([8]byte(m)); err != nil {
					return 0, err
				}
			case derp.ReceivedPacket:
				if disco.LooksLikeDiscoWrapper(m.Data) {
					copyOfPacket := derp.ReceivedPacket{Source: m.Source, Data: append([]byte(nil), m.Data...)}
					select {
					case b.discoPackets <- copyOfPacket:
					default:
					}
					continue
				}
				if len(m.Data) > len(slab) {
					return 0, io.ErrShortBuffer
				}
				n := copy(slab, m.Data)
				packets[0] = wgconn.ReceivedPacket{Offset: 0, Size: n, Endpoint: &gatewayDERPEndpoint{public: m.Source}}
				b.received.Add(1)
				return 1, nil
			}
		}
	}
	return []wgconn.ReceiveFunc{recv}, 901, nil
}
func (b *gatewayDERPBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client == nil {
		return nil
	}
	err := b.client.Close()
	b.client = nil
	return err
}
func (b *gatewayDERPBind) Send(bufs [][]byte, endpoint wgconn.Endpoint, offset int) error {
	b.mu.Lock()
	c := b.client
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	for _, packet := range bufs {
		if err := c.Send(endpoint.(*gatewayDERPEndpoint).public, packet[offset:]); err != nil {
			return err
		}
		b.sent.Add(1)
	}
	return nil
}
