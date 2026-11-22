// Package tailgate is an experimental Linux gateway that hosts many Tailscale
// identities using one bounded packet pipeline and one shared TCP/IP stack.
package tailgate

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wedow/tailgate/internal/control"
	"github.com/wedow/tailgate/internal/netstack"
	"github.com/wedow/tailgate/internal/policy"
	"github.com/wedow/tailgate/internal/udp"
	"github.com/wedow/tailgate/internal/wireguard"
	"go4.org/mem"
	"golang.org/x/net/http2"
	"golang.org/x/time/rate"
	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/util/eventbus"
)

type Config struct {
	MaxTenants  int
	MaxFlows    int
	MaxSessions int
	UDPWorkers  int
	PacketQueue int
	BindIP      netip.Addr
	AdvertiseIP netip.Addr
	HomeDERP    int
	DisableDERP bool
	// StaticNetwork skips host interface monitoring. Use on fixed public hosts
	// or in restricted containers; endpoint changes require a restart.
	StaticNetwork   bool
	FlowIdleTimeout time.Duration
	// DisconnectedPolicyGrace bounds continued use of the last policy after a
	// known control disconnection. It does not promise detection of a silent
	// network failure sooner than the control protocol's own timeout.
	DisconnectedPolicyGrace time.Duration
	Logger                  *slog.Logger
}

type TenantConfig struct {
	ID               uint64
	Hostname         string
	StatePath        string
	ControlURL       string
	AuthKey          string
	Tags             []string
	UDPPort          uint16
	Port             uint16
	Backend          string // unix:/absolute/path, http://host:port, or https://host:port
	AcceptCaps       []string
	RequireCaps      []string
	AllowedHosts     []string    // defaults to the node's MagicDNS name and self IPs
	TLSConfig        *tls.Config // nil serves HTTP inside WireGuard; otherwise HTTPS
	AllowHTTPControl bool        // explicitly enabled loopback test coordinators only
}

type Gateway struct {
	cfg         Config
	ctx         context.Context
	cancel      context.CancelFunc
	pool        *control.Pool
	wg          *wireguard.Engine
	udp         *udp.Mux
	stack       *netstack.Stack
	listener    *connListener
	http        *http.Server
	mu          sync.RWMutex
	tenants     map[uint64]*tenant
	closing     bool
	workers     sync.WaitGroup
	closeOnce   sync.Once
	connections sync.Map // *flowConn -> struct{}
	dropped     atomic.Uint64
	requests    atomic.Uint64
	discoMu     sync.Mutex
	pings       map[[12]byte]pingState
	discoRate   *rate.Limiter
	outFree     chan *outPacket
	outJobs     chan *outPacket
	relayFree   chan *relayPacket
	relayJobs   chan *relayPacket
}

type tenant struct {
	cfg               TenantConfig
	client            *control.Client
	udpAddress        netip.AddrPort
	view              atomic.Pointer[tenantView]
	disconnected      atomic.Int64
	mu                sync.Mutex
	keys              control.Keys
	routes            map[[32]byte]peerRoute
	relay             *derphttp.Client
	relayRegion       int
	relayConfig       *tailcfg.DERPRegion
	relayCancel       context.CancelFunc
	lastProbe         map[[32]byte]time.Time
	relayWriting      atomic.Bool
	relayWriteStarted atomic.Int64
	proxy             *httputil.ReverseProxy
	transport         *http.Transport
	target            *url.URL
}

type tenantView struct {
	policy  *policy.View
	nm      *netmap.NetworkMap
	keys    control.Keys
	updated time.Time
}
type peerRoute struct {
	session  uint32
	address  netip.AddrPort
	relay    bool
	seen     time.Time
	lastSent time.Time
}
type pingState struct {
	tenant  uint64
	peer    [32]byte
	expires time.Time
}

type Stats struct {
	Tenants        int             `json:"tenants"`
	ReadyTenants   int             `json:"ready_tenants"`
	UDP            udp.Stats       `json:"udp"`
	WireGuard      wireguard.Stats `json:"wireguard"`
	TCP            netstack.Stats  `json:"tcp"`
	HTTPRequests   uint64          `json:"http_requests"`
	DroppedPackets uint64          `json:"dropped_packets"`
}

func New(cfg Config) (*Gateway, error) {
	if cfg.MaxTenants == 0 {
		cfg.MaxTenants = 10000
	}
	if cfg.MaxFlows == 0 {
		cfg.MaxFlows = 8192
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = 2 * cfg.MaxFlows
	}
	if cfg.PacketQueue == 0 {
		cfg.PacketQueue = 256
	}
	if !cfg.BindIP.IsValid() {
		cfg.BindIP = netip.IPv4Unspecified()
	}
	if cfg.FlowIdleTimeout == 0 {
		cfg.FlowIdleTimeout = 5 * time.Minute
	}
	if cfg.DisconnectedPolicyGrace == 0 {
		cfg.DisconnectedPolicyGrace = time.Minute
	}
	if cfg.MaxTenants < 1 || cfg.MaxFlows < 1 || cfg.MaxSessions < 1 || cfg.FlowIdleTimeout < time.Second || cfg.DisconnectedPolicyGrace < 0 {
		return nil, errors.New("tailgate: invalid resource limits")
	}
	if cfg.AdvertiseIP.IsValid() && (cfg.AdvertiseIP.IsUnspecified() || cfg.AdvertiseIP.Is4() != cfg.BindIP.Is4()) {
		return nil, errors.New("tailgate: advertised IP must match bind family")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &Gateway{cfg: cfg, ctx: ctx, cancel: cancel, tenants: make(map[uint64]*tenant), pings: make(map[[12]byte]pingState), discoRate: rate.NewLimiter(2000, 2000)}
	var err error
	if cfg.StaticNetwork {
		g.pool = control.NewPoolWithMonitor(eventbus.New(), netmon.NewStatic())
	} else {
		g.pool, err = control.NewPool()
	}
	if err != nil {
		cancel()
		return nil, err
	}
	g.wg, err = wireguard.New(wireguard.Config{MaxSessions: cfg.MaxSessions, MaxPacketSize: udp.MaxDatagram})
	if err != nil {
		g.pool.Close()
		cancel()
		return nil, err
	}
	g.listener = newConnListener(cfg.MaxFlows)
	g.stack, err = netstack.New(netstack.Config{MaxFlows: cfg.MaxFlows, MTU: 1280, IdleTimeout: cfg.FlowIdleTimeout, OnAccept: g.accept, Send: g.sendIP})
	if err != nil {
		g.pool.Close()
		cancel()
		return nil, err
	}
	g.udp, err = udp.New(udp.Config{Workers: cfg.UDPWorkers, Queue: cfg.PacketQueue, Handle: func(id uint64, src netip.AddrPort, b []byte) { g.receive(id, src, key.NodePublic{}, b) }, HandleRelay: func(id uint64, peer [32]byte, b []byte) {
		g.receive(id, netip.AddrPort{}, key.NodePublicFromRaw32(mem.B(peer[:])), b)
	}})
	if err != nil {
		g.stack.Close()
		g.pool.Close()
		cancel()
		return nil, err
	}
	g.startTransport()
	g.http = &http.Server{Handler: http.HandlerFunc(g.serveHTTP), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10, ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		if tc, ok := c.(*tls.Conn); ok {
			c = tc.NetConn()
		}
		if fc, ok := c.(*flowConn); ok {
			return context.WithValue(ctx, flowContextKey{}, fc)
		}
		return ctx
	}}
	if err = http2.ConfigureServer(g.http, &http2.Server{MaxConcurrentStreams: 64}); err != nil {
		g.Close()
		return nil, err
	}
	g.workers.Add(2)
	go func() {
		defer g.workers.Done()
		if err := g.http.Serve(g.listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			g.cfg.Logger.Error("HTTP listener stopped", "error", err)
		}
	}()
	go g.maintenance()
	return g, nil
}

// AddTenant enrolls asynchronously. WaitReady waits for the first usable policy.
// Persistent identities must be owned by exactly one gateway process at a time.
func (g *Gateway) AddTenant(cfg TenantConfig) error {
	if cfg.ID == 0 || cfg.Hostname == "" || cfg.StatePath == "" {
		return errors.New("tailgate: tenant ID, hostname, and persistent state path required")
	}
	if cfg.Port == 0 {
		if cfg.TLSConfig != nil {
			cfg.Port = 443
		} else {
			cfg.Port = 80
		}
	}
	for _, r := range cfg.RequireCaps {
		if !slices.Contains(cfg.AcceptCaps, r) {
			return fmt.Errorf("tailgate: required capability %q is not accepted", r)
		}
	}
	if cfg.TLSConfig != nil {
		cfg.TLSConfig = cfg.TLSConfig.Clone()
		cfg.TLSConfig.MinVersion = max(cfg.TLSConfig.MinVersion, tls.VersionTLS12)
		cfg.TLSConfig.NextProtos = []string{"h2", "http/1.1"}
	}
	t := &tenant{cfg: cfg, routes: make(map[[32]byte]peerRoute)}
	if err := g.configureProxy(t); err != nil {
		return err
	}
	g.mu.Lock()
	if g.closing || len(g.tenants) >= g.cfg.MaxTenants || g.tenants[cfg.ID] != nil {
		g.mu.Unlock()
		return errors.New("tailgate: closed, duplicate tenant, or tenant limit")
	}
	addr, err := g.udp.Add(cfg.ID, netip.AddrPortFrom(g.cfg.BindIP, cfg.UDPPort))
	if err != nil {
		g.mu.Unlock()
		return err
	}
	t.udpAddress = addr
	advertise := g.cfg.AdvertiseIP
	if !advertise.IsValid() && !g.cfg.BindIP.IsUnspecified() {
		advertise = g.cfg.BindIP
	}
	var endpoints []netip.AddrPort
	if advertise.IsValid() {
		endpoints = []netip.AddrPort{netip.AddrPortFrom(advertise, addr.Port())}
	}
	t.client, err = control.New(g.pool, control.Config{TenantID: cfg.ID, StatePath: cfg.StatePath, Hostname: cfg.Hostname, ControlURL: cfg.ControlURL, AuthKey: cfg.AuthKey, Tags: cfg.Tags, Endpoints: endpoints, HomeDERP: g.cfg.HomeDERP, AllowHTTPControl: cfg.AllowHTTPControl,
		OnMap: func(s control.Snapshot) error { return g.applySnapshot(t, s) }, OnDisconnect: func(error) { t.disconnected.CompareAndSwap(0, time.Now().UnixNano()) }})
	if err != nil {
		g.udp.Remove(cfg.ID)
		g.mu.Unlock()
		return err
	}
	t.cfg.AuthKey = ""
	cfg.AuthKey = ""
	t.keys = t.client.Keys()
	if err = g.wg.AddIdentity(cfg.ID, t.keys.NodePrivate.Raw32()); err != nil {
		t.client.Close()
		g.udp.Remove(cfg.ID)
		g.mu.Unlock()
		return err
	}
	g.tenants[cfg.ID] = t
	g.workers.Add(1)
	g.mu.Unlock()
	go func() {
		defer g.workers.Done()
		if err := t.client.Run(g.ctx); err != nil && !errors.Is(err, context.Canceled) {
			t.view.Store(nil)
			g.wg.ReplacePeers(cfg.ID, nil)
			g.closeTenantConnections(cfg.ID)
			g.cfg.Logger.Error("tenant coordination stopped", "tenant", cfg.ID, "error", err)
		}
	}()
	return nil
}

func (g *Gateway) applySnapshot(t *tenant, s control.Snapshot) error {
	p, err := policy.New(s.Map)
	if err != nil {
		return err
	}
	now := time.Now()
	peers := make([]wireguard.Peer, 0, len(s.Map.Peers))
	for _, n := range s.Map.Peers {
		if !n.Valid() || n.Key().IsZero() || n.Expired() || n.IsJailed() || n.UnsignedPeerAPIOnly() || !n.MachineAuthorized() || (!n.KeyExpiry().IsZero() && !now.Before(n.KeyExpiry())) {
			continue
		}
		peers = append(peers, wireguard.Peer{PublicKey: n.Key().Raw32(), AllowedIPs: append([]netip.Prefix(nil), n.Addresses().AsSlice()...)})
	}
	t.mu.Lock()
	rotated := !t.keys.NodePrivate.Equal(s.Keys.NodePrivate)
	if rotated {
		g.wg.RemoveIdentity(t.cfg.ID)
		if err = g.wg.AddIdentity(t.cfg.ID, s.Keys.NodePrivate.Raw32()); err != nil {
			t.mu.Unlock()
			return err
		}
		clear(t.routes)
		if t.relayCancel != nil {
			t.relayCancel()
			t.relayCancel = nil
		}
		if t.relay != nil {
			t.relay.Close()
			t.relay = nil
		}
	}
	t.keys = s.Keys
	if err = g.wg.ReplacePeers(t.cfg.ID, peers); err != nil {
		t.mu.Unlock()
		return err
	}
	for k := range t.routes {
		if _, ok := p.Peer(k); !ok {
			delete(t.routes, k)
		}
	}
	for k := range t.lastProbe {
		if _, ok := p.Peer(k); !ok {
			delete(t.lastProbe, k)
		}
	}
	t.view.Store(&tenantView{policy: p, nm: s.Map, keys: s.Keys, updated: now})
	t.disconnected.Store(0)
	t.mu.Unlock()
	if rotated {
		g.closeTenantConnections(t.cfg.ID)
		g.stack.DropTenant(t.cfg.ID)
	}
	g.recheckConnections(t)
	if !g.cfg.DisableDERP {
		g.ensureRelay(t, s.Map.DERPMap)
	}
	return nil
}

func (g *Gateway) usable(t *tenant) *tenantView {
	if since := t.disconnected.Load(); since != 0 && time.Since(time.Unix(0, since)) > g.cfg.DisconnectedPolicyGrace {
		return nil
	}
	v := t.view.Load()
	if v == nil {
		return nil
	}
	n := v.nm.SelfNode
	if !n.Valid() || !n.MachineAuthorized() || n.Expired() || n.IsJailed() || n.UnsignedPeerAPIOnly() || (!n.KeyExpiry().IsZero() && !time.Now().Before(n.KeyExpiry())) {
		return nil
	}
	return v
}

func (g *Gateway) WaitReady(ctx context.Context, id uint64) error {
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		g.mu.RLock()
		t := g.tenants[id]
		g.mu.RUnlock()
		if t == nil {
			return errors.New("tailgate: unknown tenant")
		}
		if v := g.usable(t); v != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-g.ctx.Done():
			return net.ErrClosed
		case <-tick.C:
		}
	}
}

func (g *Gateway) TenantAddress(id uint64) (netip.AddrPort, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	t := g.tenants[id]
	if t == nil {
		return netip.AddrPort{}, false
	}
	return t.udpAddress, true
}

func (g *Gateway) Stats() Stats {
	g.mu.RLock()
	n, ready := len(g.tenants), 0
	for _, t := range g.tenants {
		if g.usable(t) != nil {
			ready++
		}
	}
	g.mu.RUnlock()
	return Stats{Tenants: n, ReadyTenants: ready, UDP: g.udp.Stats(), WireGuard: g.wg.Stats(), TCP: g.stack.Stats(), HTTPRequests: g.requests.Load(), DroppedPackets: g.dropped.Load()}
}

func (g *Gateway) maintenance() {
	defer g.workers.Done()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-g.ctx.Done():
			return
		case now := <-tick.C:
			g.wg.Expire(now)
			g.discoMu.Lock()
			for id, p := range g.pings {
				if !now.Before(p.expires) {
					delete(g.pings, id)
				}
			}
			g.discoMu.Unlock()
			g.mu.RLock()
			for _, t := range g.tenants {
				g.maintainTenant(t, now)
			}
			g.mu.RUnlock()
			// Visit each connection once, independent of the number of tenants.
			g.connections.Range(func(k, v any) bool {
				c := k.(*flowConn)
				g.mu.RLock()
				t := g.tenants[c.flow.TenantID]
				g.mu.RUnlock()
				if t == nil {
					c.Close()
				} else {
					g.recheckConnection(t, c)
				}
				return true
			})
		}
	}
}

func (g *Gateway) maintainTenant(t *tenant, now time.Time) {
	t.mu.Lock()
	for k, r := range t.routes {
		if now.Sub(r.seen) > wireguard.RejectAfterTime {
			delete(t.routes, k)
		}
	}
	for k, when := range t.lastProbe {
		if now.Sub(when) > time.Minute {
			delete(t.lastProbe, k)
		}
	}
	// One shared clock bounds blocked DERP writes without a timer per packet.
	if since := t.relayWriteStarted.Load(); since != 0 && now.Sub(time.Unix(0, since)) > 5*time.Second && t.relay != nil {
		t.relay.Close()
	}
	t.mu.Unlock()
}

func (g *Gateway) Close() error {
	g.closeOnce.Do(func() {
		g.cancel()
		g.mu.Lock()
		g.closing = true
		ts := make([]*tenant, 0, len(g.tenants))
		for _, t := range g.tenants {
			ts = append(ts, t)
		}
		g.mu.Unlock()
		for _, t := range ts {
			if t.client != nil {
				t.client.Close()
			}
			t.mu.Lock()
			if t.relayCancel != nil {
				t.relayCancel()
			}
			if t.relay != nil {
				t.relay.Close()
			}
			t.mu.Unlock()
			if t.transport != nil {
				t.transport.CloseIdleConnections()
			}
		}
		if g.http != nil {
			g.http.Close()
		}
		g.listener.Close()
		g.connections.Range(func(k, v any) bool { k.(*flowConn).Close(); return true })
		g.udp.Close()
		g.stack.Close()
		g.workers.Wait()
		g.pool.Close()
	})
	return nil
}

func parseBackend(raw string) (*url.URL, string, error) {
	if strings.HasPrefix(raw, "unix:") {
		p := strings.TrimPrefix(raw, "unix:")
		if !filepath.IsAbs(p) || strings.ContainsRune(p, '\x00') {
			return nil, "", errors.New("tailgate: Unix backend requires absolute path")
		}
		u, _ := url.Parse("http://tenant-backend")
		return u, p, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, "", errors.New("tailgate: backend must be unix:/absolute/path or an HTTP(S) URL")
	}
	return u, "", nil
}
