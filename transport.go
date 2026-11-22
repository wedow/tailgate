package tailgate

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"reflect"
	"time"

	"github.com/wedow/tailgate/internal/netstack"
	"github.com/wedow/tailgate/internal/udp"
	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/disco"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

var errPacketBudget = errors.New("tailgate: packet budget exhausted")

// These two fixed pools are process-wide. TCP output never waits for a relay
// connection, and a relay writer never consumes a UDP receive worker.
type outPacket struct {
	flow netstack.Flow
	n    int
	data [udp.MaxDatagram]byte
}
type relayPacket struct {
	tenant uint64
	peer   [32]byte
	node   [32]byte
	n      int
	data   [udp.MaxDatagram]byte
	pong   bool
	ping   [8]byte
}

func (g *Gateway) startTransport() {
	n := g.udp.Stats().Workers
	g.outFree = make(chan *outPacket, g.cfg.PacketQueue+n)
	g.outJobs = make(chan *outPacket, g.cfg.PacketQueue)
	g.relayFree = make(chan *relayPacket, g.cfg.PacketQueue+4)
	g.relayJobs = make(chan *relayPacket, g.cfg.PacketQueue)
	for i := 0; i < cap(g.outFree); i++ {
		g.outFree <- new(outPacket)
	}
	for i := 0; i < cap(g.relayFree); i++ {
		g.relayFree <- new(relayPacket)
	}
	for i := 0; i < n; i++ {
		g.workers.Add(1)
		go g.outputWorker()
	}
	for i := 0; i < 4; i++ {
		g.workers.Add(1)
		go g.relayWorker()
	}
}

func (g *Gateway) receive(id uint64, src netip.AddrPort, relayPeer key.NodePublic, b []byte) {
	g.mu.RLock()
	t := g.tenants[id]
	g.mu.RUnlock()
	if t == nil {
		return
	}
	v := g.usable(t)
	if v == nil {
		g.dropped.Add(1)
		return
	}
	if disco.LooksLikeDiscoWrapper(b) {
		g.receiveDisco(t, v, src, relayPeer, b)
		return
	}
	r, err := g.wg.Handle(id, b, time.Now())
	if err != nil {
		g.dropped.Add(1)
		return
	}
	if !relayPeer.IsZero() && relayPeer.Raw32() != r.PeerPublicKey {
		g.dropped.Add(1)
		return
	}
	if len(r.Reply) > 0 {
		g.sendRaw(t, r.PeerPublicKey, src, !relayPeer.IsZero(), r.Reply)
		return
	}
	if r.SessionID == 0 {
		return
	}
	// Only authenticated transport packets (including keepalives) can change
	// a response route. Discovery packets never establish transport authority.
	t.mu.Lock()
	lastSent := t.routes[r.PeerPublicKey].lastSent
	t.routes[r.PeerPublicKey] = peerRoute{session: r.SessionID, address: src, relay: !relayPeer.IsZero(), seen: time.Now(), lastSent: lastSent}
	t.mu.Unlock()
	if len(r.Plaintext) == 0 {
		return
	}
	i, err := netstack.InspectPacket(r.Plaintext)
	if err != nil || i.Destination.Port() != t.cfg.Port || !v.policy.Allowed(r.PeerPublicKey, i.Source.Addr(), i.Destination, time.Now()) {
		g.dropped.Add(1)
		return
	}
	if err := g.stack.HandlePacket(id, r.PeerPublicKey, r.Plaintext); err != nil {
		g.dropped.Add(1)
	}
}

func (g *Gateway) sendIP(f netstack.Flow, b []byte) error {
	if len(b) > udp.MaxDatagram {
		return errPacketBudget
	}
	var p *outPacket
	select {
	case <-g.ctx.Done():
		return context.Canceled
	case p = <-g.outFree:
	default:
		g.dropped.Add(1)
		return errPacketBudget
	}
	p.flow = f
	p.n = copy(p.data[:], b)
	select {
	case g.outJobs <- p:
		return nil
	default:
		g.outFree <- p
		g.dropped.Add(1)
		return errPacketBudget
	}
}

func (g *Gateway) outputWorker() {
	defer g.workers.Done()
	for {
		select {
		case <-g.ctx.Done():
			return
		case p := <-g.outJobs:
			g.encryptOutput(p)
			g.outFree <- p
		}
	}
}
func (g *Gateway) encryptOutput(p *outPacket) {
	g.mu.RLock()
	t := g.tenants[p.flow.TenantID]
	g.mu.RUnlock()
	if t == nil {
		return
	}
	v := g.usable(t)
	if v == nil || !v.policy.Allowed(p.flow.Peer, p.flow.Source.Addr(), p.flow.Destination, time.Now()) {
		g.dropped.Add(1)
		return
	}
	t.mu.Lock()
	r, ok := t.routes[p.flow.Peer]
	t.mu.Unlock()
	if !ok {
		g.dropped.Add(1)
		return
	}
	b, err := g.wg.Encrypt(r.session, p.data[:p.n], time.Now())
	if err != nil {
		g.dropped.Add(1)
		return
	}
	t.mu.Lock()
	current := t.routes[p.flow.Peer]
	if current.session == r.session {
		current.lastSent = time.Now()
		t.routes[p.flow.Peer] = current
	}
	t.mu.Unlock()
	g.sendRaw(t, p.flow.Peer, r.address, r.relay, b)
}

// A responder cannot initiate a fresh Noise handshake. A quiet live HTTP
// connection gets a small authenticated keepalive every ten seconds so stock
// initiators see traffic after their receive-side rekey threshold (~165 s),
// before the 180 s rejection deadline. Dormant tenants do not get sessions.
func (g *Gateway) keepalive(t *tenant, f netstack.Flow) {
	t.mu.Lock()
	r, ok := t.routes[f.Peer]
	now := time.Now()
	if !ok || now.Sub(r.lastSent) < 10*time.Second || now.Sub(r.seen) < 10*time.Second {
		t.mu.Unlock()
		return
	}
	r.lastSent = now
	t.routes[f.Peer] = r
	t.mu.Unlock()
	_ = g.sendIP(f, nil)
}

func (g *Gateway) sendRaw(t *tenant, peer [32]byte, addr netip.AddrPort, relay bool, b []byte) {
	if !relay {
		if err := g.udp.Send(t.cfg.ID, addr, b); err != nil {
			g.dropped.Add(1)
		}
		return
	}
	var p *relayPacket
	select {
	case <-g.ctx.Done():
		return
	case p = <-g.relayFree:
	default:
		g.dropped.Add(1)
		return
	}
	if len(b) > len(p.data) {
		g.relayFree <- p
		g.dropped.Add(1)
		return
	}
	v := g.usable(t)
	if v == nil {
		g.relayFree <- p
		return
	}
	p.tenant = t.cfg.ID
	p.peer = peer
	p.node = v.nm.NodeKey.Raw32()
	p.n = copy(p.data[:], b)
	p.pong = false
	select {
	case g.relayJobs <- p:
	default:
		g.relayFree <- p
		g.dropped.Add(1)
	}
}

func (g *Gateway) relayWorker() {
	defer g.workers.Done()
	for {
		select {
		case <-g.ctx.Done():
			return
		case p := <-g.relayJobs:
			g.relayWrite(p)
			g.relayFree <- p
		}
	}
}
func (g *Gateway) relayWrite(p *relayPacket) {
	g.mu.RLock()
	t := g.tenants[p.tenant]
	g.mu.RUnlock()
	if t == nil {
		return
	}
	v := g.usable(t)
	if v == nil || v.nm.NodeKey.Raw32() != p.node {
		g.dropped.Add(1)
		return
	}
	// A stalled tenant may occupy at most one of the global relay writers.
	if !t.relayWriting.CompareAndSwap(false, true) {
		g.dropped.Add(1)
		return
	}
	defer t.relayWriting.Store(false)
	t.mu.Lock()
	c := t.relay
	t.mu.Unlock()
	if c == nil {
		g.dropped.Add(1)
		return
	}
	t.relayWriteStarted.Store(time.Now().UnixNano())
	defer t.relayWriteStarted.Store(0)
	var err error
	if p.pong {
		err = c.SendPong(p.ping)
	} else {
		err = c.Send(key.NodePublicFromRaw32(mem.B(p.peer[:])), p.data[:p.n])
	}
	if err != nil {
		g.dropped.Add(1)
	}
}

func (g *Gateway) ensureRelay(t *tenant, dm *tailcfg.DERPMap) {
	var region *tailcfg.DERPRegion
	if dm != nil && g.cfg.HomeDERP != 0 {
		region = dm.Regions[tailcfg.DERPRegionID(g.cfg.HomeDERP)]
	} else if dm != nil {
		for _, id := range dm.RegionIDs() {
			r := dm.Regions[id]
			if r != nil && !r.NoMeasureNoHome && !r.Avoid {
				for _, n := range r.Nodes {
					if !n.STUNOnly {
						region = r
						break
					}
				}
			}
			if region != nil {
				break
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing || g.ctx.Err() != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if region == nil || region.NoMeasureNoHome {
		if t.relayCancel != nil {
			t.relayCancel()
			t.relayCancel = nil
		}
		if t.relay != nil {
			t.relay.Close()
			t.relay = nil
		}
		t.relayConfig = nil
		t.relayRegion = 0
		if t.client != nil {
			_ = t.client.SetHomeDERP(0)
		}
		return
	}
	if t.relayCancel != nil && t.relayRegion == int(region.RegionID) && reflect.DeepEqual(t.relayConfig, region) {
		return
	}
	if t.relayCancel != nil {
		t.relayCancel()
	}
	if t.relay != nil {
		t.relay.Close()
		t.relay = nil
	}
	ctx, cancel := context.WithCancel(g.ctx)
	t.relayCancel = cancel
	t.relayRegion = int(region.RegionID)
	t.relayConfig = region
	nodeKey := t.keys.NodePrivate
	g.workers.Add(1)
	go g.relayLoop(ctx, t, nodeKey, region)
}

func (g *Gateway) relayLoop(ctx context.Context, t *tenant, nodeKey key.NodePrivate, region *tailcfg.DERPRegion) {
	defer g.workers.Done()
	backoff := 100 * time.Millisecond
	for ctx.Err() == nil {
		c := derphttp.NewRegionClient(nodeKey, logger.Discard, g.pool.NetMon, func() *tailcfg.DERPRegion { return region })
		c.BaseContext = func() context.Context { return ctx }
		c.AppName = "tailgate"
		c.NotePreferred(true)
		c.SetCanAckPings(true)
		t.mu.Lock()
		if ctx.Err() != nil {
			t.mu.Unlock()
			c.Close()
			return
		}
		t.relay = c
		t.mu.Unlock()
		stop := context.AfterFunc(ctx, func() { c.Close() })
		if err := c.Connect(ctx); err == nil {
			backoff = 100 * time.Millisecond
			if t.client != nil {
				_ = t.client.SetHomeDERP(int(region.RegionID))
			}
			for {
				msg, err := c.Recv()
				if err != nil {
					break
				}
				switch p := msg.(type) {
				case derp.ReceivedPacket:
					if !g.udp.SubmitRelay(t.cfg.ID, p.Source.Raw32(), p.Data) {
						g.dropped.Add(1)
					}
				case derp.PingMessage:
					select {
					case q := <-g.relayFree:
						q.tenant = t.cfg.ID
						q.node = nodeKey.Public().Raw32()
						q.pong = true
						q.ping = [8]byte(p)
						select {
						case g.relayJobs <- q:
						default:
							g.relayFree <- q
						}
					default:
					}
				}
			}
		}
		stop()
		c.Close()
		t.mu.Lock()
		if t.relay == c {
			t.relay = nil
		}
		t.mu.Unlock()
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = min(backoff*2, 5*time.Second)
	}
}

func (g *Gateway) receiveDisco(t *tenant, v *tenantView, src netip.AddrPort, relayPeer key.NodePublic, b []byte) {
	// Admit before peer lookup and X25519. A spoofed wrapper containing a
	// known public discovery key must not bypass the process crypto budget.
	if !g.discoRate.Allow() {
		g.dropped.Add(1)
		return
	}
	raw, ok := disco.Source(b)
	if !ok {
		return
	}
	sender := key.DiscoPublicFromRaw32(mem.B(raw))
	var peer tailcfg.NodeView
	// Discovery keys can be reused by a peer across a node-key transition.
	// Require an unambiguous authorized mapping; Ping.NodeKey further narrows it.
	for _, p := range v.nm.Peers {
		if p.Valid() && p.DiscoKey() == sender && p.MachineAuthorized() && !p.Expired() && !p.IsJailed() && !p.UnsignedPeerAPIOnly() && (p.KeyExpiry().IsZero() || time.Now().Before(p.KeyExpiry())) {
			if !relayPeer.IsZero() && p.Key() != relayPeer {
				continue
			}
			if peer.Valid() {
				return
			}
			peer = p
		}
	}
	if !peer.Valid() || sender.IsZero() {
		g.dropped.Add(1)
		return
	}
	shared := v.keys.DiscoPrivate.Shared(sender)
	plain, ok := shared.Open(b[len(disco.Magic)+32:])
	if !ok {
		g.dropped.Add(1)
		return
	}
	msg, err := disco.Parse(plain)
	if err != nil {
		return
	}
	switch m := msg.(type) {
	case *disco.Ping:
		if !m.NodeKey.IsZero() && m.NodeKey != peer.Key() {
			return
		}
		observed := src
		if !observed.IsValid() {
			t.mu.Lock()
			region := t.relayRegion
			t.mu.Unlock()
			observed = netip.AddrPortFrom(netip.MustParseAddr("127.3.3.40"), uint16(region))
		}
		g.sendDisco(t, v, peer, src, !relayPeer.IsZero(), &disco.Pong{TxID: m.TxID, Src: observed})
	case *disco.CallMeMaybe:
		if relayPeer.IsZero() {
			return
		}
		t.mu.Lock()
		if t.lastProbe == nil {
			t.lastProbe = make(map[[32]byte]time.Time)
		}
		last := t.lastProbe[peer.Key().Raw32()]
		if time.Since(last) < 5*time.Second {
			t.mu.Unlock()
			return
		}
		t.lastProbe[peer.Key().Raw32()] = time.Now()
		t.mu.Unlock()
		for _, ep := range m.MyNumber[:min(len(m.MyNumber), 8)] {
			if !g.probeAllowed(ep) {
				continue
			}
			var tx [12]byte
			if _, err := rand.Read(tx[:]); err != nil {
				return
			}
			g.discoMu.Lock()
			if len(g.pings) >= g.cfg.MaxFlows {
				g.discoMu.Unlock()
				return
			}
			g.pings[tx] = pingState{tenant: t.cfg.ID, peer: peer.Key().Raw32(), expires: time.Now().Add(10 * time.Second)}
			g.discoMu.Unlock()
			g.sendDisco(t, v, peer, ep, false, &disco.Ping{TxID: tx, NodeKey: v.nm.NodeKey})
		}
	case *disco.Pong:
		g.discoMu.Lock()
		p, exists := g.pings[m.TxID]
		if exists && p.tenant == t.cfg.ID && p.peer == peer.Key().Raw32() {
			delete(g.pings, m.TxID)
		}
		g.discoMu.Unlock()
		// A verified pong helps the client complete discovery, but does not
		// replace the authenticated WireGuard response route.
	}
}

func (g *Gateway) sendDisco(t *tenant, v *tenantView, peer tailcfg.NodeView, addr netip.AddrPort, relay bool, m disco.Message) {
	b := append([]byte(nil), disco.Magic...)
	b = v.keys.DiscoPrivate.Public().AppendTo(b)
	b = append(b, v.keys.DiscoPrivate.Shared(peer.DiscoKey()).Seal(m.AppendMarshal(nil))...)
	g.sendRaw(t, peer.Key().Raw32(), addr, relay, b)
}
func (g *Gateway) probeAllowed(ep netip.AddrPort) bool {
	if !ep.IsValid() || ep.Port() == 0 || ep.Addr().Zone() != "" || ep.Addr().Is4() != g.cfg.BindIP.Is4() {
		return false
	}
	ip := ep.Addr()
	if ip.IsLoopback() {
		return g.cfg.BindIP.IsLoopback()
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()
}
