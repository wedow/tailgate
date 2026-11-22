// Package netstack terminates inbound TCP using one gVisor stack for the whole
// gateway. Only active flows acquire a synthetic address pair and TCP state.
// Tenant membership alone creates no stack, listener, NIC, queue, or goroutine.
package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	ErrClosed      = errors.New("netstack: closed")
	ErrFlowLimit   = errors.New("netstack: concurrent flow limit reached")
	ErrUnknownFlow = errors.New("netstack: packet for unknown flow is not an initial SYN")
)

// Flow is a complete isolation key. The caller must authenticate Peer and check
// its source-address and destination-port policy before HandlePacket. Identical
// addresses and ports in different tenants or peers remain different flows.
type Flow struct {
	TenantID            uint64
	Peer                [32]byte
	Source, Destination netip.AddrPort
}

type Config struct {
	MaxFlows int
	MTU      uint32
	// QueueSize is a single shared outbound packet queue, not a per-flow queue.
	QueueSize        int
	HandshakeTimeout time.Duration
	IdleTimeout      time.Duration
	// CloseGracePeriod retains a closed flow's address translation while FINs
	// and acknowledgments drain. It also bounds TCP TIME-WAIT retention.
	CloseGracePeriod time.Duration
	// OnAccept owns the connection and must eventually close it. It is invoked
	// from the bounded gVisor forwarder goroutine, outside all package locks.
	OnAccept func(Flow, net.Conn)
	// Send must not retain the packet without copying it. It should perform a
	// bounded enqueue or quick write; one blocked Send stalls global output.
	Send func(Flow, []byte) error
}

type Stats struct {
	Flows                                    int
	Accepted, PacketsIn, PacketsOut, Dropped uint64
}

type flowState struct {
	flow                        Flow
	id                          uint64
	created                     time.Time
	lastSeen                    atomic.Int64
	started, completed, expired bool // protected by Stack.mu
	closedAt                    time.Time
	conn                        *flowConn
}

type Stack struct {
	cfg                                      Config
	ip                                       *stack.Stack
	link                                     *channel.Endpoint
	ctx                                      context.Context
	cancel                                   context.CancelFunc
	workers                                  sync.WaitGroup
	mu                                       sync.Mutex
	closed                                   bool
	nextID                                   uint64
	flows                                    map[Flow]*flowState
	byID                                     map[uint64]*flowState
	accepted, packetsIn, packetsOut, dropped atomic.Uint64
}

func New(cfg Config) (*Stack, error) {
	if cfg.MaxFlows == 0 {
		cfg.MaxFlows = 4096
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	if cfg.QueueSize == 0 {
		cfg.QueueSize = 256
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.CloseGracePeriod == 0 {
		cfg.CloseGracePeriod = 30 * time.Second
	}
	if cfg.MaxFlows < 1 || cfg.MTU < 1280 || cfg.MTU > 65535 || cfg.QueueSize < 1 || cfg.HandshakeTimeout <= 0 || cfg.IdleTimeout <= 0 || cfg.CloseGracePeriod <= 0 {
		return nil, errors.New("netstack: invalid limits (MTU must be 1280..65535)")
	}
	if cfg.OnAccept == nil || cfg.Send == nil {
		return nil, errors.New("netstack: OnAccept and Send are required")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Stack{cfg: cfg, ctx: ctx, cancel: cancel, flows: make(map[Flow]*flowState), byID: make(map[uint64]*flowState)}
	s.ip = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	s.link = channel.New(cfg.QueueSize, cfg.MTU, "")
	if err := s.ip.CreateNIC(1, s.link); err != nil {
		cancel()
		s.ip.Close()
		return nil, fmt.Errorf("netstack NIC: %s", err)
	}
	if err := s.ip.SetPromiscuousMode(1, true); err != nil {
		s.Close()
		return nil, fmt.Errorf("netstack promiscuous mode: %s", err)
	}
	if err := s.ip.SetSpoofing(1, true); err != nil {
		s.Close()
		return nil, fmt.Errorf("netstack address mode: %s", err)
	}
	s.ip.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: 1}})
	// Buffers grow for active connections, bounded per connection. This is a
	// protocol option, not an eager byte allocation for each configured tenant.
	sendBuffers := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: 64 << 10, Max: 256 << 10}
	receiveBuffers := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 64 << 10, Max: 256 << 10}
	timeWait := tcpip.TCPTimeWaitTimeoutOption(cfg.CloseGracePeriod)
	for _, option := range []tcpip.SettableTransportProtocolOption{&sendBuffers, &receiveBuffers, &timeWait} {
		if err := s.ip.SetTransportProtocolOption(tcp.ProtocolNumber, option); err != nil {
			s.Close()
			return nil, fmt.Errorf("netstack TCP option: %s", err)
		}
	}
	f := tcp.NewForwarder(s.ip, 64<<10, cfg.MaxFlows, s.accept)
	s.ip.SetTransportProtocolHandler(tcp.ProtocolNumber, f.HandlePacket)
	s.workers.Add(2)
	go s.output()
	go s.expirer()
	return s, nil
}

func (s *Stack) HandlePacket(tenantID uint64, peer [32]byte, packet []byte) error {
	info, err := InspectPacket(packet)
	if err != nil {
		s.dropped.Add(1)
		return err
	}
	if info.Length > int(s.cfg.MTU) {
		s.dropped.Add(1)
		return ErrMalformedPacket
	}
	flow := Flow{TenantID: tenantID, Peer: peer, Source: info.Source, Destination: info.Destination}
	now := time.Now()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	state := s.flows[flow]
	if state == nil {
		if !info.SYN {
			s.mu.Unlock()
			s.dropped.Add(1)
			return ErrUnknownFlow
		}
		if len(s.flows) >= s.cfg.MaxFlows || s.nextID == ^uint64(0) {
			s.mu.Unlock()
			s.dropped.Add(1)
			return ErrFlowLimit
		}
		s.nextID++
		state = &flowState{flow: flow, id: s.nextID, created: now}
		s.flows[flow], s.byID[state.id] = state, state
	}
	if state.expired {
		s.mu.Unlock()
		s.dropped.Add(1)
		return ErrUnknownFlow
	}
	state.lastSeen.Store(now.UnixNano())
	id := state.id
	s.mu.Unlock()
	translated := translateInbound(packet, info, id, s.cfg.MTU)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(translated)})
	s.link.InjectInbound(ipv6.ProtocolNumber, pkt)
	pkt.DecRef()
	s.packetsIn.Add(1)
	return nil
}

func (s *Stack) accept(request *tcp.ForwarderRequest) {
	id := request.ID()
	local, localOK := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	remote, remoteOK := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	n, ok := syntheticID(local, true)
	rn, rok := syntheticID(remote, false)
	if !localOK || !remoteOK || !ok || !rok || n != rn {
		request.Complete(true)
		return
	}
	s.mu.Lock()
	state := s.byID[n]
	if s.closed || state == nil || state.expired || state.started || state.flow.Source.Port() != id.RemotePort || state.flow.Destination.Port() != id.LocalPort {
		s.mu.Unlock()
		request.Complete(true)
		return
	}
	state.started = true
	s.mu.Unlock()
	var wq waiter.Queue
	ep, err := request.CreateEndpoint(&wq)
	request.Complete(false)
	s.mu.Lock()
	state.completed = true
	if err != nil {
		delete(s.byID, state.id)
		delete(s.flows, state.flow)
		s.mu.Unlock()
		return
	}
	if s.closed || state.expired || s.byID[n] != state {
		s.mu.Unlock()
		ep.Close()
		return
	}
	c := &flowConn{TCPConn: gonet.NewTCPConn(&wq, ep), owner: s, state: state}
	state.conn = c
	state.lastSeen.Store(time.Now().UnixNano())
	s.mu.Unlock()
	s.accepted.Add(1)
	s.cfg.OnAccept(state.flow, c)
}

func (s *Stack) output() {
	defer s.workers.Done()
	for {
		pkt := s.link.ReadContext(s.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		data := view.AsSlice()
		if len(data) >= 40 {
			src := netip.AddrFrom16([16]byte(data[8:24]))
			dst := netip.AddrFrom16([16]byte(data[24:40]))
			id, ok := syntheticID(src, true)
			did, dok := syntheticID(dst, false)
			s.mu.Lock()
			state := s.byID[id]
			s.mu.Unlock()
			if ok && dok && id == did && state != nil {
				out, err := translateOutbound(data, state.flow, s.cfg.MTU)
				if err == nil {
					err = s.cfg.Send(state.flow, out)
				}
				if err == nil {
					s.packetsOut.Add(1)
				} else {
					s.dropped.Add(1)
				}
			} else {
				s.dropped.Add(1)
			}
		} else {
			s.dropped.Add(1)
		}
		view.Release()
		pkt.DecRef()
	}
}

func (s *Stack) expirer() {
	defer s.workers.Done()
	interval := time.Second
	for _, d := range []time.Duration{s.cfg.HandshakeTimeout, s.cfg.IdleTimeout, s.cfg.CloseGracePeriod} {
		if d/2 < interval {
			interval = d / 2
		}
	}
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-timer.C:
			s.expire(now)
		}
	}
}

func (s *Stack) expire(now time.Time) {
	var abort []*flowState
	s.mu.Lock()
	for key, state := range s.flows {
		if state.conn == nil && now.Sub(state.created) >= s.cfg.HandshakeTimeout {
			state.expired = true
			abort = append(abort, state)
			// Keep the admission slot until an in-progress forwarder exits;
			// repeated expirations abort an endpoint even if its registration
			// raced the first expiration. No hidden unbounded half-open state.
			if state.started && !state.completed {
				continue
			}
			delete(s.flows, key)
			delete(s.byID, state.id)
			continue
		}
		if state.conn != nil && state.closedAt.IsZero() && now.Sub(time.Unix(0, state.lastSeen.Load())) >= s.cfg.IdleTimeout {
			state.closedAt = now
			state.expired = true
			abort = append(abort, state)
		}
		if !state.closedAt.IsZero() && now.Sub(state.closedAt) >= s.cfg.CloseGracePeriod {
			delete(s.flows, key)
			delete(s.byID, state.id)
			abort = append(abort, state)
		}
	}
	s.mu.Unlock()
	for _, state := range abort {
		s.abort(state)
	}
}

func (s *Stack) abort(state *flowState) {
	id := stack.TransportEndpointID{
		LocalAddress:  tcpip.AddrFrom16(syntheticAddress(state.id, true).As16()),
		RemoteAddress: tcpip.AddrFrom16(syntheticAddress(state.id, false).As16()),
		LocalPort:     state.flow.Destination.Port(), RemotePort: state.flow.Source.Port(),
	}
	if ep := s.ip.FindTransportEndpoint(ipv6.ProtocolNumber, tcp.ProtocolNumber, id, 1); ep != nil {
		ep.Abort()
	}
}

func (s *Stack) Stats() Stats {
	s.mu.Lock()
	n := len(s.flows)
	s.mu.Unlock()
	return Stats{Flows: n, Accepted: s.accepted.Load(), PacketsIn: s.packetsIn.Load(), PacketsOut: s.packetsOut.Load(), Dropped: s.dropped.Load()}
}

// DropTenant aborts every connection for a removed or disabled tenant. It is
// safe to call from the coordination-update path and creates no tenant state.
func (s *Stack) DropTenant(tenantID uint64) {
	s.drop(func(f Flow) bool { return f.TenantID == tenantID })
}

// DropPeer aborts every connection authenticated as a revoked peer.
func (s *Stack) DropPeer(tenantID uint64, peer [32]byte) {
	s.drop(func(f Flow) bool { return f.TenantID == tenantID && f.Peer == peer })
}

func (s *Stack) drop(match func(Flow) bool) {
	var abort []*flowState
	s.mu.Lock()
	for key, state := range s.flows {
		if !match(key) {
			continue
		}
		state.expired = true
		abort = append(abort, state)
		// Keep half-open admission slots until their forwarders finish, even
		// when removal races endpoint creation.
		if state.started && !state.completed {
			continue
		}
		delete(s.flows, key)
		delete(s.byID, state.id)
	}
	s.mu.Unlock()
	for _, state := range abort {
		s.abort(state)
	}
}

func (s *Stack) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.ip.Close()
	s.link.Close()
	s.ip.Wait()
	s.workers.Wait()
	for {
		p := s.link.Read()
		if p == nil {
			break
		}
		p.DecRef()
	}
	s.mu.Lock()
	clear(s.flows)
	clear(s.byID)
	s.mu.Unlock()
	return nil
}

type flowConn struct {
	*gonet.TCPConn
	owner *Stack
	state *flowState
	once  sync.Once
}

func (c *flowConn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	if n > 0 {
		c.state.lastSeen.Store(time.Now().UnixNano())
	}
	return n, err
}

func (c *flowConn) Write(b []byte) (int, error) {
	n, err := c.TCPConn.Write(b)
	if n > 0 {
		c.state.lastSeen.Store(time.Now().UnixNano())
	}
	return n, err
}

func (c *flowConn) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(c.state.flow.Destination) }
func (c *flowConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.state.flow.Source) }

func (c *flowConn) Close() error {
	var err error
	c.once.Do(func() {
		c.owner.mu.Lock()
		if c.state.closedAt.IsZero() {
			c.state.closedAt = time.Now()
		}
		c.owner.mu.Unlock()
		err = c.TCPConn.Close()
	})
	return err
}
