//go:build linux

// Package udp multiplexes tenant UDP sockets with one epoll loop and a fixed
// process-wide packet budget. An idle tenant retains a file descriptor, not a
// blocked read goroutine holding a maximum-sized packet buffer.
package udp

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const MaxDatagram = 2048

type Config struct {
	Workers       int
	Queue         int
	ReceiveBuffer int
	Handle        func(tenant uint64, source netip.AddrPort, packet []byte)
	HandleRelay   func(tenant uint64, peer [32]byte, packet []byte)
}

type packet struct {
	data       [MaxDatagram]byte
	n          int
	tenant     uint64
	generation int32
	source     netip.AddrPort
	peer       [32]byte
	relay      bool
}

type endpoint struct {
	fd         int
	generation int32
	tenant     uint64
	address    netip.AddrPort
}

type Mux struct {
	cfg        Config
	epoll      int
	mu         sync.RWMutex
	byFD       map[int]*endpoint
	byTenant   map[uint64]*endpoint
	generation int32
	free       chan *packet
	jobs       chan *packet
	done       chan struct{}
	stop       sync.Once
	wg         sync.WaitGroup
	received   atomic.Uint64
	dropped    atomic.Uint64
	closed     bool
}

type Stats struct {
	Sockets       int    `json:"sockets"`
	Workers       int    `json:"workers"`
	PacketBuffers int    `json:"packet_buffers"`
	Received      uint64 `json:"received"`
	Dropped       uint64 `json:"dropped"`
}

func New(cfg Config) (*Mux, error) {
	if cfg.Handle == nil {
		return nil, errors.New("udp: packet handler required")
	}
	if cfg.Workers == 0 {
		cfg.Workers = min(runtime.GOMAXPROCS(0), 8)
	}
	if cfg.Queue == 0 {
		cfg.Queue = 256
	}
	if cfg.ReceiveBuffer == 0 {
		cfg.ReceiveBuffer = 64 << 10
	}
	if cfg.Workers < 1 || cfg.Workers > 256 || cfg.Queue < 1 || cfg.Queue > 65536 || cfg.ReceiveBuffer < 4096 {
		return nil, errors.New("udp: invalid resource limits")
	}
	fd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return nil, err
	}
	m := &Mux{cfg: cfg, epoll: fd, byFD: make(map[int]*endpoint), byTenant: make(map[uint64]*endpoint), free: make(chan *packet, cfg.Queue+cfg.Workers+1), jobs: make(chan *packet, cfg.Queue), done: make(chan struct{})}
	for i := 0; i < cap(m.free); i++ {
		m.free <- new(packet)
	}
	m.wg.Add(1)
	go m.poll()
	for i := 0; i < cfg.Workers; i++ {
		m.wg.Add(1)
		go m.worker()
	}
	return m, nil
}

func (m *Mux) Add(tenant uint64, addr netip.AddrPort) (netip.AddrPort, error) {
	if tenant == 0 || !addr.IsValid() || addr.Addr().Zone() != "" {
		return netip.AddrPort{}, errors.New("udp: invalid tenant or bind address")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return netip.AddrPort{}, errors.New("udp: closed")
	}
	if m.byTenant[tenant] != nil {
		return netip.AddrPort{}, errors.New("udp: duplicate tenant")
	}
	family := unix.AF_INET
	if addr.Addr().Is6() {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ok := false
	defer func() {
		if !ok {
			unix.Close(fd)
		}
	}()
	if family == unix.AF_INET6 {
		if err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); err != nil {
			return netip.AddrPort{}, err
		}
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, m.cfg.ReceiveBuffer); err != nil {
		return netip.AddrPort{}, err
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, m.cfg.ReceiveBuffer); err != nil {
		return netip.AddrPort{}, err
	}
	if err = unix.Bind(fd, sockaddr(addr)); err != nil {
		return netip.AddrPort{}, err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return netip.AddrPort{}, err
	}
	actual, err := addrPort(sa)
	if err != nil {
		return netip.AddrPort{}, err
	}
	m.generation++
	if m.generation == 0 {
		m.generation++
	}
	ep := &endpoint{fd: fd, generation: m.generation, tenant: tenant, address: actual}
	if err = unix.EpollCtl(m.epoll, unix.EPOLL_CTL_ADD, fd, &unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(fd), Pad: ep.generation}); err != nil {
		return netip.AddrPort{}, err
	}
	m.byFD[fd] = ep
	m.byTenant[tenant] = ep
	ok = true
	return actual, nil
}

// Remove closes the socket and invalidates queued packets for this endpoint.
// An in-flight handler already claimed by a worker may finish after Remove.
func (m *Mux) Remove(tenant uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ep := m.byTenant[tenant]; ep != nil {
		delete(m.byTenant, tenant)
		delete(m.byFD, ep.fd)
		unix.EpollCtl(m.epoll, unix.EPOLL_CTL_DEL, ep.fd, nil)
		unix.Close(ep.fd)
	}
}

func (m *Mux) Send(tenant uint64, dst netip.AddrPort, b []byte) error {
	if !dst.IsValid() || dst.Port() == 0 || len(b) > MaxDatagram {
		return errors.New("udp: invalid destination or oversized datagram")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	ep := m.byTenant[tenant]
	if ep == nil {
		return errors.New("udp: unknown tenant")
	}
	if ep.address.Addr().Is4() != dst.Addr().Is4() {
		return errors.New("udp: address family differs from bound socket")
	}
	return unix.Sendto(ep.fd, b, unix.MSG_DONTWAIT, sockaddr(dst))
}

// SubmitRelay copies a DERP packet into the same bounded receive budget as UDP.
func (m *Mux) SubmitRelay(tenant uint64, peer [32]byte, b []byte) bool {
	if len(b) > MaxDatagram || m.cfg.HandleRelay == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	ep := m.byTenant[tenant]
	if m.closed || ep == nil {
		return false
	}
	var p *packet
	select {
	case <-m.done:
		return false
	case p = <-m.free:
	default:
		m.dropped.Add(1)
		return false
	}
	p.tenant = tenant
	p.generation = ep.generation
	p.peer = peer
	p.relay = true
	p.n = copy(p.data[:], b)
	select {
	case m.jobs <- p:
		return true
	default:
		m.free <- p
		m.dropped.Add(1)
		return false
	}
}

func (m *Mux) poll() {
	defer m.wg.Done()
	events := make([]unix.EpollEvent, 128)
	var discard [MaxDatagram]byte
	for {
		select {
		case <-m.done:
			return
		default:
		}
		n, err := unix.EpollWait(m.epoll, events, 100)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			select {
			case <-m.done:
				return
			default:
				time.Sleep(time.Millisecond)
				continue
			}
		}
		for _, event := range events[:n] {
			for batch := 0; batch < 64; batch++ {
				var p *packet
				select {
				case p = <-m.free:
				default:
				}
				buf := discard[:]
				if p != nil {
					buf = p.data[:]
				}
				m.mu.RLock()
				ep := m.byFD[int(event.Fd)]
				if ep == nil || ep.generation != event.Pad {
					m.mu.RUnlock()
					if p != nil {
						m.free <- p
					}
					break
				}
				n, sa, err := unix.Recvfrom(ep.fd, buf, unix.MSG_DONTWAIT|unix.MSG_TRUNC)
				tenant, generation := ep.tenant, ep.generation
				m.mu.RUnlock()
				if err != nil {
					if p != nil {
						m.free <- p
					}
					break
				}
				m.received.Add(1)
				if p == nil || n > MaxDatagram {
					m.dropped.Add(1)
					if p != nil {
						m.free <- p
					}
					continue
				}
				src, err := addrPort(sa)
				if err != nil {
					m.free <- p
					m.dropped.Add(1)
					continue
				}
				p.n = n
				p.tenant = tenant
				p.generation = generation
				p.source = src
				p.relay = false
				select {
				case m.jobs <- p:
				default:
					m.free <- p
					m.dropped.Add(1)
				}
			}
		}
	}
}

func (m *Mux) worker() {
	defer m.wg.Done()
	for {
		select {
		case <-m.done:
			return
		case p := <-m.jobs:
			m.mu.RLock()
			ep := m.byTenant[p.tenant]
			valid := !m.closed && ep != nil && ep.generation == p.generation
			m.mu.RUnlock()
			if !valid {
				m.dropped.Add(1)
				m.free <- p
				continue
			}
			// Do not hold mu across a handler: it may call Send, and a waiting
			// writer would make that recursive RLock deadlock.
			if p.relay {
				m.cfg.HandleRelay(p.tenant, p.peer, p.data[:p.n])
			} else {
				m.cfg.Handle(p.tenant, p.source, p.data[:p.n])
			}
			m.free <- p
		}
	}
}

func (m *Mux) Stats() Stats {
	m.mu.RLock()
	n := len(m.byTenant)
	m.mu.RUnlock()
	return Stats{Sockets: n, Workers: m.cfg.Workers, PacketBuffers: cap(m.free), Received: m.received.Load(), Dropped: m.dropped.Load()}
}

func (m *Mux) Close() error {
	m.stop.Do(func() {
		close(m.done)
		m.mu.Lock()
		m.closed = true
		for _, ep := range m.byTenant {
			unix.Close(ep.fd)
		}
		clear(m.byTenant)
		clear(m.byFD)
		m.mu.Unlock()
		m.wg.Wait()
		unix.Close(m.epoll)
	})
	return nil
}

func sockaddr(ap netip.AddrPort) unix.Sockaddr {
	if ap.Addr().Is4() {
		return &unix.SockaddrInet4{Addr: ap.Addr().As4(), Port: int(ap.Port())}
	}
	return &unix.SockaddrInet6{Addr: ap.Addr().As16(), Port: int(ap.Port())}
}
func addrPort(sa unix.Sockaddr) (netip.AddrPort, error) {
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port)), nil
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(a.Addr), uint16(a.Port)), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("udp: unsupported address type %T", sa)
	}
}
