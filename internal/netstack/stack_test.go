package netstack

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type testClient struct {
	ip      *stack.Stack
	link    *channel.Endpoint
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	network tcpip.NetworkProtocolNumber
	address netip.Addr
}

func newTestClient(t *testing.T, addr netip.Addr, send func([]byte)) *testClient {
	t.Helper()
	c := &testClient{address: addr}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.ip = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	c.link = channel.New(256, 1280, "")
	if err := c.ip.CreateNIC(1, c.link); err != nil {
		t.Fatal(err)
	}
	c.network = ipv6.ProtocolNumber
	subnet := header.IPv6EmptySubnet
	if addr.Is4() {
		c.network = ipv4.ProtocolNumber
		subnet = header.IPv4EmptySubnet
	}
	if err := c.ip.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: c.network, AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	c.ip.SetRouteTable([]tcpip.Route{{Destination: subnet, NIC: 1}})
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		for {
			pkt := c.link.ReadContext(c.ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			if data := v.AsSlice(); len(data) > 0 {
				send(data)
			}
			v.Release()
			pkt.DecRef()
		}
	}()
	t.Cleanup(func() {
		c.cancel()
		c.ip.Close()
		c.link.Close()
		c.ip.Wait()
		c.wg.Wait()
		for {
			p := c.link.Read()
			if p == nil {
				break
			}
			p.DecRef()
		}
	})
	return c
}

func (c *testClient) inject(p []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), p...))})
	c.link.InjectInbound(c.network, pkt)
	pkt.DecRef()
}

func (c *testClient) dial(ctx context.Context, dest netip.AddrPort) (net.Conn, error) {
	// The exact same source port and IP are used in every tenant.
	return gonet.DialTCPWithBind(ctx, c.ip,
		tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(c.address.AsSlice()), Port: 50000},
		tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(dest.Addr().AsSlice()), Port: dest.Port()}, c.network)
}

func TestSharedStackOverlappingTenants(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("ipv6=%v", v6), func(t *testing.T) {
			source, destination := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.1")
			if v6 {
				source, destination = netip.MustParseAddr("fd7a:115c:a1e0::2"), netip.MustParseAddr("fd7a:115c:a1e0::1")
			}
			peer := [32]byte{7}
			clients := make(map[uint64]*testClient)
			var gateway *Stack
			for _, tenant := range []uint64{11, 22} {
				clients[tenant] = newTestClient(t, source, func(p []byte) {
					if err := gateway.HandlePacket(tenant, peer, p); err != nil && !errors.Is(err, ErrClosed) && !errors.Is(err, ErrUnknownFlow) {
						t.Errorf("client packet: %v", err)
					}
				})
			}
			var err error
			gateway, err = New(Config{MaxFlows: 4, CloseGracePeriod: 100 * time.Millisecond,
				Send: func(f Flow, p []byte) error { clients[f.TenantID].inject(p); return nil },
				OnAccept: func(f Flow, c net.Conn) {
					defer c.Close()
					if c.RemoteAddr().String() != netip.AddrPortFrom(source, 50000).String() || c.LocalAddr().String() != netip.AddrPortFrom(destination, 443).String() {
						t.Errorf("original addresses lost: %s / %s", c.RemoteAddr(), c.LocalAddr())
					}
					if _, err := c.Write([]byte{byte(f.TenantID)}); err != nil {
						return
					}
					_, _ = io.Copy(c, c)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer gateway.Close()
			results := make(chan error, 2)
			for tenant, client := range clients {
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					c, err := client.dial(ctx, netip.AddrPortFrom(destination, 443))
					if err != nil {
						results <- err
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					var greeting [1]byte
					if _, err = io.ReadFull(c, greeting[:]); err != nil {
						results <- err
						return
					}
					if greeting[0] != byte(tenant) {
						results <- fmt.Errorf("cross-tenant greeting: tenant %d got %d", tenant, greeting[0])
						return
					}
					payload := bytes.Repeat([]byte{byte(tenant)}, 32777)
					if _, err = c.Write(payload); err != nil {
						results <- err
						return
					}
					response := make([]byte, len(payload))
					if _, err = io.ReadFull(c, response); err != nil {
						results <- err
						return
					}
					if !bytes.Equal(response, payload) {
						results <- errors.New("cross-tenant payload corruption")
						return
					}
					results <- nil
				}()
			}
			for range 2 {
				if err := <-results; err != nil {
					t.Fatal(err)
				}
			}
			if stats := gateway.Stats(); stats.Accepted != 2 || stats.Flows != 2 {
				t.Fatalf("stats: %+v", stats)
			}
			deadline := time.Now().Add(2 * time.Second)
			for gateway.Stats().Flows != 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if stats := gateway.Stats(); stats.Flows != 0 {
				t.Fatalf("closed flows leaked: %+v", stats)
			}
		})
	}
}

func makePacket(src, dst netip.AddrPort, flags byte, seq uint32, options, payload []byte) []byte {
	h := 40
	if src.Addr().Is4() {
		h = 20
	}
	p := make([]byte, h+20+len(options)+len(payload))
	if h == 20 {
		p[0], p[8], p[9] = 0x45, 64, 6
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		s, d := src.Addr().As4(), dst.Addr().As4()
		copy(p[12:16], s[:])
		copy(p[16:20], d[:])
		binary.BigEndian.PutUint16(p[10:12], finishChecksum(addChecksum(0, p[:20])))
	} else {
		p[0], p[6], p[7] = 0x60, 6, 64
		binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-40))
		s, d := src.Addr().As16(), dst.Addr().As16()
		copy(p[8:24], s[:])
		copy(p[24:40], d[:])
	}
	t := p[h:]
	binary.BigEndian.PutUint16(t[:2], src.Port())
	binary.BigEndian.PutUint16(t[2:4], dst.Port())
	binary.BigEndian.PutUint32(t[4:8], seq)
	t[12], t[13] = byte((20+len(options))/4)<<4, flags
	binary.BigEndian.PutUint16(t[14:16], 65535)
	copy(t[20:], options)
	copy(t[20+len(options):], payload)
	binary.BigEndian.PutUint16(t[16:18], transportChecksum(src.Addr(), dst.Addr(), t))
	return p
}

func TestFlowAdmissionAndHalfOpenExpiry(t *testing.T) {
	s, err := New(Config{MaxFlows: 2, HandshakeTimeout: 50 * time.Millisecond, Send: func(Flow, []byte) error { return nil }, OnAccept: func(_ Flow, c net.Conn) { c.Close() }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	src, dst := netip.MustParseAddrPort("100.64.0.2:50000"), netip.MustParseAddrPort("100.64.0.1:443")
	p := makePacket(src, dst, 2, 1, nil, nil)
	if err := s.HandlePacket(1, [32]byte{}, makePacket(src, dst, 0x10, 1, nil, nil)); !errors.Is(err, ErrUnknownFlow) {
		t.Fatalf("ACK admission: %v", err)
	}
	for tenant := uint64(1); tenant <= 2; tenant++ {
		if err := s.HandlePacket(tenant, [32]byte{}, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.HandlePacket(3, [32]byte{}, p); !errors.Is(err, ErrFlowLimit) {
		t.Fatalf("limit: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for s.Stats().Flows != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.Stats().Flows != 0 {
		t.Fatalf("half-open flow leak: %+v", s.Stats())
	}
	if err := s.HandlePacket(3, [32]byte{}, p); err != nil {
		t.Fatalf("slot not released: %v", err)
	}
}

func TestPacketValidationAndTranslation(t *testing.T) {
	for _, pair := range [][2]string{{"100.64.0.2:50000", "100.64.0.1:443"}, {"[fd7a:115c:a1e0::2]:50000", "[fd7a:115c:a1e0::1]:443"}} {
		src, dst := netip.MustParseAddrPort(pair[0]), netip.MustParseAddrPort(pair[1])
		original := makePacket(src, dst, 2, 321, []byte{2, 4, 0x05, 0xb4}, nil)
		info, err := InspectPacket(append(original, 0, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		translated := translateInbound(original, info, 19, 1280)
		internal, err := InspectPacket(translated)
		if err != nil || internal.Source.Addr() != syntheticAddress(19, false) {
			t.Fatalf("inbound: %+v %v", internal, err)
		}
		if got := binary.BigEndian.Uint16(translated[62:64]); got != 1220 {
			t.Fatalf("MSS = %d", got)
		}
		// Simulate an outbound packet by reversing its synthetic addresses/ports.
		outgoing := makePacket(internal.Destination, internal.Source, 0x12, 123, []byte{2, 4, 0x05, 0xb4}, nil)
		restored, err := translateOutbound(outgoing, Flow{Source: src, Destination: dst}, 1280)
		if err != nil {
			t.Fatal(err)
		}
		ri, err := InspectPacket(restored)
		if err != nil || ri.Source != dst || ri.Destination != src {
			t.Fatalf("outbound: %+v %v", ri, err)
		}
		bad := append([]byte(nil), original...)
		bad[len(bad)-1] ^= 1
		if _, err := InspectPacket(bad); !errors.Is(err, ErrChecksum) {
			t.Fatalf("bad checksum accepted: %v", err)
		}
	}
	fragment := makePacket(netip.MustParseAddrPort("100.64.0.2:50000"), netip.MustParseAddrPort("100.64.0.1:443"), 2, 1, nil, nil)
	fragment[6] = 0x20
	if _, err := InspectPacket(fragment); !errors.Is(err, ErrUnsupportedPacket) {
		t.Fatalf("fragment accepted: %v", err)
	}
}

func FuzzInspectPacket(f *testing.F) {
	f.Add(makePacket(netip.MustParseAddrPort("100.64.0.2:50000"), netip.MustParseAddrPort("100.64.0.1:443"), 2, 1, nil, nil))
	f.Fuzz(func(t *testing.T, p []byte) {
		info, err := InspectPacket(p)
		if err != nil {
			return
		}
		translated := translateInbound(p, info, 1, 1280)
		if _, err := InspectPacket(translated); err != nil {
			t.Fatalf("valid translation failed: %v", err)
		}
	})
}
