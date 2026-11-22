//go:build linux

package udp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type observedPacket struct {
	tenant uint64
	source netip.AddrPort
	peer   [32]byte
	relay  bool
	data   []byte
}

func testUDPClient(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func testMux(t *testing.T, cfg Config) *Mux {
	t.Helper()
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func addLoopback(t *testing.T, m *Mux, tenant uint64) netip.AddrPort {
	t.Helper()
	a, err := m.Add(tenant, netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func sendUDP(t *testing.T, c *net.UDPConn, target netip.AddrPort, b []byte) {
	t.Helper()
	if _, err := c.WriteToUDPAddrPort(b, target); err != nil {
		t.Fatal(err)
	}
}

func waitUntil(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for asynchronous UDP operation")
		}
		time.Sleep(time.Millisecond)
	}
}

func nextPacket(t *testing.T, ch <-chan observedPacket) observedPacket {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UDP handler")
		return observedPacket{}
	}
}

func TestMuxDemultiplexesTenantSockets(t *testing.T) {
	const tenants, perTenant = 32, 3
	received := make(chan observedPacket, tenants*perTenant)
	m := testMux(t, Config{Workers: 4, Queue: 256, Handle: func(id uint64, source netip.AddrPort, b []byte) {
		received <- observedPacket{tenant: id, source: source, data: bytes.Clone(b)}
	}})
	initialBuffers := m.Stats().PacketBuffers
	addresses := make([]netip.AddrPort, tenants)
	for i := range addresses {
		addresses[i] = addLoopback(t, m, uint64(i+1))
	}
	client := testUDPClient(t)
	for i, target := range addresses {
		for sequence := range perTenant {
			var payload [16]byte
			binary.BigEndian.PutUint64(payload[:8], uint64(i+1))
			binary.BigEndian.PutUint64(payload[8:], uint64(sequence))
			sendUDP(t, client, target, payload[:])
		}
	}
	seen := make(map[[2]uint64]bool)
	for range tenants * perTenant {
		p := nextPacket(t, received)
		if len(p.data) != 16 || p.source != client.LocalAddr().(*net.UDPAddr).AddrPort() {
			t.Fatalf("bad payload or source: %+v", p)
		}
		id, sequence := binary.BigEndian.Uint64(p.data[:8]), binary.BigEndian.Uint64(p.data[8:])
		if p.tenant != id || id < 1 || id > tenants || sequence >= perTenant || seen[[2]uint64{id, sequence}] {
			t.Fatalf("cross-tenant or duplicate delivery: %+v", p)
		}
		seen[[2]uint64{id, sequence}] = true
	}
	// Outbound datagrams must use the selected tenant's bound source port.
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for i, target := range addresses {
		var payload [8]byte
		binary.BigEndian.PutUint64(payload[:], uint64(i+1))
		if err := m.Send(uint64(i+1), client.LocalAddr().(*net.UDPAddr).AddrPort(), payload[:]); err != nil {
			t.Fatal(err)
		}
		var buffer [16]byte
		n, source, err := client.ReadFromUDPAddrPort(buffer[:])
		if err != nil || source != target || !bytes.Equal(buffer[:n], payload[:]) {
			t.Fatalf("wrong tenant source socket: source=%v want=%v error=%v", source, target, err)
		}
	}
	stats := m.Stats()
	if stats.Sockets != tenants || stats.PacketBuffers != initialBuffers || stats.Workers != 4 || stats.Received != tenants*perTenant || stats.Dropped != 0 {
		t.Fatalf("unexpected mux accounting: %+v", stats)
	}
	if _, err := m.Add(1, netip.MustParseAddrPort("127.0.0.1:0")); err == nil {
		t.Fatal("duplicate tenant accepted")
	}
}

func TestMuxOverloadDropsWithinSharedPacketBudget(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	var calls atomic.Int64
	m := testMux(t, Config{Workers: 1, Queue: 1,
		Handle: func(uint64, netip.AddrPort, []byte) {
			if calls.Add(1) == 1 {
				close(started)
				<-release
			}
		},
		HandleRelay: func(uint64, [32]byte, []byte) { calls.Add(1) },
	})
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	a := addLoopback(t, m, 1)
	client := testUDPClient(t)
	sendUDP(t, client, a, []byte("block worker"))
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not start")
	}
	for range 256 {
		sendUDP(t, client, a, []byte("overload"))
	}
	waitUntil(t, func() bool { return m.Stats().Dropped > 0 && len(m.jobs) == 1 })
	if m.SubmitRelay(1, [32]byte{1}, []byte("same shared queue")) {
		t.Fatal("relay bypassed saturated shared receive queue")
	}
	stats := m.Stats()
	if stats.PacketBuffers != 3 || stats.Workers != 1 || calls.Load() != 1 {
		t.Fatalf("overload expanded the configured packet or worker budget: %+v", stats)
	}
	releaseOnce.Do(func() { close(release) })
	waitUntil(t, func() bool { return calls.Load() >= 2 })
}

func TestMuxDropsOversizedDatagramsWithoutTruncating(t *testing.T) {
	received := make(chan observedPacket, 4)
	m := testMux(t, Config{Workers: 1, Queue: 4, Handle: func(id uint64, source netip.AddrPort, b []byte) {
		received <- observedPacket{tenant: id, source: source, data: bytes.Clone(b)}
	}})
	a := addLoopback(t, m, 1)
	client := testUDPClient(t)
	sendUDP(t, client, a, bytes.Repeat([]byte{0xee}, MaxDatagram+1))
	exact := bytes.Repeat([]byte{0x42}, MaxDatagram)
	sendUDP(t, client, a, exact)
	p := nextPacket(t, received)
	if p.tenant != 1 || !bytes.Equal(p.data, exact) {
		t.Fatal("oversized UDP packet was delivered after silent truncation")
	}
	waitUntil(t, func() bool { return m.Stats().Dropped == 1 })
	if stats := m.Stats(); stats.Received != 2 {
		t.Fatalf("unexpected oversized accounting: %+v", stats)
	}
	if err := m.Send(1, client.LocalAddr().(*net.UDPAddr).AddrPort(), make([]byte, MaxDatagram+1)); err == nil {
		t.Fatal("oversized outbound datagram accepted")
	}
}

func TestMuxRemoveAndFDReuseInvalidateQueuedPackets(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	received := make(chan observedPacket, 8)
	m := testMux(t, Config{Workers: 1, Queue: 8,
		Handle: func(id uint64, source netip.AddrPort, b []byte) {
			if string(b) == "block" {
				close(started)
				<-release
				return
			}
			received <- observedPacket{tenant: id, source: source, data: bytes.Clone(b)}
		},
		HandleRelay: func(id uint64, peer [32]byte, b []byte) {
			received <- observedPacket{tenant: id, peer: peer, relay: true, data: bytes.Clone(b)}
		},
	})
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	client := testUDPClient(t)
	a := addLoopback(t, m, 7)
	m.mu.RLock()
	oldFD, oldGeneration := m.byTenant[7].fd, m.byTenant[7].generation
	m.mu.RUnlock()
	sendUDP(t, client, a, []byte("block"))
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not start")
	}
	sendUDP(t, client, a, []byte("stale UDP"))
	if !m.SubmitRelay(7, [32]byte{1}, []byte("stale relay")) {
		t.Fatal("could not queue relay fixture")
	}
	waitUntil(t, func() bool { return len(m.jobs) == 2 })
	m.Remove(7)
	if m.SubmitRelay(7, [32]byte{1}, []byte("removed")) {
		t.Fatal("relay accepted for a removed endpoint")
	}
	newAddress, err := m.Add(7, a)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.RLock()
	newFD, newGeneration := m.byTenant[7].fd, m.byTenant[7].generation
	m.mu.RUnlock()
	if newFD != oldFD || newGeneration == oldGeneration || newAddress != a {
		t.Fatalf("fixture did not reuse the closed descriptor with a new generation: old=(%d,%d) new=(%d,%d)", oldFD, oldGeneration, newFD, newGeneration)
	}
	sendUDP(t, client, newAddress, []byte("fresh UDP"))
	if !m.SubmitRelay(7, [32]byte{2}, []byte("fresh relay")) {
		t.Fatal("could not queue replacement relay fixture")
	}
	releaseOnce.Do(func() { close(release) })
	seen := make(map[string]bool)
	for range 2 {
		p := nextPacket(t, received)
		if p.tenant != 7 || (string(p.data) != "fresh UDP" && string(p.data) != "fresh relay") {
			t.Fatalf("removed endpoint packet reached replacement: %+v", p)
		}
		if p.relay && p.peer != ([32]byte{2}) {
			t.Fatal("replacement relay lost peer identity")
		}
		seen[string(p.data)] = true
	}
	if len(seen) != 2 {
		t.Fatal("replacement UDP and relay were not both delivered")
	}
	waitUntil(t, func() bool { return m.Stats().Dropped == 2 })
}

func TestMuxCloseRejectsFurtherWorkAndReleasesDescriptors(t *testing.T) {
	var calls atomic.Int64
	m := testMux(t, Config{Workers: 2, Queue: 8,
		Handle:      func(uint64, netip.AddrPort, []byte) { calls.Add(1) },
		HandleRelay: func(uint64, [32]byte, []byte) { calls.Add(1) },
	})
	a := addLoopback(t, m, 1)
	if m.SubmitRelay(999, [32]byte{1}, []byte("unknown")) {
		t.Fatal("relay accepted for an unknown tenant")
	}
	m.mu.RLock()
	fd := m.byTenant[1].fd
	m.mu.RUnlock()
	var submitters sync.WaitGroup
	for range 4 {
		submitters.Go(func() {
			for range 100 {
				m.SubmitRelay(1, [32]byte{1}, []byte("racing close"))
			}
		})
	}
	closed := make(chan struct{})
	go func() { m.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not terminate mux workers")
	}
	submitters.Wait()
	count := calls.Load()
	for range 100 {
		if m.SubmitRelay(1, [32]byte{1}, []byte("after close")) {
			t.Fatal("SubmitRelay accepted a packet after Close returned")
		}
	}
	if calls.Load() != count || m.Stats().Sockets != 0 {
		t.Fatal("closed mux retained sockets or delivered new work")
	}
	if _, err := m.Add(2, netip.MustParseAddrPort("127.0.0.1:0")); err == nil {
		t.Fatal("Add accepted after Close")
	}
	if err := m.Send(1, a, []byte("after close")); err == nil {
		t.Fatal("Send accepted after Close")
	}
	for _, descriptor := range []int{fd, m.epoll} {
		if _, err := unix.FcntlInt(uintptr(descriptor), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatalf("descriptor %d still open: %v", descriptor, err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
