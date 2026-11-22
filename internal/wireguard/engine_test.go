package wireguard

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	wgconn "github.com/tailscale/wireguard-go/conn"
	wgdevice "github.com/tailscale/wireguard-go/device"
	wgtun "github.com/tailscale/wireguard-go/tun"
	"golang.org/x/crypto/chacha20poly1305"
)

func keyPair(t testing.TB) (private, public [32]byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	copy(private[:], k.Bytes())
	copy(public[:], k.PublicKey().Bytes())
	return
}

type testInitiator struct {
	private     [32]byte
	public      [32]byte
	remote      [32]byte
	psk         [32]byte
	ephemeral   *ecdh.PrivateKey
	chain       [32]byte
	hash        [32]byte
	index       uint32
	remoteIndex uint32
	sendKey     [32]byte
	receiveKey  [32]byte
}

// This small deterministic harness is used for adverse protocol-state tests.
// TestInteropReferenceWireGuard below additionally exercises the independent
// upstream implementation over real UDP with its unmodified device/queues.
func (c *testInitiator) initiation(t testing.TB, stamp uint64) []byte {
	t.Helper()
	priv, err := ecdh.X25519().NewPrivateKey(c.private[:])
	if err != nil {
		t.Fatal(err)
	}
	c.ephemeral, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := ecdh.X25519().NewPublicKey(c.remote[:])
	if err != nil {
		t.Fatal(err)
	}
	c.chain = initialChainKey
	c.hash = mixHash(initialHash, c.remote[:])
	p := make([]byte, 148)
	binary.LittleEndian.PutUint32(p[:4], 1)
	binary.LittleEndian.PutUint32(p[4:8], c.index)
	copy(p[8:40], c.ephemeral.PublicKey().Bytes())
	c.chain, _, _ = kdf(c.chain, p[8:40])
	c.hash = mixHash(c.hash, p[8:40])
	dh, err := c.ephemeral.ECDH(remote)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	c.chain, key, _ = kdf(c.chain, dh)
	aead, _ := chacha20poly1305.New(key[:])
	aead.Seal(p[40:40], zeroNonce[:], c.public[:], c.hash[:])
	c.hash = mixHash(c.hash, p[40:88])
	dh, err = priv.ECDH(remote)
	if err != nil {
		t.Fatal(err)
	}
	c.chain, key, _ = kdf(c.chain, dh)
	var ts [12]byte
	binary.BigEndian.PutUint64(ts[:8], 0x400000000000000a+stamp)
	aead, _ = chacha20poly1305.New(key[:])
	aead.Seal(p[88:88], zeroNonce[:], ts[:], c.hash[:])
	c.hash = mixHash(c.hash, p[88:116])
	m := calculateMAC1(p[:116], macKey(c.remote))
	copy(p[116:132], m[:])
	return p
}

func (c *testInitiator) consume(t testing.TB, p []byte) {
	t.Helper()
	if len(p) != 92 || binary.LittleEndian.Uint32(p[:4]) != 2 || binary.LittleEndian.Uint32(p[8:12]) != c.index {
		t.Fatal("bad handshake response")
	}
	if !checkMAC1(p[:60], p[60:76], macKey(c.public)) {
		t.Fatal("bad response MAC1")
	}
	remote, err := ecdh.X25519().NewPublicKey(p[12:44])
	if err != nil {
		t.Fatal(err)
	}
	c.hash = mixHash(c.hash, p[12:44])
	c.chain, _, _ = kdf(c.chain, p[12:44])
	dh, err := c.ephemeral.ECDH(remote)
	if err != nil {
		t.Fatal(err)
	}
	c.chain, _, _ = kdf(c.chain, dh)
	priv, _ := ecdh.X25519().NewPrivateKey(c.private[:])
	dh, err = priv.ECDH(remote)
	if err != nil {
		t.Fatal(err)
	}
	c.chain, _, _ = kdf(c.chain, dh)
	var tau, key [32]byte
	c.chain, tau, key = kdf(c.chain, c.psk[:])
	c.hash = mixHash(c.hash, tau[:])
	if _, err := open(key, p[44:60], c.hash); err != nil {
		t.Fatal(err)
	}
	c.sendKey, c.receiveKey, _ = kdf(c.chain, nil)
	c.remoteIndex = binary.LittleEndian.Uint32(p[4:8])
}

func (c *testInitiator) packet(counter uint64, plain []byte) []byte {
	p := make([]byte, 16)
	binary.LittleEndian.PutUint32(p[:4], 4)
	binary.LittleEndian.PutUint32(p[4:8], c.remoteIndex)
	binary.LittleEndian.PutUint64(p[8:16], counter)
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	aead, _ := chacha20poly1305.New(c.sendKey[:])
	return aead.Seal(p, nonce[:], plain, nil)
}

func fixture(t testing.TB, config Config) (*Engine, *testInitiator, time.Time) {
	t.Helper()
	e, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	if err := e.AddIdentity(1, serverPrivate); err != nil {
		t.Fatal(err)
	}
	if err := e.ReplacePeers(1, []Peer{{PublicKey: clientPublic, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}}}); err != nil {
		t.Fatal(err)
	}
	return e, &testInitiator{private: clientPrivate, public: clientPublic, remote: serverPublic, index: 42}, time.Now()
}

func establish(t testing.TB, e *Engine, c *testInitiator, now time.Time, stamp uint64) Result {
	t.Helper()
	r, err := e.Handle(1, c.initiation(t, stamp), now)
	if err != nil {
		t.Fatal(err)
	}
	c.consume(t, r.Reply)
	if _, err = e.Encrypt(r.SessionID, nil, now); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("before key confirmation: %v", err)
	}
	confirmed, err := e.Handle(1, c.packet(0, nil), now)
	if err != nil {
		t.Fatal(err)
	}
	return confirmed
}

func ipPacket(src, dst string, payload []byte) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	p[8] = 64
	p[9] = 17
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	copy(p[20:], payload)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	return p
}

func TestHandshakeAndTransportChecks(t *testing.T) {
	e, c, now := fixture(t, Config{})
	initial := c.initiation(t, 1)
	bad := append([]byte(nil), initial...)
	bad[116] ^= 1
	if _, err := e.Handle(1, bad, now); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("MAC: %v", err)
	}
	if e.Stats().Sessions != 0 {
		t.Fatal("invalid MAC allocated session")
	}
	r, err := e.Handle(1, initial, now)
	if err != nil {
		t.Fatal(err)
	}
	c.consume(t, r.Reply)
	if _, err := e.Handle(1, initial, now.Add(time.Second)); !errors.Is(err, ErrReplay) {
		t.Fatalf("handshake replay: %v", err)
	}
	if _, err := e.Encrypt(r.SessionID, nil, now); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("unconfirmed: %v", err)
	}
	plain := ipPacket("100.64.0.2", "100.64.0.1", []byte("test"))
	packet := c.packet(5, plain)
	corrupt := append([]byte(nil), packet...)
	corrupt[len(corrupt)-1] ^= 1
	if _, err := e.Handle(1, corrupt, now); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("AEAD: %v", err)
	}
	got, err := e.Handle(1, packet, now)
	if err != nil || !bytes.Equal(got.Plaintext, plain) {
		t.Fatalf("valid following corrupt: %x %v", got.Plaintext, err)
	}
	if _, err := e.Handle(1, packet, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
	if _, err := e.Handle(2, c.packet(6, plain), now); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("tenant crossing: %v", err)
	}
	spoof := ipPacket("100.64.0.99", "100.64.0.1", []byte("bad"))
	if _, err := e.Handle(1, c.packet(6, spoof), now); !errors.Is(err, ErrSourceIP) {
		t.Fatalf("source validation: %v", err)
	}
	reply, err := e.Encrypt(r.SessionID, plain, now)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [12]byte
	copy(nonce[4:], reply[8:16])
	aead, _ := chacha20poly1305.New(c.receiveKey[:])
	decoded, err := aead.Open(nil, nonce[:], reply[16:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded[:len(plain)], plain) || len(decoded)%16 != 0 {
		t.Fatal("encrypted reply or padding mismatch")
	}
	for _, b := range decoded[len(plain):] {
		if b != 0 {
			t.Fatal("nonzero padding")
		}
	}
	if _, err := e.Handle(1, c.packet(7, plain), now.Add(RejectAfterTime)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expiry: %v", err)
	}
	e.Expire(now.Add(RejectAfterTime))
	if e.Stats().Sessions != 0 {
		t.Fatal("expiry retained session")
	}
}

func TestRekeyPreservesCurrentUntilConfirmation(t *testing.T) {
	e, c, now := fixture(t, Config{})
	first := establish(t, e, c, now, 1)
	old := *c
	next, err := e.Handle(1, c.initiation(t, 2), now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	c.consume(t, next.Reply)
	if e.Stats().Sessions != 2 {
		t.Fatal("expected current and pending")
	}
	if _, err := e.Encrypt(first.SessionID, nil, now.Add(time.Second)); err != nil {
		t.Fatal("old current must remain usable", err)
	}
	if _, err := e.Handle(1, c.packet(0, nil), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Handle(1, old.packet(1, nil), now.Add(time.Second)); err != nil {
		t.Fatal("previous receive key must remain usable", err)
	}
	third, err := e.Handle(1, c.initiation(t, 3), now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	c.consume(t, third.Reply)
	if _, err := e.Handle(1, old.packet(2, nil), now.Add(2*time.Second)); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("retired previous: %v", err)
	}
	if err := e.ReplacePeers(1, nil); err != nil {
		t.Fatal(err)
	}
	if e.Stats().Sessions != 0 || e.Stats().Peers != 0 {
		t.Fatal("peer revocation retained session")
	}
	if _, err := e.Handle(1, c.packet(0, nil), now.Add(2*time.Second)); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("revocation: %v", err)
	}
}

func TestDelayedPreviousPacketKeepsCurrentOutboundHandle(t *testing.T) {
	e, c, now := fixture(t, Config{})
	first := establish(t, e, c, now, 1)
	old := *c
	response, err := e.Handle(1, c.initiation(t, 2), now.Add(120*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	c.consume(t, response.Reply)
	current, err := e.Handle(1, c.packet(0, nil), now.Add(120*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if current.SessionID == first.SessionID {
		t.Fatal("rekey did not install a new session")
	}
	delayed, err := e.Handle(1, old.packet(1, nil), now.Add(179*time.Second))
	if err != nil {
		t.Fatal("previous key should still authenticate", err)
	}
	if delayed.SessionID != current.SessionID || delayed.PeerPublicKey != c.public {
		t.Fatal("delayed previous-key packet rolled back the outbound route handle")
	}
	e.Expire(now.Add(180 * time.Second))
	if _, err := e.Encrypt(first.SessionID, nil, now.Add(181*time.Second)); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("old receive index must expire: %v", err)
	}
	packet, err := e.Encrypt(delayed.SessionID, nil, now.Add(181*time.Second))
	if err != nil {
		t.Fatal("current handle stopped working after previous key expired", err)
	}
	var nonce [12]byte
	copy(nonce[4:], packet[8:16])
	aead, _ := chacha20poly1305.New(c.receiveKey[:])
	plain, err := aead.Open(nil, nonce[:], packet[16:], nil)
	if err != nil || len(plain) != 0 {
		t.Fatal("response did not use the current transport key", err)
	}
}

func TestSessionLimitsAndHandshakeRate(t *testing.T) {
	e, c, now := fixture(t, Config{MaxSessions: 1})
	establish(t, e, c, now, 1)
	if _, err := e.Handle(1, c.initiation(t, 2), now.Add(time.Second)); !errors.Is(err, ErrSessionLimit) {
		t.Fatalf("limit: %v", err)
	}
	if e.Stats().Sessions != 1 {
		t.Fatal("bound exceeded")
	}
	e, c, now = fixture(t, Config{HandshakeBurst: 1, HandshakesPerSecond: 1})
	if _, err := e.Handle(1, c.initiation(t, 1), now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Handle(1, c.initiation(t, 2), now.Add(100*time.Millisecond)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate: %v", err)
	}
	if _, err := e.Handle(1, c.initiation(t, 3), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
}

func TestPresharedKey(t *testing.T) {
	e, c, now := fixture(t, Config{})
	c.psk[0] = 91
	if err := e.ReplacePeers(1, []Peer{{PublicKey: c.public, PresharedKey: c.psk, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}}}); err != nil {
		t.Fatal(err)
	}
	establish(t, e, c, now, 1)
	if e.Stats().Sessions != 1 {
		t.Fatal("missing PSK session")
	}
}

func TestConcurrentTrafficAndPolicyRefresh(t *testing.T) {
	e, c, now := fixture(t, Config{})
	r := establish(t, e, c, now, 1)
	plain := ipPacket("100.64.0.2", "100.64.0.1", []byte("concurrent"))
	packets := make([][]byte, 128)
	for n := range packets {
		packets[n] = c.packet(uint64(n+1), plain)
	}
	errs := make(chan error, 256)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for n := worker; n < len(packets); n += 8 {
				if _, err := e.Handle(1, packets[n], now); err != nil {
					errs <- err
				}
				if _, err := e.Encrypt(r.SessionID, plain, now); err != nil {
					errs <- err
				}
			}
		}(worker)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := 0; n < 25; n++ {
			if err := e.ReplacePeers(1, []Peer{{PublicKey: c.public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}}}); err != nil {
				errs <- err
			}
			e.Expire(now)
			e.Stats()
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	for _, n := range []uint64{0, 2, 1, 8191, 8192, 16380} {
		if !w.wouldAccept(n) {
			t.Fatalf("unexpected reject %d", n)
		}
		w.accept(n)
		if w.wouldAccept(n) {
			t.Fatalf("reaccepted %d", n)
		}
	}
	if w.wouldAccept(8192 - 1) {
		t.Fatal("accepted outside window")
	}
	if !w.wouldAccept(16379) {
		t.Fatal("rejected unused recent counter")
	}
	w.accept(16379)
	if w.wouldAccept(16379) {
		t.Fatal("reaccepted reordered counter")
	}
}

func TestNoIdleSessionsOrWorkers(t *testing.T) {
	e, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 1000; i++ {
		private, _ := keyPair(t)
		if err := e.AddIdentity(uint64(i), private); err != nil {
			t.Fatal(err)
		}
	}
	s := e.Stats()
	if s.Identities != 1000 || s.Sessions != 0 {
		t.Fatalf("unexpected idle state: %+v", s)
	}
}

func FuzzHandle(f *testing.F) {
	e, c, now := fixture(f, Config{})
	f.Add([]byte{})
	f.Add([]byte{4, 0, 0, 0})
	f.Add(c.initiation(f, 1))
	f.Add(make([]byte, 148))
	f.Fuzz(func(t *testing.T, p []byte) { _, _ = e.Handle(1, p, now) })
}

type fakeTUN struct {
	input     chan []byte
	output    chan []byte
	done      chan struct{}
	events    chan wgtun.Event
	closeOnce sync.Once
}

// plainUDPBind changes only the reference endpoint's OS socket adapter. The
// default WireGuard bind enables privileged/platform-specific options that are
// unavailable in some test sandboxes. Handshake, queues, AEAD, replay handling,
// and TUN processing still come from the unmodified upstream device.
type plainUDPBind struct {
	mu   sync.Mutex
	conn *net.UDPConn
}

type plainEndpoint struct{ addr netip.AddrPort }

func (p *plainEndpoint) ClearSrc()           {}
func (p *plainEndpoint) SrcToString() string { return "" }
func (p *plainEndpoint) DstToString() string { return p.addr.String() }
func (p *plainEndpoint) DstToBytes() []byte  { b, _ := p.addr.MarshalBinary(); return b }
func (p *plainEndpoint) DstIP() netip.Addr   { return p.addr.Addr() }
func (p *plainEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (b *plainUDPBind) BatchSize() int       { return 1 }
func (b *plainUDPBind) SetMark(uint32) error { return nil }
func (b *plainUDPBind) ParseEndpoint(s string) (wgconn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &plainEndpoint{addr: a}, nil
}
func (b *plainUDPBind) Open(port uint16) ([]wgconn.ReceiveFunc, uint16, error) {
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
		packets[0] = wgconn.ReceivedPacket{Offset: 0, Size: n, Endpoint: &plainEndpoint{addr: a}}
		return 1, nil
	}
	return []wgconn.ReceiveFunc{recv}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}
func (b *plainUDPBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	err := b.conn.Close()
	b.conn = nil
	return err
}
func (b *plainUDPBind) Send(bufs [][]byte, endpoint wgconn.Endpoint, offset int) error {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	a := endpoint.(*plainEndpoint).addr
	for _, p := range bufs {
		if _, err := c.WriteToUDPAddrPort(p[offset:], a); err != nil {
			return err
		}
	}
	return nil
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{input: make(chan []byte, 4), output: make(chan []byte, 4), done: make(chan struct{}), events: make(chan wgtun.Event)}
}
func (t *fakeTUN) File() *os.File             { return nil }
func (t *fakeTUN) MTU() (int, error)          { return 1280, nil }
func (t *fakeTUN) Name() (string, error)      { return "tailgate-interop", nil }
func (t *fakeTUN) Events() <-chan wgtun.Event { return t.events }
func (t *fakeTUN) BatchSize() int             { return 1 }
func (t *fakeTUN) Close() error {
	t.closeOnce.Do(func() { close(t.done); close(t.events) })
	return nil
}
func (t *fakeTUN) Read(slab []byte, packets []wgtun.ReadPacket) (int, error) {
	select {
	case <-t.done:
		return 0, io.EOF
	case p := <-t.input:
		if len(packets) == 0 || len(slab) < len(p)+2*wgtun.ReadPacketSpacing {
			return 0, io.ErrShortBuffer
		}
		copy(slab[wgtun.ReadPacketSpacing:], p)
		packets[0] = wgtun.ReadPacket{Offset: wgtun.ReadPacketSpacing, Size: len(p)}
		return 1, nil
	}
}
func (t *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		p := append([]byte(nil), b[offset:]...)
		select {
		case t.output <- p:
		case <-t.done:
			return i, io.EOF
		}
	}
	return len(bufs), nil
}

func TestInteropReferenceWireGuard(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	e, c, _ := fixture(t, Config{})
	tun := newFakeTUN()
	d := wgdevice.NewDevice(tun, &plainUDPBind{}, wgdevice.NewLogger(wgdevice.LogLevelError, "interop: "))
	defer d.Close()
	config := fmt.Sprintf("private_key=%x\nreplace_peers=true\npublic_key=%x\nendpoint=%s\nallowed_ip=100.64.0.1/32\n", c.private, c.remote, server.LocalAddr())
	if err := d.IpcSet(config); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	plain := ipPacket("100.64.0.2", "100.64.0.1", []byte("reference-wireguard-client"))
	tun.input <- plain
	server.SetReadDeadline(time.Now().Add(8 * time.Second))
	var result Result
	var endpoint *net.UDPAddr
	var encrypted []byte
	for {
		buf := make([]byte, 65535)
		n, addr, err := server.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		result, err = e.Handle(1, buf[:n], time.Now())
		if err != nil {
			t.Fatalf("reference packet type %d: %v", buf[0], err)
		}
		if len(result.Reply) > 0 {
			if _, err = server.WriteToUDP(result.Reply, addr); err != nil {
				t.Fatal(err)
			}
		}
		if len(result.Plaintext) > 0 {
			endpoint = addr
			encrypted = append([]byte(nil), buf[:n]...)
			break
		}
	}
	if !bytes.Equal(result.Plaintext, plain) {
		t.Fatalf("received %x want %x", result.Plaintext, plain)
	}
	responsePlain := ipPacket("100.64.0.1", "100.64.0.2", []byte("tailgate-responder"))
	response, err := e.Encrypt(result.SessionID, responsePlain, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.WriteToUDP(response, endpoint); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-tun.output:
		if !bytes.Equal(got, responsePlain) {
			t.Fatalf("upstream received %x want %x", got, responsePlain)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("reference client did not decrypt response")
	}
	if _, err := e.Handle(1, encrypted, time.Now()); !errors.Is(err, ErrReplay) {
		t.Fatalf("upstream replay accepted: %v", err)
	}
	if s := e.Stats(); s.Handshakes != 1 || s.Sessions != 1 {
		t.Fatalf("unexpected session accounting %+v", s)
	}
}

func BenchmarkIdleIdentity(b *testing.B) {
	private, _ := keyPair(b)
	e, _ := New(Config{})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := e.AddIdentity(uint64(i+1), private); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTransportDecrypt(b *testing.B) {
	e, c, now := fixture(b, Config{})
	establish(b, e, c, now, 1)
	plain := ipPacket("100.64.0.2", "100.64.0.1", make([]byte, 1024))
	// Pre-encrypt a bounded packet batch, then reset replay state between batches
	// so this benchmark measures responder decryption, not fixture encryption.
	packets := make([][]byte, 256)
	for n := range packets {
		packets[n] = c.packet(uint64(n+1), plain)
	}
	s := e.sessions[c.remoteIndex]
	b.SetBytes(int64(len(plain)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%len(packets) == 0 {
			s.replay = replayWindow{}
		}
		if _, err := e.Handle(1, packets[i%len(packets)], now); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTransportEncrypt(b *testing.B) {
	e, c, now := fixture(b, Config{})
	r := establish(b, e, c, now, 1)
	plain := ipPacket("100.64.0.1", "100.64.0.2", make([]byte, 1024))
	b.SetBytes(int64(len(plain)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.Encrypt(r.SessionID, plain, now); err != nil {
			b.Fatal(err)
		}
	}
}
