// Package wireguard implements a bounded, packet-oriented WireGuard responder.
// It deliberately owns no sockets, goroutines, queues, packet pools, or TCP/IP
// stacks. The caller supplies packet scheduling and periodically calls Expire.
//
// This is an experimental protocol implementation, not an audited replacement
// for WireGuard. It supports inbound-initiated sessions only; see README.md.
package wireguard

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	InitiationSize             = 148
	ResponseSize               = 92
	TransportHeaderSize        = 16
	TransportOverhead          = 32
	RejectAfterTime            = 180 * time.Second
	RejectAfterMessages uint64 = ^uint64(0) - (1 << 13)
	HandshakeInterval          = 20 * time.Millisecond
)

var (
	ErrMalformed       = errors.New("wireguard: malformed packet")
	ErrUnknownIdentity = errors.New("wireguard: unknown identity")
	ErrUnknownPeer     = errors.New("wireguard: unknown peer")
	ErrUnknownSession  = errors.New("wireguard: unknown session")
	ErrInvalidMAC      = errors.New("wireguard: invalid MAC1")
	ErrAuthentication  = errors.New("wireguard: authentication failed")
	ErrReplay          = errors.New("wireguard: replayed packet")
	ErrRateLimited     = errors.New("wireguard: handshake rate limit")
	ErrSessionLimit    = errors.New("wireguard: session limit")
	ErrExpired         = errors.New("wireguard: expired session")
	ErrUnconfirmed     = errors.New("wireguard: responder session is unconfirmed")
	ErrSourceIP        = errors.New("wireguard: source address not allowed for peer")
)

type Config struct {
	// MaxSessions is a process-wide hard bound, including unconfirmed sessions.
	// Zero defaults to 65536. Each session retains an 8192-bit replay window.
	MaxSessions int
	// A shared token bucket limits expensive incoming handshake processing.
	// Zero values default to 1000 handshakes/second and a burst of 1000.
	HandshakesPerSecond int
	HandshakeBurst      int
	// MaxPacketSize includes the WireGuard transport header and authentication
	// tag. Zero defaults to 65535. Values must be between 148 and 65535.
	MaxPacketSize int
}

type Peer struct {
	PublicKey    [32]byte
	PresharedKey [32]byte
	AllowedIPs   []netip.Prefix
}

type Result struct {
	// Reply is a handshake response. It must return through the same transport
	// path from which this authenticated initiation was received.
	Reply []byte
	// Plaintext contains an authenticated IP packet without WireGuard padding.
	// An authenticated empty keepalive has nil Plaintext and a nonzero SessionID.
	Plaintext     []byte
	PeerPublicKey [32]byte
	// SessionID is the newest confirmed outbound handle after a transport
	// packet, even when that packet arrived using a retained previous key.
	// A handshake response instead returns its unconfirmed pending handle.
	SessionID  uint32
	IdentityID uint64
}

type Stats struct {
	Identities       int
	Peers            int
	Sessions         int
	Handshakes       uint64
	TransportPackets uint64
	RejectedPackets  uint64
}

type Engine struct {
	mu               sync.RWMutex
	identities       map[uint64]*identity
	sessions         map[uint32]*session
	config           Config
	bucketMu         sync.Mutex
	tokens           float64
	tokenTime        time.Time
	handshakes       atomic.Uint64
	transportPackets atomic.Uint64
	rejectedPackets  atomic.Uint64
}

type identity struct {
	mu      sync.RWMutex
	id      uint64
	private *ecdh.PrivateKey
	public  [32]byte
	macKey  [32]byte
	peers   map[[32]byte]*peerState
	removed bool
}

type peerState struct {
	mu             sync.Mutex
	identityID     uint64
	public         [32]byte
	psk            [32]byte
	staticShared   [32]byte
	allowedIPs     []netip.Prefix
	lastTimestamp  [12]byte
	lastInitiation time.Time
	removed        bool
	current        *session
	previous       *session
	pending        *session
}

type session struct {
	peer        *peerState
	localIndex  uint32
	remoteIndex uint32
	created     time.Time
	send        cipher.AEAD
	receive     cipher.AEAD
	sendCounter uint64
	replay      replayWindow
	confirmed   bool
	closed      bool
}

// New does not allocate any per-identity transport state or start background work.
func New(config Config) (*Engine, error) {
	if config.MaxSessions == 0 {
		config.MaxSessions = 65536
	}
	if config.HandshakesPerSecond == 0 {
		config.HandshakesPerSecond = 1000
	}
	if config.HandshakeBurst == 0 {
		config.HandshakeBurst = 1000
	}
	if config.MaxPacketSize == 0 {
		config.MaxPacketSize = 65535
	}
	if config.MaxSessions < 1 || config.HandshakesPerSecond < 1 || config.HandshakeBurst < 1 || config.MaxPacketSize < InitiationSize || config.MaxPacketSize > 65535 {
		return nil, errors.New("wireguard: invalid engine limits")
	}
	return &Engine{config: config, identities: make(map[uint64]*identity), sessions: make(map[uint32]*session), tokens: float64(config.HandshakeBurst)}, nil
}

func (e *Engine) AddIdentity(id uint64, private [32]byte) error {
	if private == [32]byte{} {
		return errors.New("wireguard: zero private key")
	}
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return err
	}
	i := &identity{id: id, private: key}
	copy(i.public[:], key.PublicKey().Bytes())
	i.macKey = macKey(i.public)
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.identities[id]; exists {
		return errors.New("wireguard: identity already exists")
	}
	e.identities[id] = i
	return nil
}

// ReplacePeers atomically replaces the configured peer set of one identity.
// Callers must authorize routes and avoid conflicting AllowedIPs. Payloads are
// checked against the authenticated peer's prefixes; this engine is not a router.
// Unchanged peer keys retain replay and session state. Removed peers or changed
// preshared keys lose all sessions immediately.
func (e *Engine) ReplacePeers(id uint64, peers []Peer) error {
	e.mu.RLock()
	i := e.identities[id]
	e.mu.RUnlock()
	if i == nil {
		return ErrUnknownIdentity
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.removed {
		return ErrUnknownIdentity
	}
	// Validate everything before making a partial authorization change.
	seen := make(map[[32]byte]bool, len(peers))
	for _, p := range peers {
		if seen[p.PublicKey] {
			return errors.New("wireguard: duplicate peer")
		}
		seen[p.PublicKey] = true
		if p.PublicKey == i.public {
			return errors.New("wireguard: peer is local identity")
		}
		// Existing public keys have already passed low-order point validation.
		// Avoid repeating a scalar multiplication for every unchanged peer on
		// frequent control-plane refreshes.
		if i.peers[p.PublicKey] == nil {
			pub, err := ecdh.X25519().NewPublicKey(p.PublicKey[:])
			if err != nil {
				return err
			}
			if _, err := i.private.ECDH(pub); err != nil {
				return errors.New("wireguard: invalid peer public key")
			}
		}
		for _, prefix := range p.AllowedIPs {
			if !prefix.IsValid() || prefix.Addr().Is4In6() {
				return errors.New("wireguard: invalid allowed prefix")
			}
		}
	}
	next := make(map[[32]byte]*peerState, len(peers))
	for _, p := range peers {
		ps := i.peers[p.PublicKey]
		if ps != nil && ps.psk != p.PresharedKey {
			ps.mu.Lock()
			e.retirePeerLocked(ps)
			ps.mu.Unlock()
			ps = nil
		}
		if ps == nil {
			pub, _ := ecdh.X25519().NewPublicKey(p.PublicKey[:])
			shared, _ := i.private.ECDH(pub)
			ps = &peerState{identityID: id, public: p.PublicKey, psk: p.PresharedKey}
			copy(ps.staticShared[:], shared)
			clear(shared)
		}
		ps.mu.Lock()
		ps.allowedIPs = append([]netip.Prefix(nil), p.AllowedIPs...)
		ps.mu.Unlock()
		next[p.PublicKey] = ps
	}
	for key, ps := range i.peers {
		if next[key] != ps {
			ps.mu.Lock()
			e.retirePeerLocked(ps)
			ps.mu.Unlock()
		}
	}
	i.peers = next
	return nil
}

func (e *Engine) RemoveIdentity(id uint64) {
	e.mu.Lock()
	i := e.identities[id]
	delete(e.identities, id)
	e.mu.Unlock()
	if i == nil {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.removed = true
	for _, p := range i.peers {
		p.mu.Lock()
		e.retirePeerLocked(p)
		p.mu.Unlock()
	}
	i.peers = nil
}

// Handle consumes one complete UDP/DERP payload. Returned slices are owned by the
// caller and do not alias packet. A transport packet cannot cross identityIDs,
// even if its receiver index exists elsewhere in the same engine.
func (e *Engine) Handle(identityID uint64, packet []byte, now time.Time) (result Result, err error) {
	defer func() {
		if err != nil {
			e.rejectedPackets.Add(1)
		}
	}()
	if len(packet) < 4 || len(packet) > e.config.MaxPacketSize {
		return Result{}, ErrMalformed
	}
	switch binary.LittleEndian.Uint32(packet[:4]) {
	case 1:
		return e.initiation(identityID, packet, now)
	case 4:
		return e.transport(identityID, packet, now)
	default:
		return Result{}, ErrMalformed
	}
}

func (e *Engine) initiation(identityID uint64, packet []byte, now time.Time) (Result, error) {
	if len(packet) != InitiationSize {
		return Result{}, ErrMalformed
	}
	e.mu.RLock()
	i := e.identities[identityID]
	e.mu.RUnlock()
	if i == nil {
		return Result{}, ErrUnknownIdentity
	}
	// MAC1 is inexpensive and checked before DH, peer lookup, or session allocation.
	if !checkMAC1(packet[:116], packet[116:132], i.macKey) {
		return Result{}, ErrInvalidMAC
	}
	if !e.allowHandshake(now) {
		return Result{}, ErrRateLimited
	}
	ck := initialChainKey
	h := mixHash(initialHash, i.public[:])
	h = mixHash(h, packet[8:40])
	ck, _, _ = kdf(ck, packet[8:40])
	remoteEphemeral, err := ecdh.X25519().NewPublicKey(packet[8:40])
	if err != nil {
		return Result{}, ErrAuthentication
	}
	dh, err := i.private.ECDH(remoteEphemeral)
	if err != nil {
		return Result{}, ErrAuthentication
	}
	ck, key, _ := kdf(ck, dh)
	clear(dh)
	static, err := open(key, packet[40:88], h)
	clear(key[:])
	if err != nil || len(static) != 32 {
		return Result{}, ErrAuthentication
	}
	var peerKey [32]byte
	copy(peerKey[:], static)
	clear(static)
	h = mixHash(h, packet[40:88])
	i.mu.RLock()
	ps := i.peers[peerKey]
	removed := i.removed
	i.mu.RUnlock()
	if ps == nil || removed {
		return Result{}, ErrUnknownPeer
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.removed {
		return Result{}, ErrUnknownPeer
	}
	ck, key, _ = kdf(ck, ps.staticShared[:])
	timestamp, err := open(key, packet[88:116], h)
	clear(key[:])
	if err != nil || len(timestamp) != 12 {
		return Result{}, ErrAuthentication
	}
	if bytes.Compare(timestamp, ps.lastTimestamp[:]) <= 0 {
		return Result{}, ErrReplay
	}
	if !ps.lastInitiation.IsZero() && now.Sub(ps.lastInitiation) < HandshakeInterval {
		return Result{}, ErrRateLimited
	}
	h = mixHash(h, packet[88:116])
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Result{}, err
	}
	response := make([]byte, ResponseSize)
	binary.LittleEndian.PutUint32(response[:4], 2)
	binary.LittleEndian.PutUint32(response[8:12], binary.LittleEndian.Uint32(packet[4:8]))
	copy(response[12:44], ephemeral.PublicKey().Bytes())
	h = mixHash(h, response[12:44])
	ck, _, _ = kdf(ck, response[12:44])
	dh, err = ephemeral.ECDH(remoteEphemeral)
	if err != nil {
		return Result{}, ErrAuthentication
	}
	ck, _, _ = kdf(ck, dh)
	clear(dh)
	remoteStatic, _ := ecdh.X25519().NewPublicKey(peerKey[:])
	dh, err = ephemeral.ECDH(remoteStatic)
	if err != nil {
		return Result{}, ErrAuthentication
	}
	ck, _, _ = kdf(ck, dh)
	clear(dh)
	ck, tau, key := kdf(ck, ps.psk[:])
	h = mixHash(h, tau[:])
	clear(tau[:])
	aead, _ := chacha20poly1305.New(key[:])
	clear(key[:])
	aead.Seal(response[44:44], zeroNonce[:], nil, h[:])
	recvKey, sendKey, _ := kdf(ck, nil)
	clear(ck[:])
	clear(h[:])
	send, _ := chacha20poly1305.New(sendKey[:])
	receive, _ := chacha20poly1305.New(recvKey[:])
	clear(sendKey[:])
	clear(recvKey[:])
	// A newer initiation supersedes the old pending session and retired previous
	// session, but the confirmed current key remains usable until confirmation.
	e.retireSessionLocked(ps.pending)
	ps.pending = nil
	e.retireSessionLocked(ps.previous)
	ps.previous = nil
	s := &session{peer: ps, remoteIndex: binary.LittleEndian.Uint32(packet[4:8]), created: now, send: send, receive: receive}
	if err := e.insertSession(s); err != nil {
		return Result{}, err
	}
	ps.pending = s
	copy(ps.lastTimestamp[:], timestamp)
	ps.lastInitiation = now
	binary.LittleEndian.PutUint32(response[4:8], s.localIndex)
	m := calculateMAC1(response[:60], macKey(peerKey))
	copy(response[60:76], m[:])
	e.handshakes.Add(1)
	return Result{Reply: response, PeerPublicKey: peerKey, SessionID: s.localIndex, IdentityID: identityID}, nil
}

func (e *Engine) transport(identityID uint64, packet []byte, now time.Time) (Result, error) {
	if len(packet) < TransportOverhead {
		return Result{}, ErrMalformed
	}
	index := binary.LittleEndian.Uint32(packet[4:8])
	e.mu.RLock()
	s := e.sessions[index]
	e.mu.RUnlock()
	if s == nil || s.peer.identityID != identityID {
		return Result{}, ErrUnknownSession
	}
	ps := s.peer
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if s.closed || ps.removed {
		return Result{}, ErrUnknownSession
	}
	if now.Sub(s.created) >= RejectAfterTime {
		return Result{}, ErrExpired
	}
	counter := binary.LittleEndian.Uint64(packet[8:16])
	if counter >= RejectAfterMessages {
		return Result{}, ErrExpired
	}
	// Never mutate the replay window before the authentication tag is verified.
	if !s.replay.wouldAccept(counter) {
		return Result{}, ErrReplay
	}
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	plain, err := s.receive.Open(nil, nonce[:], packet[16:], nil)
	if err != nil {
		return Result{}, ErrAuthentication
	}
	s.replay.accept(counter)
	if ps.pending == s {
		e.retireSessionLocked(ps.previous)
		ps.previous = ps.current
		ps.current = s
		ps.pending = nil
		s.confirmed = true
	}
	if len(plain) != 0 {
		var source netip.Addr
		plain, source, err = parseIP(plain)
		if err != nil {
			return Result{}, err
		}
		allowed := false
		for _, prefix := range ps.allowedIPs {
			if prefix.Contains(source) {
				allowed = true
				break
			}
		}
		if !allowed {
			return Result{}, ErrSourceIP
		}
	}
	e.transportPackets.Add(1)
	outbound := s
	if ps.current != nil {
		outbound = ps.current
	}
	return Result{Plaintext: plain, PeerPublicKey: ps.public, SessionID: outbound.localIndex, IdentityID: identityID}, nil
}

// Encrypt sends on the newest confirmed session for this peer when a key has
// rotated. The supplied handle must still name a retained peer session.
func (e *Engine) Encrypt(sessionID uint32, plaintext []byte, now time.Time) ([]byte, error) {
	e.mu.RLock()
	s := e.sessions[sessionID]
	e.mu.RUnlock()
	if s == nil {
		return nil, ErrUnknownSession
	}
	ps := s.peer
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if s.closed || ps.removed {
		return nil, ErrUnknownSession
	}
	if ps.current != nil {
		s = ps.current
	}
	if !s.confirmed {
		return nil, ErrUnconfirmed
	}
	if now.Sub(s.created) >= RejectAfterTime || s.sendCounter >= RejectAfterMessages {
		return nil, ErrExpired
	}
	padding := (16 - len(plaintext)%16) % 16
	if len(plaintext)+padding+TransportOverhead > e.config.MaxPacketSize {
		return nil, ErrMalformed
	}
	packet := make([]byte, TransportHeaderSize, len(plaintext)+padding+TransportOverhead)
	binary.LittleEndian.PutUint32(packet[:4], 4)
	binary.LittleEndian.PutUint32(packet[4:8], s.remoteIndex)
	binary.LittleEndian.PutUint64(packet[8:16], s.sendCounter)
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], s.sendCounter)
	s.sendCounter++
	// Build in the output allocation so ciphertext and plaintext never alias
	// caller-owned data; zero padding is authenticated with the packet.
	packet = append(packet, plaintext...)
	packet = append(packet, make([]byte, padding)...)
	return s.send.Seal(packet[:16], nonce[:], packet[16:], nil), nil
}

// Expire drops expired session keys. Replay timestamps remain attached to live
// configured peers, so expiry does not make an old handshake valid again.
func (e *Engine) Expire(now time.Time) {
	e.mu.RLock()
	all := make([]*session, 0, len(e.sessions))
	for _, s := range e.sessions {
		all = append(all, s)
	}
	e.mu.RUnlock()
	for _, s := range all {
		ps := s.peer
		ps.mu.Lock()
		if !s.closed && now.Sub(s.created) >= RejectAfterTime {
			if ps.current == s {
				ps.current = nil
			}
			if ps.previous == s {
				ps.previous = nil
			}
			if ps.pending == s {
				ps.pending = nil
			}
			e.retireSessionLocked(s)
		}
		ps.mu.Unlock()
	}
}

func (e *Engine) Stats() Stats {
	e.mu.RLock()
	r := Stats{Identities: len(e.identities), Sessions: len(e.sessions)}
	identities := make([]*identity, 0, len(e.identities))
	for _, i := range e.identities {
		identities = append(identities, i)
	}
	e.mu.RUnlock()
	for _, i := range identities {
		i.mu.RLock()
		r.Peers += len(i.peers)
		i.mu.RUnlock()
	}
	r.Handshakes = e.handshakes.Load()
	r.TransportPackets = e.transportPackets.Load()
	r.RejectedPackets = e.rejectedPackets.Load()
	return r
}

func (e *Engine) insertSession(s *session) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sessions) >= e.config.MaxSessions {
		return ErrSessionLimit
	}
	for attempts := 0; attempts < 32; attempts++ {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		index := binary.LittleEndian.Uint32(b[:])
		if index == 0 || e.sessions[index] != nil {
			continue
		}
		s.localIndex = index
		e.sessions[index] = s
		return nil
	}
	return errors.New("wireguard: cannot allocate receiver index")
}

// All retire helpers require the owning peer's lock. Engine locks are never held
// while acquiring a peer/identity lock, avoiding lock inversions on policy updates.
func (e *Engine) retireSessionLocked(s *session) {
	if s == nil || s.closed {
		return
	}
	s.closed = true
	s.send = nil
	s.receive = nil
	e.mu.Lock()
	delete(e.sessions, s.localIndex)
	e.mu.Unlock()
}

func (e *Engine) retirePeerLocked(p *peerState) {
	p.removed = true
	e.retireSessionLocked(p.current)
	e.retireSessionLocked(p.previous)
	e.retireSessionLocked(p.pending)
	p.current = nil
	p.previous = nil
	p.pending = nil
	clear(p.staticShared[:])
	clear(p.psk[:])
}

func (e *Engine) allowHandshake(now time.Time) bool {
	e.bucketMu.Lock()
	defer e.bucketMu.Unlock()
	if e.tokenTime.IsZero() {
		e.tokenTime = now
	}
	elapsed := now.Sub(e.tokenTime).Seconds()
	if elapsed > 0 {
		e.tokens += elapsed * float64(e.config.HandshakesPerSecond)
		if e.tokens > float64(e.config.HandshakeBurst) {
			e.tokens = float64(e.config.HandshakeBurst)
		}
		e.tokenTime = now
	}
	if e.tokens < 1 {
		return false
	}
	e.tokens--
	return true
}

func parseIP(packet []byte) ([]byte, netip.Addr, error) {
	if len(packet) == 0 {
		return nil, netip.Addr{}, nil
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 || int(packet[0]&15)*4 < 20 {
			return nil, netip.Addr{}, ErrMalformed
		}
		n := int(binary.BigEndian.Uint16(packet[2:4]))
		if n < int(packet[0]&15)*4 || n > len(packet) {
			return nil, netip.Addr{}, ErrMalformed
		}
		return packet[:n], netip.AddrFrom4([4]byte(packet[12:16])), nil
	case 6:
		if len(packet) < 40 {
			return nil, netip.Addr{}, ErrMalformed
		}
		n := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if n > len(packet) {
			return nil, netip.Addr{}, ErrMalformed
		}
		return packet[:n], netip.AddrFrom16([16]byte(packet[8:24])), nil
	default:
		return nil, netip.Addr{}, fmt.Errorf("%w: IP version", ErrMalformed)
	}
}

func calculateMAC1(message []byte, key [32]byte) [16]byte {
	h, _ := blake2s.New128(key[:])
	h.Write(message)
	var mac [16]byte
	h.Sum(mac[:0])
	return mac
}

func checkMAC1(message, mac []byte, key [32]byte) bool {
	expected := calculateMAC1(message, key)
	return subtle.ConstantTimeCompare(expected[:], mac) == 1
}

func macKey(public [32]byte) [32]byte {
	var b [40]byte
	copy(b[:8], "mac1----")
	copy(b[8:], public[:])
	return blake2s.Sum256(b[:])
}
