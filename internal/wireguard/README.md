# Compact WireGuard responder

This package is a fresh synchronous implementation of the WireGuard
`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` responder and encrypted IP transport.
It is explicitly **experimental and unaudited**. It is designed for ingress
where a standard WireGuard/Tailscale peer initiates sessions.

## Allocation and scheduling

- Configured identities retain a static private key, derived public/MAC keys,
  and peer metadata. They allocate no packet queues, worker goroutines, sockets,
  or TCP/IP stacks.
- Session AEADs and an 8192-bit replay window are allocated on an authenticated
  initiation. At most three sessions can be retained per peer: current,
  previous, and unconfirmed pending.
- One process-wide bound includes both pending and confirmed sessions.
- Packets can execute concurrently across peers. A peer mutex protects key
  rotation, nonce allocation, and replay state; no global crypto lock exists.
- The caller owns socket scheduling and should invoke `Expire` periodically.
- `AllowedIPs` verifies that decrypted source addresses belong to the
  cryptographically authenticated peer. The caller must also enforce the
  current authoritative route ownership, destination, protocol, and port policy.

## Implemented protocol checks

MAC1 before expensive DH, X25519 low-order point rejection, authenticated static
identity, monotonic TAI64N handshake timestamps, per-peer initiation rate limits,
global handshake rate limits, ChaCha20-Poly1305 authentication, transport replay
window, counter exhaustion, 180-second key rejection, responder key confirmation,
current/previous/pending rotation, zero-padded transmit packets, receive IP length
trimming, source-prefix checks, cross-identity receiver-index rejection, removal
and expiry of peer sessions. Preshared keys are supported.

## Deliberate limitations

- No locally initiated handshakes. Long-lived traffic relies on the client
  initiating rekeys; after 180 seconds an unrefreshed key is rejected. This is
  not appropriate for a generic bidirectional VPN client.
- No cookie replies/MAC2 challenge negotiation. A bounded global token bucket
  drops excess handshakes instead. MAC1 is not a proof of source ownership;
  production Internet exposure still requires an evaluated handshake-DoS policy.
- No timers or automatic keepalive responses: the caller schedules such
  traffic. This library's `Encrypt(sessionID, nil, now)` emits a keepalive.
- No IP fragmentation, checksum, routing, or TCP validation at this layer;
  authenticated IP packets must enter a real network stack and packet policy.
- Key material in garbage-collected AEAD/private-key objects cannot be promised
  to be securely erased by dropping references. Explicit temporary arrays are
  cleared where practical; Go/compiler/OS behavior still applies.

## Protocol and interoperability references

Implemented from the public protocol specification and checked against the
reference implementation; no upstream `device.Device` is used in production.

- https://www.wireguard.com/protocol/
- https://www.wireguard.com/papers/wireguard.pdf
- https://github.com/WireGuard/wireguard-go/blob/master/device/noise-protocol.go

The test-only interoperability endpoint is the upstream WireGuard Go
implementation (MIT license). Production cryptographic primitives come from
Go `crypto/ecdh` and `golang.org/x/crypto`.
