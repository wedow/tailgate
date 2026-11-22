# Coordination adapter

`control` owns enrollment, authenticated Noise/HTTP2 control connections, stable
identity persistence, and immutable policy/peer snapshots. It does **not** create
a Tailscale backend, WireGuard device, network stack, packet queues, or a
connection tracking firewall. The adapter pins and reuses Tailscale's
`controlclient.Direct` protocol implementation instead of maintaining a second
implementation of the coordination protocol.

Create one `Pool` per gateway and one `Client` per enrolled identity. The pool
shares the OS network monitor, dialer, event bus, and health tracker. Each identity
still has its own control connection, cryptographic keys, map state and reader
goroutine. This package does not make idle tailnets free; it removes duplication
of host infrastructure and leaves the data plane to the shared gateway.

## Owner contract

* `Run` is single-use and blocks until canceled or a fatal condition occurs.
  Transient transport errors retry with bounded exponential backoff and jitter.
* Modern streaming map requests are read-only. The adapter sends a separate
  `SendUpdate` before polling so endpoints, discovery keys and the preferred
  DERP region actually reach control. Updating endpoints or home DERP wakes the
  loop and republishes these fields without re-enrollment.
* `OnMap` executes serially on the reader. Treat its map and backing views as
  immutable. Apply identity, peer permissions and network/application grants
  together; return an error if installation fails.
* The node private key in a snapshot can differ from the initial `Keys()` value
  if enrollment rotates an expired key. The data plane must retire old key
  material and sessions before replacing the identity.
* Withdraw the tenant from the data plane when `Run` returns, including when
  `OnMap` rejects an update. `Close` waits for `Run`; never call it synchronously
  from `OnMap`, `OnAuthURL`, or `OnDisconnect`.
* `OnDisconnect` lets the owner choose a bounded policy-staleness window. A
  network blackhole may first take up to the upstream 120-second watchdog to
  detect. `ReceivedAt` is a full-map timestamp, not a heartbeat timestamp;
  unchanged healthy maps can be old.
* The owner must enforce authorization, self/peer key expiration, jailed peers,
  unsigned PeerAPI-only peers, source-address binding and destination policy in
  the data plane. Passing a map to the owner does not authorize traffic.

## Identity state

The state file stores machine, node and discovery keys, enrollment persistence,
the numeric tenant ID and the canonical control URL. It never stores the auth
key. Binding state to tenant and control URL prevents accidental cross-tenant
identity reuse. Files must be owner-only regular files, symlink opens are
rejected, and an exclusive advisory lock prevents two gateway processes from
using the same state concurrently. Writes use an owner-only temporary file,
`fsync`, atomic rename and a directory `fsync`. Keep the containing directory
inaccessible to tenant code.

Control errors exposed to lifecycle callbacks omit raw enrollment server
responses. Private keys and interactive auth URLs must never be included in
backend identity headers or logs.

## Supported boundary

Tailnet Lock is rejected because this gateway does not verify node signatures.
Self-key expiration stops the client, even when no subsequent map update
arrives. Reauthorization and restart are explicit; the adapter does not silently
renew expired enrollment using a retained reusable auth key. Interactive login
is available only through an explicitly supplied sensitive-URL callback.

HTTPS control URLs are required. `AllowHTTPControl` permits only literal
loopback addresses for local tests. Restricted test containers can use
`NewPoolWithMonitor(eventbus.New(), netmon.NewStatic())`; production `NewPool`
creates a live OS monitor.

## Verification

The package tests use upstream's in-process `testcontrol.Server` and the actual
Noise/HTTP2 client: auth-key enrollment, two-node peer updates, application grant
updates, endpoint publication, identity-preserving restart, Tailnet Lock
rejection, and expiry of an otherwise idle control stream. State tests exercise
file permissions, exclusive ownership, binding, symlink rejection, malformed
files and missing private keys. Run with `go test -race ./internal/control`.

These tests require no production Tailscale credentials. They establish local
protocol interoperability; live hosted-control enrollment and long-running
large-tailnet behavior remain deployment validation work.
