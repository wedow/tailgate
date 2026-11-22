# Validation

The test suite runs against local protocol fixtures and the pinned dependencies in
go.mod/go.sum. It does not enroll in a hosted tailnet.

## What the tests cover

| Area | Checked behavior |
| --- | --- |
| WireGuard interop | Independent upstream WireGuard over real UDP: bidirectional encrypted transport, replay rejection |
| Coordination | Real Noise/HTTP2: enrollment, endpoint publication, peer and app-cap updates, restart identity, key expiry |
| Tenant collisions | Two tenants with the same peer key and source/destination IP/port carry independent bodies |
| Header and tenant isolation | Forged identity/forwarding headers replaced; wrong tenant Host denied; unauthorized port denied before TCP admission |
| Grant revocation | Revoking a grant closes the affected live SSE stream; other tenants' streams stay up |
| DERP | TLS DERP with HTTP and TLS/HTTP2, zero direct UDP, encrypted disco Ping/Pong |
| Relay lifecycle | Forced reconnect, node-key rotation, region withdrawal and restoration |
| HTTP/2 authority | Deterministic publish-before-sweep race |
| Rekey | Quiet SSE stream across the 180-second key boundary (real time, opt-in); stock client past 200 seconds (virtual time) |
| UDP | Demultiplexing, overload, truncation, queued generation invalidation, concurrent close |
| Fuzzing | WireGuard malformed input |
| Density | Fresh-process idle measurements up to 1,000 control/DERP identities; see BENCHMARKS.md |

Test-only WireGuard adapters replace OS transport/TUN plumbing, not upstream
handshake, encryption, replay protection, or device queues. Direct tests use
ordinary UDP sockets, and a small test-only gVisor TUN adapter works around an
upstream test-helper API mismatch with the pinned gVisor version.

## Production dependency boundary

The CLI's production graph must not contain:

- tailscale.com/tsnet
- tailscale.com/wgengine (the engine package itself)
- github.com/tailscale/wireguard-go/device

Narrow Tailscale filter types and control/DERP libraries are intentional
production dependencies. Inspect the graph with `go list -deps ./cmd/tailgate`.

## Known gaps

- Integration fixtures fall back to loopback TCP backends where AF_UNIX sockets
  are unavailable, and log that they did.
- Socket activation via the systemd templates has not been exercised end to end.
- Local coordination fixtures verify the protocol, not the hosted service's
  account provisioning or plan limits.
- Density figures are idle post-GC measurements. They exclude kernel socket
  memory, peer traffic, and active application buffers.
- None of this is a cryptographic audit, hostile-network load test, or production
  reliability certification.

## Running

~~~sh
make test vet race
TAILGATE_SLOW_REKEY=1 go test -run '^TestGatewayQuietStreamRekeys$' -count=1 -timeout=4m .
make density
~~~
