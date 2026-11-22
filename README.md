# Tailgate

A Linux multi-tailnet HTTP ingress gateway that a SaaS puts in front of its
servers so the service can join many customer tailnets at once. Each customer
reaches the service privately over its own tailnet. The backend parses a few
headers that tailgate injects (such as Tailgate-Context) and gets the caller's
Tailscale identity and ACL/app-capability grants without embedding a Tailscale
node per customer.

This is a working experimental implementation, including a fresh WireGuard
responder, one shared TCP stack, Tailscale coordination, DERP, discovery, HTTP/1,
TLS/HTTP2, and authenticated user/application-capability propagation. It is not an
audited replacement for the general Tailscale client.

## Measured idle density

On the included local protocol fixtures, 1,000 separate tailnets with one peer
record each, 1,000 real Noise coordination streams, 1,000 real TLS DERP connections,
and 1,000 UDP sockets retained **71.99 MiB live Go heap and 159.64 MiB process RSS**
after GC and OS memory reclamation. There were no WireGuard sessions, application
TCP flows, or backend connections. Fixture servers ran in a separate process.

The same 1,000-tenant data plane without coordination or DERP retained 6.08 MiB
heap and 23.27 MiB RSS. That smaller figure is not the cost of joined tailnets.
The fully joined case retained 5,026 goroutines and 4,009 file descriptors; control
and relay connections remain per identity. RSS excludes kernel socket memory.

See docs/BENCHMARKS.md for the complete matrix,
scope, and reproduction commands. These are idle measurements, not a throughput
benchmark, production capacity commitment, or direct comparison to tsnet.

## Architecture

| Resource | Scope | Allocation |
| --- | --- | --- |
| UDP epoll loop and packet pools | Process | Fixed worker and queue budgets |
| WireGuard handshake workers and session index | Process | Shared; sessions only after authenticated initiation |
| gVisor TCP/IP stack and NIC | Process | One instance |
| TCP translation and endpoint buffers | Active flow | Globally bounded; absent for idle tenants |
| HTTP server and relay write workers | Process | Shared |
| Machine, node, and discovery keys | Tenant | Persistent, exclusive ownership |
| Peer identities and compiled policy | Tenant | Proportional to delivered peer/policy map |
| UDP socket and public port | Tenant | One socket; no blocked read goroutine or packet slab per socket |
| Coordination stream and home DERP connection | Tenant | Live while registered; DERP can be disabled explicitly |
| Backend HTTP transport | Tenant | Connections allocated lazily |
| Backend service | Active tenant | External; can be socket activated |

The packet path is:

1. A public UDP port or authenticated DERP sender identifies a tenant.
2. The compact WireGuard responder authenticates a peer and decrypts its packet.
3. The current compiled policy validates the peer's own source address, the
   gateway destination address, and the permitted TCP port.
4. A unique synthetic IPv6 address pair maps that flow into the shared stack.
   The original tuple and authenticated tenant/peer remain attached to the flow.
5. The HTTP server selects the tenant's fixed backend using transport identity,
   checks application grants, and replaces untrusted identity headers.
6. A backend Unix-socket dial can activate the tenant's backend through systemd.

The flow key contains tenant ID, authenticated peer key, original source address
and port, and destination address and port. Two tenants can use the same peer key
and exactly the same original IP/port tuple without colliding. Tests exercise this.

Production code does not import tsnet, instantiate a wgengine, construct a
wireguard-go Device, or create a gVisor stack per tenant. It reuses upstream
controlclient.Direct for the evolving coordination protocol, derphttp for relay
connections, Go cryptographic primitives, and gVisor's TCP implementation.
The upstream WireGuard Device is a test-only interoperability oracle.

## Build and run

Requirements: Linux, Go 1.27.4 or newer compatible with the pinned modules, a
stable public UDP endpoint, outbound access to the configured coordination and
DERP servers, and enough file descriptors. No TUN device or NET_ADMIN capability
is needed. Go module downloads require network access on the build machine.

~~~sh
go build -buildvcs=false -trimpath -o bin/tailgate ./cmd/tailgate
./bin/tailgate -version
./bin/tailgate -config examples/config.json
~~~

The archive also includes bin/tailgate, a Linux/amd64 binary built with CGO disabled.

Edit the example before running:

- Replace 203.0.113.10 with the server's real public address. The advertised UDP
  port is the bound tenant port; any NAT mapping must preserve that port.
- Allocate a unique tenant ID and state path. Use a durable directory owned by
  the gateway account. A persisted identity must be opened by one process only.
- Obtain an enrollment key for that customer's tailnet. Supply it through the
  named environment variable. Omit auth_key_env on later starts when persisted
  state is sufficient; a named but empty environment variable is a configuration
  error. Enrollment credentials are never written to node-state files.
- Set the customer's supported tag and the capability namespace you control.
- Set backend to the appropriate Unix socket or HTTP(S) URL.
- Choose a home_derp region present in the control server's DERP map. Zero chooses
  the first eligible region, not the nearest one; there is no latency probing.
- Open each configured UDP port. Port zero allocates a free port but can change
  after restart. Fixed tenant ports simplify firewall rules.

The example serves HTTP port 80 inside WireGuard. For browser HTTPS, supply
tls_cert and tls_key, set the tenant port to 443, and grant tcp:443. TLS/HTTP2 is
implemented; automatic certificate issuance and renewal are not. A certificate
and matching custom hostname can be supplied via allowed_hosts. Certificate
changes require restarting the configured tenant process/gateway.

static_network skips host interface monitoring, suitable for a fixed host or
restricted container. Public endpoint discovery, STUN, NAT port mapping, and
roaming between host interfaces are outside this implementation's scope.
Inner IPv4 and IPv6 TCP work; the process binds one outer UDP address family.

The CLI starts all tenants asynchronously, reports policy readiness, logs resource
statistics, and handles SIGINT/SIGTERM. Ready means an authorized self identity
and policy are available; it does not certify that every external UDP path or
relay is reachable. There is no configuration hot reload or management API yet.

## Library API

~~~go
g, err := tailgate.New(tailgate.Config{
    BindIP:      netip.MustParseAddr("0.0.0.0"),
    AdvertiseIP: netip.MustParseAddr("203.0.113.10"),
    StaticNetwork: true,
    MaxFlows: 8192,
})
if err != nil {
    return err
}
defer g.Close()
err = g.AddTenant(tailgate.TenantConfig{
    ID: 1,
    Hostname: "app-tenant-1",
    StatePath: "/var/lib/tailgate/tenant-1.json",
    AuthKey: os.Getenv("TAILGATE_TENANT_1_AUTH_KEY"),
    Tags: []string{"tag:app"},
    UDPPort: 41641,
    Port: 80,
    Backend: "unix:/run/app/tenant-1.sock",
    AcceptCaps: []string{"example.com/cap/access"},
    RequireCaps: []string{"example.com/cap/access"},
})
if err != nil {
    return err
}
if err := g.WaitReady(ctx, 1); err != nil {
    return err
}
~~~

Import the root module as github.com/wedow/tailgate (rename the module when moving it
into your own repository). The snippet runs inside a function returning error;
ctx is the caller's startup context. Stats and TenantAddress are also exposed.

## Identity and capabilities

examples/policy.hujson shows both network access and application grants. Grant
values are independent JSON scope objects; the gateway preserves their structure
and does not flatten resource/action lists or reinterpret an application's roles.
An application grant alone does not open a TCP port.

Only configured accept_caps are forwarded. Every require_caps entry must be
present, including an explicitly empty-valued grant. Network policy is evaluated
on every packet and authorization again on every HTTP request.

The backend receives:

| Header | Meaning |
| --- | --- |
| Tailgate-Tenant-ID | Configured tenant, derived from ingress identity |
| Tailgate-Principal-Kind | user or workload |
| Tailgate-Subject | Stable user ID or stable tagged-node ID |
| Tailgate-Node-ID | Authenticated stable source node ID |
| Tailgate-Context | Base64url JSON with tenant_id, principal, observed_at |
| Tailscale-User-Login / Tailscale-User-Name | Human user identity; omitted for tagged workloads |
| Tailscale-App-Capabilities | JSON map of accepted capability names to value lists |

The Tailscale-compatible headers use MIME encoded words when needed. The
Tailgate-Context JSON is the simplest backend integration: base64url decode it,
then parse JSON. An example decoded value is in docs/BACKEND.md.

Client-supplied Tailgate-*, Tailscale-*, X-Tailscale-*, Forwarded, and
X-Forwarded-* headers are stripped before authoritative values are added.
HTTP Host is checked against the tenant's node name, self addresses, and explicitly
allowed hostnames; it never selects a different backend.

The context is trusted only on a listener reachable exclusively through this
gateway, such as the owner-only Unix socket in the examples. It is not a signed
bearer credential. A remote backend requires its own authenticated transport and
trust configuration; HTTPS server verification alone does not authenticate the
gateway to the backend.

The backend remains responsible for interpreting resource scopes, enforcing its
own authorization, and treating a disconnected request as canceled. Do not turn
request grants into permanent stored authority.

Policy changes close existing HTTP connections when their immutable authorization
context changes. This includes SSE, WebSocket-style hijacked connections, and all
streams sharing an HTTP/2 connection. New requests use current policy. The
implementation conservatively closes a connection on any principal/grant change,
including changes that only expand privileges. On a detected control disconnect,
last-known policy remains usable for disconnected_policy_grace (default one
minute). Upstream silent-disconnect detection can itself take about 120 seconds.
Key expiry is checked independently; unsupported Tailnet Lock is rejected.

## Socket-activated backends

A per-tenant backend can run on demand. The gateway and the tenant's systemd socket
remain live while the backend service is stopped. Connecting to the Unix backend
is the activation event: no WireGuard awareness is needed in systemd. See
docs/BACKEND.md and examples/systemd/ for the descriptor handoff contract,
directory ownership, and unit templates. The templates call a launcher you supply.

Long-lived, quiet frontend connections receive tiny encrypted keepalives so the
client initiates WireGuard rekeys before key expiration. This state and traffic
exist only for active HTTP connections; idle tenants have no WireGuard session.

## Verification

~~~sh
go test ./... -count=1
go test -race ./... -count=1
go vet ./...

# Real-time quiet SSE connection through the 180-second key boundary.
TAILGATE_SLOW_REKEY=1 go test -run '^TestGatewayQuietStreamRekeys$' -count=1 -timeout=4m .

# Independent local control and DERP fixtures run in a separate process.
TAILGATE_DENSITY_N=1000 TAILGATE_DENSITY_MODE=control_derp TAILGATE_DENSITY_PEERS=1 \
  go test -run '^TestGatewayDensity$' -count=1 -v -timeout=10m .
~~~

Tests cover actual upstream WireGuard interoperability, actual Noise control
enrollment, live app-cap updates, real TLS DERP, direct/relay HTTP, TLS/HTTP2,
tenant tuple collisions, header spoofing, SSE revocation, HTTP/2 authorization
races, key rotation, replay protection, descriptor reuse, resource admission,
and independent virtual-time rekeying. docs/VALIDATION.md records the run results.

This environment forbids AF_UNIX socket creation. Backend tests attempt Unix
first, explicitly log that restriction, then exercise real loopback TCP backends.
The Unix-dial code and systemd activation contract therefore require execution
on a normal Linux host. No customer credentials were supplied, so hosted Tailscale
enrollment and a live customer tailnet have not been tested.

## Deliberate limits and next measurements

- Ingress HTTP over TCP only. No subnet routing, outbound tailnet dialer, exit
  nodes, DNS server, general UDP application forwarding, or Tailscale SSH.
- IPv4 options, IP fragments, IPv6 extension headers, and jumbograms are rejected.
  The internal MTU is 1280 and TCP MSS is clamped accordingly.
- WireGuard is responder-only. Ordinary clients initiate handshakes and rekeys;
  live-connection keepalives support quiet SSE. There is no WireGuard MAC2 cookie
  challenge. Shared handshake and discovery admission limits bound expensive
  unauthenticated work; this is not a complete hostile-Internet DoS evaluation.
- Flow, session, queue, and worker limits are global. Per-tenant fair scheduling,
  ingress bandwidth quotas, and active-tenant memory budgets are future work.
- Frontend HTTP request bodies are limited to 32 MiB and headers to 32 KiB;
  HTTP/2 permits up to 64 concurrent streams per connection. Adjust these explicit
  source-level limits if your backend must accept larger uploads.
- DERP is one home connection per identity. Additional relay modes and active
  region latency selection are absent. Control and DERP still use upstream Go
  clients with per-connection TLS/buffers/goroutines.
- The CLI's tenant set is static. Provisioning, hot reload, ownership reassignment,
  multi-host failover, and managed certificate renewal are not implemented.
- State is exclusively locked. Reauthorization after node-key expiry is explicit.
  There is no secure-erasure guarantee for Go crypto objects after release.
- TCP endpoint buffers, active TLS sessions, backend connections, peer-map size,
  kernel socket memory, and reconnect storms must be measured with your workload.
  The idle matrix does not establish a production memory ceiling or an SLA.

The central allocation goal is implemented and measured: idle tenants share the
packet machinery and TCP stack. The remaining dominant idle cost is the set of
coordination/relay connections and delivered peer maps, which can be profiled
separately without changing the backend integration.
