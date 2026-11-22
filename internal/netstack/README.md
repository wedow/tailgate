# Shared inbound TCP stack

This package uses one gVisor TCP/IP stack, one IPv6 channel NIC, one bounded
outbound queue, and one flow-expiration worker for the entire gateway. Configuring
another tenant does not instantiate anything in this package.

Authenticated inner TCP packets enter through `HandlePacket(tenantID, peerKey,
packet)`. The caller must first enforce WireGuard source-address ownership and
the current network policy. The package validates lengths and checksums before
allocating a flow. Only a valid initial SYN can create a flow.

The isolation key is `(tenant, authenticated peer, original source address and
port, original destination address and port)`. Every active flow gets a unique
synthetic IPv6 address pair inside the shared stack. Incoming IPv4 and IPv6
packets are translated to that pair. Outgoing packets are translated back to the
original addresses. The callback and `net.Conn` addresses carry the original
identity and tuple. Thus even identical addresses, ports, and peer keys in two
different customer tailnets cannot collide in the shared TCP stack.

The synthetic namespace is private to the process; no synthetic addresses appear
on the wire or in the HTTP application's connection metadata. TCP sequence
numbers, ports, options, and payload remain end to end with the user's TCP
implementation. Checksums are recomputed after translation, and SYN MSS is
clamped to the smaller shared IPv6 MTU budget. DSCP/ECN bits are preserved.

## Bounds and lifecycle

* `MaxFlows` bounds established, pending, and draining translations globally.
* The gVisor forwarder has the same global half-open handshake limit.
* TCP send and receive buffers have 64 KiB defaults and 256 KiB maximums per
  active endpoint; configuring a tenant creates no endpoint buffer.
* Half-open flows expire and their registered TCP endpoints are aborted. An
  admission slot is retained until its forwarder finishes, preventing expiry
  from hiding unbounded handshake goroutines.
* Established flows expire after application/packet inactivity.
* `CloseGracePeriod` retains translation for FIN/ACK retransmission and configures
  gVisor's TIME-WAIT duration. Closed entries count against the flow limit.
* `DropPeer` and `DropTenant` terminate existing endpoints on policy/enrollment
  changes. They do not add any persistent tenant-indexed state.

`Send` executes on one output worker. Its implementation must perform a bounded
enqueue or a quick transport write: a slow callback otherwise delays other
tenants. `OnAccept` owns its connection and must eventually close it. Admission
and fairness beyond the global flow limit belong in the gateway's policy/rate
limiter; this package does not allocate tenant quotas for idle tenants.

## Deliberate protocol scope

TCP ingress only. IPv4 options, IP fragmentation, IPv6 extension headers,
jumbograms, UDP applications, and ICMP applications are rejected. This package
does not provide routing, an exit node, a generic VPN interface, DNS, or outbound
application connections. The minimum configured MTU is 1280 because the internal
stack is IPv6. Requiring MSS-compatible unfragmented TCP keeps packet translation
small; it is not general-purpose NAT64.

Tests exercise simultaneous TCP connections with colliding tenant tuples on both
IPv4 and IPv6, multi-segment payloads, original connection metadata, checksum/MSS
translation, strict lazy admission, bounded half-open state, and flow reclamation.
The TCP implementation itself is reused from gVisor, rather than reimplemented.
