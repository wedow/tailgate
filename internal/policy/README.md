# Ingress policy

This package evaluates the immutable rules already compiled by the coordination
server. It imports only `filtertype` in production and does not construct an
upstream stateful firewall or connection tracking cache. Each `View` belongs to
one tenant snapshot; the gateway must choose it using the authenticated
transport's tenant ID.

## Network authority

Every packet/request checks the authenticated peer key, source node address,
destination self address, TCP protocol and destination port against current
policy. IPv4 and IPv6 addresses cannot be mixed. Source node capabilities may
satisfy a network rule's `SrcCaps`, matching upstream filter behavior.

Node authorization, explicit expiration, key deadlines, jail status and
unsigned PeerAPI-only status are checked on both the source and gateway node.
Expiration applies against the supplied current time and does not require
another map update. The gateway still owns installation of new policy snapshots
and termination of established connections whose authority has changed.

Only `Node.Addresses` identify a source. Subnet routes in `AllowedIPs` do not
establish the identity of hosts behind a router and are deliberately excluded.
This is an ingress service, not a subnet router or exit node.

## Application authority

Application grants match the source prefix and destination address using the
same semantics as upstream `Filter.CapsWithValues`. They do not match network
ports/protocols, and `SrcCaps` does not supply application authority. Network
access and application grants must both be evaluated: an app grant alone never
opens a port, and a network allow rule does not manufacture app permissions.

Only explicitly accepted capability names enter the principal. Empty value
lists remain present as empty JSON arrays, so a gateway's `RequireCaps` check
can test grant presence. Values for overlapping grants are concatenated as
separate raw JSON values. Their project/resource/action constraints are never
flattened or merged; the backend must interpret each grant's scope.
Malformed applicable JSON fails the request closed.

A tagged node is a `workload` identified by its stable node ID and tags. It does
not inherit the login/display name of the human who enrolled it. An untagged
node is a `user`, requiring a matching nonzero user profile ID. Both require a
stable node ID. Treat the subject together with the surrounding tenant ID as
the backend identity; a subject string alone is not a global namespace.

## Tests

`go test -race ./internal/policy` covers human/workload identity, spoofing,
route exclusion, network scope, dynamic expiry, jail and unsigned nodes,
capability allowlisting, empty grants, malformed grant values, independent
application scopes and isolated views with overlapping tailnet addresses. A
test-only upstream filter acts as an independent oracle for network decisions
and `CapsWithValues`; production does not instantiate it.
