# Tailgate implementation

Build a single-process, many-tailnet, ingress-only gateway. Production code must
not instantiate tsnet.Server, wgengine, or wireguard-go/device. Reuse reviewed
cryptographic primitives and narrow Tailscale control/DERP protocol packages.
One shared TCP stack, bounded global packet/handshake resources, and lazy
per-connection state are core requirements. Treat tenant ID as part of every
identity, policy, endpoint, and connection key. Never trust client-supplied
identity headers or permit one tenant to select another tenant's backend.

Tests may import stock tsnet and wireguard-go as independent interoperability
oracles. Keep runtime dependency and test-only dependency distinctions explicit.
Report measured memory boundaries and untested production behavior precisely.
