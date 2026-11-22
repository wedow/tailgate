# Idle density measurements

Measured with Go 1.27.4 on Linux/amd64. Every row starts a fresh measurement process.
Control and DERP fixtures run in another process, excluded from the gateway RSS.
The harness checks server-side registration and live-stream counts before measuring.

| Mode | Tenants | Peers each | Live heap MiB | RSS MiB | Goroutines | FDs | Socket FDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| static | 0 | 0 | 2.27 | 18.06 | 25 | 6 | 0 |
| static | 100 | 0 | 2.64 | 18.85 | 25 | 106 | 100 |
| static | 1000 | 0 | 6.08 | 23.27 | 25 | 1006 | 1000 |
| control | 0 | 0 | 2.28 | 18.30 | 26 | 9 | 0 |
| control | 100 | 0 | 7.21 | 32.93 | 426 | 309 | 200 |
| control | 1000 | 0 | 49.76 | 116.73 | 4026 | 3009 | 2000 |
| control_derp | 0 | 0 | 2.28 | 18.28 | 26 | 9 | 0 |
| control_derp | 100 | 0 | 9.13 | 35.55 | 526 | 409 | 300 |
| control_derp | 1000 | 0 | 68.52 | 150.57 | 5026 | 4009 | 3000 |
| control_derp | 1000 | 1 | 71.99 | 159.64 | 5026 | 4009 | 3000 |
| control_derp | 100 | 100 | 26.44 | 53.97 | 526 | 409 | 300 |

## Measurement contract

- GOMAXPROCS=2, GOGC=100, GOMEMLIMIT=off; a non-race Go test executable.
- Four UDP workers, receive queue depth 256, max 8192 TCP flows, max 16384 WireGuard sessions.
- Settle for two seconds after readiness; invoke GC and debug.FreeOSMemory, then read runtime.MemStats and /proc/self/status.
- No active WireGuard sessions, TCP flows, HTTP requests, or backend connections.
- Peer records contain node/discovery identity, address, and user-profile metadata; these synthetic peers generate no traffic.
- Each tenant gets an isolated local coordination server, avoiding artificial all-to-all peer fanout across different customer tailnets.
- The coordination protocol is real Noise/HTTP2; DERP uses a real TLS relay and independent client identity for each tenant.
- Socket descriptors and file locks are real. Kernel socket memory is outside RSS and must be budgeted separately.
- Static mode includes shared stack/workers/buffers, configured tenant metadata, lazy backend transports, policy, WireGuard identities, and UDP sockets, but no coordination clients or persistent identity locks.
- Control mode adds persistent state, file locks, enrollment, and live control streams. control_derp also adds live DERP connections.

The 1000-tenant/one-peer joined case retained 30.56 MiB of Go stacks. Roughly five goroutines and four descriptors per tenant remain; pooling the data plane does not make coordination connections disappear.

For zero-peer rows, subtracting each mode's own zero-tenant baseline yields about 3.91 KiB live heap per configured static tenant, 48.62 KiB with control, and 67.83 KiB with control plus DERP. These are measured deltas, not universal memory constants. RSS, allocator slack, TLS buffers, and peer maps vary with workload and runtime behavior.

The largest reported row is not a throughput or failure/reconnect-storm test. Real customer maps can contain many more peers, larger grants, DNS/policy metadata, and active buffers. No matched tsnet baseline was run, so this report claims no numerical speedup ratio over tsnet.

## Reproduce one row

~~~sh
TAILGATE_DENSITY_N=1000 \
TAILGATE_DENSITY_MODE=control_derp \
TAILGATE_DENSITY_PEERS=1 \
go test -run '^TestGatewayDensity$' -count=1 -v -timeout=10m .
~~~

Modes: static, control, control_derp. Peer count defaults to zero. The test output includes a machine-readable TAILGATE_DENSITY JSON line.

## Compact WireGuard primitive checks

The standalone engine benchmark observed about 371 allocated bytes per additional identity, excluding peers and all gateway/control/DERP state. This is allocated bytes per operation, not retained RSS. Approximately 1 KiB encrypt/decrypt benchmarks were about 1.4–1.5 microseconds and two allocations per operation on this host. Treat these as implementation probes; the complete-gateway density table above is the relevant idle metric.

## Next workload measurements

Run the same harness on the target host, then add realistic peer maps and sustained concurrent HTTP/SSE sessions. Measure cgroup/kernel socket memory, actual RSS before forced GC, CPU under idle control keepalives, throughput, admission drops, and reconnect bursts. Compare against the same host/configuration using the existing profiling baseline.
