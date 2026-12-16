# Resource-Conscious Roadmap

This document records the planned improvements for Mullvad Bridge. It is a prioritization guide, not a commitment to implement every feature. The main constraints are reliability under censorship, predictable memory usage on routers with 256 MB of RAM, and reversible changes.

## Selection criteria

Each proposed change is evaluated in this order:

1. **Connection reliability:** better success under blocked relays, protocols, IP addresses, and ports.
2. **Resistance to traffic classification:** prefer meaningful protocol improvements over cosmetic changes.
3. **Connection establishment time:** reduce sequential waiting without creating excessive parallel load.
4. **Memory and CPU cost:** the feature must fit small OpenWrt devices without recurring OOM kills.
5. **Implementation risk:** prefer small, independently testable changes over replacing the tunnel engine.

No protocol or obfuscation method should be described as undetectable. RTT is not a substitute for a throughput benchmark.

## Resource guardrails

Target device profile: OpenWrt ARM64 with approximately 256 MB of RAM and no swap.

- Keep at least **20 MB available during normal operation** where practical.
- Avoid prolonged memory peaks below **8 MB available** during reconnects.
- Run **no more than two transport candidates concurrently**, and only during discovery.
- Stop all losing candidates immediately after selecting a winner.
- Do not run all five transports concurrently.
- Do not run the full Mullvad daemon as a replacement for the current lightweight manager.
- Do not duplicate relay snapshots, rule sets, or large buffers per candidate.
- New protocols must be independently selectable in `METHODS`; a rollback must not require configuration recovery.
- Measure steady-state and reconnect memory before and after every phase.

## Priority 1 — Expand endpoint and port failover

**Value:** High reliability improvement for very little memory cost.

Implemented locally and covered by automated tests: QUIC and Shadowsocks use distinct eligible IPv4 addresses in catalog order, with independent failure and RTT tracking. Router validation is pending.

Remaining limitations:

- UDP-over-TCP uses one configured port.
- Relay `weight` is not considered.

Planned changes:

- Support UDP-over-TCP port rotation: `5001`, `80`, then `443`, while preserving an explicit port override.
- Exclude the immediately previous relay when an equivalent candidate is available.
- Use Mullvad's relay `weight` during otherwise equivalent random selection.
- Keep `include_in_country`, ownership, and provider metadata in the normalized snapshot for later filtering.

**Memory target:** less than 2 MB additional steady-state usage.

**Why first:** this removes artificial single-endpoint failures without adding another tunnel engine or meaningful runtime overhead.

## Priority 2 — Harden API access without a working tunnel

**Value:** Reliable registration and relay updates when `api.mullvad.net` is blocked.

Planned fallback sequence:

```text
Direct API
  -> official domain-fronting access method
  -> encrypted DNS proxy
  -> manual JSON import as the final fallback
```

Requirements:

- Use Mullvad's documented access methods rather than an unrelated public proxy.
- Keep account numbers and bearer tokens out of logs and persistent storage.
- Run fallback transports only while an API request is active.
- Preserve the existing valid relay snapshot after any refresh failure.
- Test bootstrap registration with no existing tunnel and refresh with an existing tunnel.

**Memory target:** less than 4 MB during an API request; no additional idle process.

**Why second:** domain fronting has already been validated in this deployment, and this work fixes a real bootstrap limitation.

## Priority 3 — Add a bounded transport multiplexer

**Value:** Much faster connection establishment when several methods may work.

Mullvad's current `main` includes a multiplexer that progressively starts transports, fans out initial WireGuard packets, and selects the first valid handshake response.

Our implementation should be deliberately smaller:

- Race at most **two** candidates at once.
- Start with `LWO + QUIC`; use `Shadowsocks + UDP-over-TCP` only if needed.
- Replay only a small bounded set of initial handshake packets.
- Validate the responding WireGuard peer and session; do not accept arbitrary UDP responses as success.
- Stop the loser immediately and keep only one `sing-box` instance after discovery.
- Fall back to the existing sequential algorithm if memory pressure is detected.

Suggested settings:

```text
MULTIPLEX=1
MULTIPLEX_MAX_CANDIDATES=2
MULTIPLEX_SPAWN_DELAY_MS=500
```

**Memory target:** no more than 12 MB of temporary additional usage during discovery; return to the current steady-state footprint after selection.

**Why third:** this significantly reduces connection time, but it is the first feature with a meaningful temporary memory cost. It should follow endpoint expansion because many races will be unnecessary once all endpoints are tried correctly.

## Priority 4 — Implement LWO v2 with full timer compatibility

**Status:** Implemented in `mvctl 2.4.0` as the separate `lwo2` method. The implementation includes randomized handshake padding, packet validation, length-dependent obfuscation, and upstream-compatible round-trip tests. The default wireguard-go timers were verified to fall within the required LWO v2 ranges. A live connection and LWO-v2-to-QUIC failover were validated on a live relay.

**Value:** Better resistance to WireGuard fingerprinting and traffic classification.

Relevant upstream behavior includes:

- Random padding of handshake packets by 1–256 bytes.
- Packet-length-dependent obfuscation.
- Marker and packet validation.
- Obfuscation in both directions using the relay's public key.
- Modified WireGuard timer values and jitter.

Important constraint: implementing only padding and XOR operations is **not enough**. WireGuard timer compatibility is part of LWO v2 and must be implemented or explicitly verified with the chosen WireGuard engine.

Preferred approach:

- Track LWO v2 in the stable Mullvad release rather than relying blindly on `main`.
- Reuse upstream test vectors and round-trip tests.
- Add a separate `lwo2` method instead of silently changing `lwo`.
- Benchmark CPU cost and handshake reliability on ARM64 before making it preferred.

**Memory target:** less than 4 MB for the forwarder itself. A larger engine replacement requires a separate memory review.

**Why fourth:** this is valuable for masking, but protocol correctness and timer compatibility matter more than shipping quickly.

## Priority 5 — Add ownership/provider filters and relay-list transparency

**Value:** Better policy control and stronger relay-list integrity.

Filtering options under consideration:

```text
OWNERSHIP=mullvad
PROVIDERS=provider1,provider2
EXCLUDE_PROVIDERS=provider3
RESPECT_INCLUDE_IN_COUNTRY=1
```

Relay-list improvements:

- Verify Sigsum transparency data where supported.
- Cache the relay-list digest and avoid downloading unchanged data.
- Skip malformed individual relay entries without discarding the entire list.
- Keep the last verified snapshot if verification fails.

**Memory target:** less than 4 MB additional usage, with no extra idle process.

**Why fifth:** these are useful security and policy improvements, but they do not improve connection success as directly as the earlier phases.

## Deferred — DAITA, multihop, post-quantum tunnels, and engine replacement

These features are intentionally deferred.

### DAITA

DAITA can make website fingerprinting harder through padding and packet normalization, but it also depends on GotaTun, tunnel configuration responses, and `maybenot` machines. It increases traffic and CPU usage and requires a separate resource assessment.

### Multihop

Multihop is primarily a privacy feature. It does not automatically improve latency, reliability, or resistance to DPI. It also requires a substantially different tunnel topology from the current single-endpoint design.

### Post-quantum tunnels

Post-quantum support requires a compatible key exchange and tunnel configuration protocol. It is not a configuration flag that can be added to sing-box.

### Full GotaTun or Mullvad daemon migration

A complete engine replacement may offer upstream performance benefits, but it introduces the largest memory, integration, and maintenance risks. It should be evaluated only after the smaller improvements have been shown insufficient.

## Acceptance checklist for every phase

A phase is complete only when all applicable checks pass:

- Go and Rust unit tests, race checks where available, and static analysis.
- GitHub Actions on every commit.
- Real ARM64 testing on the Xiaomi AX3000T.
- A controlled process-kill test proving automatic recovery.
- Single and three-way concurrent download tests without new OOM records.
- At least one blocked-endpoint or blocked-transport test.
- Memory measurements before, during, and after reconnect.
- No account numbers, bearer tokens, SSH passwords, or private keys in the repository or logs.
- A documented rollback path and updated English README.

For changes affecting long-term connection management, also run a 24-hour soak test and review reconnect counts, RTT stability, memory growth, and relay refresh errors.

## Recommended delivery order

```text
1. Endpoint/port expansion and relay weighting
2. API access fallback
3. Bounded two-candidate multiplexer
4. LWO v2 with full timer compatibility (completed in 2.4.0)
5. Ownership/provider filters and relay-list transparency
6. Separate review of DAITA, multihop, PQ, and engine migration
```

This order provides useful reliability improvements first while preserving enough memory for the more expensive changes later.
