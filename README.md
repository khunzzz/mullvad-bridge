# Mullvad Bridge for OpenWrt

Mullvad Bridge runs a managed WireGuard connection on an OpenWrt router and exposes it locally as a SOCKS5/HTTP proxy. It is designed for routers that cannot run the full Mullvad application and for Podkop configurations where only selected traffic should use Mullvad.

The project includes:

- `mvctl`: relay selection, connection supervision, health checks, and failover.
- `sing-box`: the WireGuard endpoint and local proxy listener.
- `masque-forwarder`: QUIC/MASQUE transport based on Mullvad's official client library.
- LWO and UDP-over-TCP forwarders built into `mvctl`.
- A device-local relay cache, populated at installation and refreshed through the active tunnel.

## Features

- Country, city, and individual relay selection.
- LWO v1 and v2, QUIC/MASQUE, Shadowsocks, UDP-over-TCP, and plain WireGuard.
- Automatic failover when a relay or transport stops responding.
- Selection based on transport masking, failure history, and measured latency.
- Periodic re-evaluation instead of keeping one connection indefinitely.
- Atomic configuration updates and restricted permissions for key material.
- A dedicated `sing-box` binary that does not modify the system Podkop installation.
- Memory limits suitable for small OpenWrt devices.
- Automated Go, Rust, and Python checks in GitHub Actions.

## Architecture

```text
Podkop "mullvad" section
        |
        v
SOCKS5 / HTTP proxy on 127.0.0.1:1081
        |
        v
Dedicated sing-box process
        |
        v
WireGuard inside the selected transport
        |
        +--> LWO v1/v2, UDP 53
        +--> QUIC/MASQUE, UDP 443
        +--> Shadowsocks, UDP 443
        +--> UDP-over-TCP, TCP 5001
        +--> Plain WireGuard, UDP 51820
        |
        v
Mullvad relay
```

All methods carry the same encrypted WireGuard tunnel. LWO and Shadowsocks are obfuscation layers, not replacements for WireGuard encryption. LWO v2 adds randomized handshake padding, length-dependent obfuscation, and packet validation; the default wireguard-go timer values fall within its required ranges. QUIC uses MASQUE over HTTP/3 with Mullvad's official implementation. UDP-over-TCP frames each UDP datagram with a 16-bit big-endian length, matching Mullvad's protocol.

## Requirements

- OpenWrt on `aarch64`.
- A Mullvad account with an available WireGuard device slot.
- Podkop only if traffic should be routed through the bridge by Podkop rules.
- The binaries from a release bundle or built from this repository.

The service does not modify `/usr/bin/sing-box`, `podkop-engine`, `/etc/config/network`, or the firewall configuration directly.

## Installation

### 1. Prepare the configuration and copy files

```sh
cp settings.conf.example settings.conf
R=192.0.2.1  # replace with your router address
ssh root@$R 'mkdir -p /opt/mullvad-bridge'
scp sing-box mvctl masque-forwarder settings.conf mullvad-bridge.init \
    root@$R:/opt/mullvad-bridge/
ssh root@$R 'chmod +x /opt/mullvad-bridge/sing-box /opt/mullvad-bridge/mvctl /opt/mullvad-bridge/masque-forwarder'
```

`settings.conf` is deliberately excluded from Git. Only the placeholder `settings.conf.example` is tracked.

### 2. Install the relay list

No relay database ships in Git. On first installation, run the following from your
workstation. This makes an HTTPS request from the router to Mullvad's public API
**outside the tunnel**. No account number or device key is required.

```sh
ssh root@$R 'cd /opt/mullvad-bridge && ./mvctl bootstrap'
```

If direct API access is blocked or unwanted, skip that command. On a trusted
workstation with Python 3 and API access, use the offline installation instead:

```sh
(
  set -e
  tmpdir=$(mktemp -d)
  trap 'rm -f "$tmpdir/relays-snapshot.json"; rmdir "$tmpdir"' EXIT
  python3 relay-info.py --snapshot "$tmpdir/relays-snapshot.json"
  scp "$tmpdir/relays-snapshot.json" root@$R:/opt/mullvad-bridge/relays-snapshot.incoming.json
  ssh root@$R 'cd /opt/mullvad-bridge && ./mvctl bootstrap relays-snapshot.incoming.json && rm -f relays-snapshot.incoming.json'
)
```

The file form never goes online. Import only files you trust: structural checks
cannot authenticate the server keys. Both commands validate the data before
atomically replacing `relays-snapshot.json` (mode `0600`) next to `mvctl`.
A failed import or download leaves the previous cache intact. Skip this step on
upgrades with a working cache. Normal starts never download a missing list
directly; scheduled refreshes use the active tunnel only.

### 3. Register the router

```sh
ssh root@$R
cd /opt/mullvad-bridge
./mvctl register 1234123412341234
```

Replace the example number with the actual Mullvad account number. `mvctl` generates a new WireGuard key, registers it through the official API, and writes `WG_ADDRESS` and `WG_PRIVATE_KEY` to `settings.conf`. The account number is not stored.

If the API is unreachable, `mvctl` keeps the generated key in `pending-key` and prints commands that can be run on another device. Complete the registration with the returned JSON:

```sh
./mvctl import '<JSON>'
```

The fallback output contains account and device information and must be treated as sensitive.

### 4. Review the relay plan

```sh
./mvctl locations
./mvctl locations de
./mvctl relays de
./mvctl plan
```

Set a location from `settings.conf` or directly. The individual relay name below is fictitious; substitute a name returned by `./mvctl relays de`:

```sh
./mvctl set de              # country
./mvctl set de-fra          # city
# ./mvctl set de-fra-demo-004  # example only
```

### 5. Install and start the service

```sh
cp /opt/mullvad-bridge/mullvad-bridge.init /etc/init.d/mullvad-bridge
chmod +x /etc/init.d/mullvad-bridge
service mullvad-bridge enable
service mullvad-bridge start
```

Allow time for candidate selection, then run:

```sh
service mullvad-bridge check
cd /opt/mullvad-bridge
./mvctl check
```

A healthy result includes `state: connected`, the relay, method, RTT, and Mullvad exit IP.

### 6. Configure Podkop

The following creates only the `mullvad` section:

```sh
uci set podkop.mullvad=section
uci set podkop.mullvad.connection_type='proxy'
uci set podkop.mullvad.proxy_config_type='url'
uci set podkop.mullvad.proxy_string='socks5://127.0.0.1:1081'
uci add_list podkop.mullvad.community_lists='russia_inside'
uci commit podkop
service podkop restart
```

Replace `russia_inside` with the lists required by your configuration. Custom domains and subnets can be added with `user_domains` and `user_subnets`.

Podkop applies the first matching rule. If an earlier section already contains the same lists, place `mullvad` before it or remove the duplicates. Otherwise, that traffic will not reach this bridge. Unused duplicate sections can be removed to reduce memory usage and configuration load.

## Transport selection

The default method order is:

```text
lwo2,lwo,quic,ss,tcp,plain
```

| Method | Default endpoint | Role |
|---|---|---|
| `lwo2` | UDP 53 | Preferred LWO v2 transport with randomized handshake padding |
| `lwo` | UDP 53 | LWO v1 fallback |
| `quic` | UDP 443 | MASQUE over HTTP/3 using Mullvad's official client |
| `ss` | UDP 443 | WireGuard over Shadowsocks |
| `tcp` | TCP 5001 | Fallback for networks that restrict UDP |
| `plain` | UDP 51820 | Unobfuscated WireGuard; last resort |

Selection considers:

1. **Transport masking.** LWO and QUIC are preferred over TCP-based and unobfuscated methods.
2. **Reliability.** For QUIC and Shadowsocks, each distinct usable dedicated IPv4 address gets its own attempt and RTT/failure history. `mvctl plan` shows these addresses in initial order; the running supervisor can reorder them based on previous results. `MAX_RELAYS` limits relays, not address attempts. Configuration changes and scheduled reselection are not counted as network failures.
3. **Latency.** Successful probes update an exponentially weighted moving average of RTT. A transport-specific masking penalty is included, so the fastest connection is not always selected at the expense of masking.
4. **Periodic exploration.** Once a day, unmeasured candidates are considered first. This prevents a permanently pinned relay without causing frequent reconnections.

RTT is a latency metric, not a bandwidth benchmark. It does not guarantee higher throughput.

No transport can be guaranteed undetectable by an ISP or a particular deep packet inspection system.

## Configuration

`settings.conf` uses `KEY=VALUE` lines. Changes are detected automatically and trigger a controlled reconnection.

| Setting | Default | Description |
|---|---|---|
| `WG_ADDRESS` | `REPLACE_ADDRESS` | WireGuard address assigned by Mullvad |
| `WG_PRIVATE_KEY` | `REPLACE_PRIVATE_KEY` | Router's private WireGuard key |
| `LOCATION` | `se` | Country, city, or relay hostname |
| `METHODS` | `lwo2,lwo,quic,ss,tcp,plain` | Ordered transport list |
| `MAX_RELAYS` | `4` | Maximum relays considered per round |
| `SOCKS_ADDR` | `127.0.0.1:1081` | Local proxy listener |
| `CONNECT_TIMEOUT` | `15` | Seconds allowed per candidate |
| `CHECK_INTERVAL` | `30` | Seconds between health checks |
| `FAIL_THRESHOLD` | `3` | Consecutive failures before reconnecting |
| `RESELECT_INTERVAL` | `86400` | Scheduled re-evaluation interval in seconds; `0` disables it |
| `MTU` | `0` | Optional MTU override; `0` keeps the safe per-method defaults |
| `LWO_PORT` | `53` | Remote LWO UDP port |
| `LWO_LISTEN_PORT` | `51820` | Local UDP port used by LWO, QUIC, and UDP-over-TCP forwarders |
| `QUIC_PORT` | `443` | Remote QUIC UDP port |
| `SS_PORT` | `443` | Remote Shadowsocks UDP port |
| `TCP_PORT` | `5001` | Remote UDP-over-TCP port; 80 and 443 are also supported by Mullvad |
| `PLAIN_PORT` | `51820` | Remote plain WireGuard UDP port |
| `HEALTH_URLS` | Mullvad check and gateway | Comma-separated in-tunnel health endpoints |

The init script sets `GOGC=50` and `GOMEMLIMIT=48MiB` for the Go processes. These are soft runtime limits, not operating-system cgroups. Health checks reuse an HTTP client and keep-alive connections, which are closed before a transport change.

## Operations

| Command | Purpose |
|---|---|
| `mvctl bootstrap [file]` | Fetch the initial list directly, or install a local file offline |
| `mvctl status` | Show state, relay, method, RTT, exit IP, and recent failures |
| `mvctl check` | Run an immediate in-tunnel health check |
| `mvctl locations [cc]` | List countries or cities with per-method relay counts |
| `mvctl relays <location>` | List matching relays and available methods |
| `mvctl plan` | Show the current candidate order |
| `mvctl set <location>` | Change country, city, or relay |
| `service mullvad-bridge reload` | Reconnect without changing the configured location |
| `mvctl register <account>` | Register the router's WireGuard key |
| `mvctl devices <account>` | List registered account devices |
| `mvctl unregister <account>` | Remove the router's device from the account |
| `mvctl import '<JSON>'` | Complete registration started on another device |
| `mvctl version` | Print the manager version |

Direct proxy verification on the router:

```sh
curl -s --proxy socks5h://127.0.0.1:1081 https://am.i.mullvad.net/json
```

The response must contain:

```json
{"mullvad_exit_ip": true}
```

## Security model

- Account numbers are not written to disk. WireGuard keys are stored only in `settings.conf` or `pending-key` during registration.
- `settings.conf`, runtime configuration, and status files are written with `0600` permissions. The runtime directory is `0700`.
- Configuration and status updates use atomic file replacement.
- Every generated sing-box configuration is validated before the process starts.
- `mvctl` passes the public relay authorization header to `masque-forwarder` over stdin, not in process arguments. It is not your Mullvad account number or account API token. The manual `--auth` option remains for compatibility but exposes its value in process listings.
- `masque-forwarder` only accepts a loopback listener. TLS key logging is not enabled. The pinned upstream MASQUE client does not authenticate the server certificate; the inner WireGuard tunnel authenticates the VPN peer. Do not use this helper as a general-purpose secure UDP proxy.
- QUIC uses Mullvad's official MASQUE implementation, pinned to a stable source revision.
- The service has no kill switch. Only traffic explicitly routed by Podkop uses Mullvad.
- The project does not provide DAITA, multihop, split tunneling, or IPv6 inside the tunnel.

## Troubleshooting

### `state: searching`

Inspect recent attempts:

```sh
cd /opt/mullvad-bridge
./mvctl status
logread -e mvctl | tail -n 40
```

If every candidate times out, try another country with more relays or test individual methods:

```sh
./mvctl locations
./mvctl set de
```

For a restricted UDP network, keep `tcp` in `METHODS`. For an unrestricted network, `plain` can also be useful as a final fallback.

### `state: error`

This normally indicates an invalid `settings.conf`, an unavailable forwarder port, or a configuration rejected by sing-box. The `error` field and `logread -e mvctl` contain the specific cause.

### `state: connected`, but `mvctl check` fails

The relay may have just stopped responding or a reselection may already be in progress. Repeat the check after a few seconds and inspect `last_round` if the state changes.

### Missing relay cache

Run the online or offline installation in step 2 before starting the service.
Never commit the generated list, including exports under other names.

### Relay snapshot refresh fails

The service retries refresh three times and preserves the previous valid snapshot. Refresh uses the active tunnel and does not interrupt otherwise healthy routing. Current API array, object, and `null` feature formats are supported.

### `sing-box exited: signal: killed`

Check for out-of-memory kills and current memory usage:

```sh
logread -e Out.of.memory
free
```

The supplied init script enables Go memory limits and restricts runtime permissions. Avoid running additional large proxy instances on devices with 256 MB of RAM or less.

## Building

### Go components

Go 1.22 or newer is required.

```sh
cd src/mvctl-src
go test ./...
go test -race ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags '-s -w' -o ../../mvctl .

cd ../lwo-proxy-src
go test ./...
go vet ./...
```

### MASQUE forwarder

The Rust dependency is pinned to Mullvad VPN 2026.6 at commit `c1d8b33dc849d90e639d85f24daf47b39e21956a`.

**Upgrade and rollback:** install `mvctl` and `masque-forwarder` together with the service stopped. The new supervisor requires `--auth-stdin` and `--connect-timeout`; an old helper will exit instead of connecting. To roll back, restore both previous binaries and restart the service. No settings or catalog migration is required.

The standalone helper takes one printable ASCII Authorization value (up to 4096 bytes, optional LF or CRLF) on `--auth-stdin`; close the pipe after writing. The handshake and CONNECT-UDP deadline defaults to 15 seconds; `mvctl` supplies `CONNECT_TIMEOUT`. This is separate from the optional idle timeout. Both use positive integer seconds. The MASQUE MTU includes IP overhead and is separate from the inner WireGuard MTU.

The loopback integration test requires `openssl` on the build host, not the router. It generates a temporary certificate in memory and tests the executable against the pinned MASQUE server, not the public VPN service.

```sh
cd src/masque-forwarder
cargo test --locked --release
cargo fmt --check
cargo clippy --locked --release --all-targets -- -D warnings
```

For the router, build the statically linked ARM64 target:

```sh
cargo build --locked --release --target aarch64-unknown-linux-musl
cp target/aarch64-unknown-linux-musl/release/masque-forwarder ../../masque-forwarder
```

Cross-building `ring` requires an ARM64 C toolchain. `aarch64-linux-musl-gcc` or Zig's `zig cc` can be used as the target compiler and linker.

### sing-box

```sh
git clone --depth 1 --branch v1.14.7 https://github.com/SagerNet/sing-box
cd sing-box
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags '-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.7' \
  -tags with_gvisor,with_wireguard,with_utls \
  -o sing-box ./cmd/sing-box
upx --best --lzma sing-box
```

The `with_gvisor` tag is required for the userspace WireGuard endpoint.

## Repository layout

```text
src/mvctl-src/          Go supervisor, transports, account API, and tests
src/lwo-proxy-src/      Standalone LWO proxy and tests
src/masque-forwarder/   Rust MASQUE/HTTP3 forwarder
manual/                 Static configuration examples
settings.conf.example   Non-secret configuration template
mullvad-bridge.init     OpenWrt procd service definition
relay-info.py           Relay inspection and snapshot utility
.github/workflows/      Automated checks
```

## Validation

The following has been tested on a Xiaomi AX3000T running OpenWrt ARM64 with real Mullvad relays:

- LWO, Shadowsocks, QUIC/MASQUE, and UDP-over-TCP on port 5001.
- Mullvad exit-IP verification and DNS through the tunnel.
- Automatic QUIC-to-Shadowsocks failover after terminating the MASQUE process.
- LWO v2 on a live relay, including handshake padding and an LWO-v2-to-QUIC failover test.
- LWO v2 under load: a 10 MB download at 3.30 MB/s, three concurrent 5 MB downloads with HTTP 200,
  no OOM events, and approximately 22 MB of available RAM after the test.
- Scheduled reselection using a shortened test interval.
- Memory behavior under single and concurrent downloads.

The project does not claim identical behavior across every country, relay, or ISP. UDP-over-TCP ports 80 and 443 are configurable but port 5001 is the validated default.

## Upstream references

- [Mullvad: connecting from restrictive locations](https://mullvad.net/help/connecting-to-mullvad-vpn-from-restrictive-locations)
- [Mullvad tunnel obfuscation](https://github.com/mullvad/mullvadvpn-app/tree/main/tunnel-obfuscation)
- [Mullvad MASQUE proxy at the pinned 2026.6 revision](https://github.com/mullvad/mullvadvpn-app/tree/c1d8b33dc849d90e639d85f24daf47b39e21956a/mullvad-masque-proxy)
- [Mullvad UDP-over-TCP protocol](https://github.com/mullvad/udp-over-tcp)
- [Mullvad relay API](https://api.mullvad.net/app/v1/relays)
- [Podkop sections](https://podkop.net/docs/sections/)
- [sing-box WireGuard endpoint](https://sing-box.sagernet.org/configuration/endpoint/wireguard/)

## Roadmap

Planned improvements and their memory budgets are documented in [ROADMAP.md](ROADMAP.md). The roadmap is a prioritization guide, not a list of implemented features.

## License

GPL-3.0-or-later. See [LICENSE.md](LICENSE.md).
