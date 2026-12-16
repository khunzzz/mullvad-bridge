#!/usr/bin/env python3
"""Show what is needed to reach a Mullvad WireGuard relay without the Mullvad app.

    relay-info.py <hostname-or-ipv4>     one relay: keys, ports, LWO/Shadowsocks support
    relay-info.py --list [COUNTRY_CODE]  active relays with LWO v1 and dedicated Shadowsocks IPs
    relay-info.py --snapshot FILE        write the trimmed relay list to FILE (for offline use)

Data comes from the public relay list https://api.mullvad.net/app/v1/relays. If it is
unreachable, lookups can use relays-snapshot.json next to this script. Exports require a fresh fetch.

Facts baked in, taken from the Mullvad client source (tunnel-obfuscation/src/shadowsocks.rs):
Shadowsocks obfuscation uses method aes-256-gcm with the password "mullvad".
"""
import datetime
import json
import os
import sys
import tempfile
import urllib.request

API = "https://api.mullvad.net/app/v1/relays"
HERE = os.path.dirname(os.path.abspath(__file__))
SNAP = os.path.join(HERE, "relays-snapshot.json")


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.5"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def normalize(raw):
    """API JSON or a snapshot written by --snapshot -> one flat structure."""
    if "relays" in raw and "port_ranges" in raw:
        return raw
    wg = raw["wireguard"]
    loc = raw["locations"]
    relays = []
    for x in wg["relays"]:
        l = loc.get(x.get("location"), {})
        ss = [a for a in (x.get("shadowsocks_extra_addr_in") or []) if ":" not in a]
        raw_features = x.get("features") or {}
        if isinstance(raw_features, dict):
            features = sorted(raw_features)
            quic = raw_features.get("quic")
        else:
            features = sorted(raw_features)
            quic = None
        relays.append({
            "hostname": x["hostname"], "active": bool(x.get("active")),
            "ipv4": x.get("ipv4_addr_in"), "ipv6": x.get("ipv6_addr_in"),
            "public_key": x.get("public_key"), "features": features,
            "ss_ipv4": ss, "quic": quic,
            "country_code": (x.get("location") or "")[:2].upper(), "country": l.get("country"), "city": l.get("city"),
        })
    return {"_source": API, "_fetched": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "port_ranges": wg["port_ranges"], "shadowsocks_port_ranges": wg["shadowsocks_port_ranges"],
            "relays": relays}


def load(allow_net=True):
    if allow_net:
        try:
            return normalize(fetch(API)), API
        except Exception as e:  # noqa: BLE001 - any network/parse problem falls back to the snapshot
            print(f"# relay API unreachable ({e}); using {os.path.basename(SNAP)}", file=sys.stderr)
    with open(SNAP, encoding="utf-8") as source:
        return normalize(json.load(source)), os.path.basename(SNAP)


def ranges(rs):
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in rs)


def has_lwo_v1(r):
    return "lwo" in (r.get("features") or [])


def show(r, data):
    print(f"{r['hostname']}   {r.get('country')} / {r.get('city')}   {'active' if r['active'] else 'INACTIVE'}")
    print(f"  entry IPv4        {r['ipv4']}")
    print(f"  public_key        {r['public_key']}")
    print(f"  WireGuard UDP     {ranges(data['port_ranges'])}")
    has_v2 = "lwo_v2" in (r.get("features") or [])
    v2only = has_v2 and not has_lwo_v1(r)
    print(f"  LWO v1            {'yes' if has_lwo_v1(r) else ('no, this relay only speaks v2' if v2only else 'no')}")
    print(f"  LWO v2            {'yes' if has_v2 else 'no'}")
    ss_line = (f"dedicated IPv4: {', '.join(r['ss_ipv4'][:4])} (any port; use 443); "
               if r["ss_ipv4"] else "no dedicated IPv4; ")
    print(f"  Shadowsocks       {ss_line}entry IP on UDP {ranges(data['shadowsocks_port_ranges'])}")
    print(f"  QUIC/MASQUE        {'supported on UDP 443' if r.get('quic') else 'not supported'}")
    print()
    if has_lwo_v1(r):
        print("lwo-proxy.conf:")
        print(f'LWO_SERVER="{r["ipv4"]}:53"')
        print(f'LWO_SERVER_PUB="{r["public_key"]}"')
        print('LWO_CLIENT_PUB="<public key of your WireGuard key>"')
        print()
    if r["ss_ipv4"]:
        print("config.shadowsocks.json:")
        print(f'  "server": "{r["ss_ipv4"][0]}", "server_port": 443')
        print(f'  "method": "aes-256-gcm", "password": "mullvad"   (fixed values)')
        print()
    if r.get("quic"):
        q = r["quic"]
        server = next((a for a in q.get("addr_in", []) if ":" not in a), None)
        if server:
            print("masque-forwarder:")
            print(f'  --server-addr {server}:443 --server-hostname {q["domain"]} \\')
            print(f'  --target-addr {r["ipv4"]}:51820 --bind-addr 127.0.0.1:51820 \\')
            print('  --auth-stdin  # pipe the relay Authorization header, then EOF')
            print()


def listing(data, cc=None):
    rows = [r for r in data["relays"] if r["active"] and has_lwo_v1(r) and r["ss_ipv4"]]
    if cc:
        rows = [r for r in rows if (r.get("country_code") or "").lower() == cc.lower()]
    rows.sort(key=lambda r: (r.get("country") or "", r.get("city") or "", r["hostname"]))
    print(f"# {len(rows)} active relays with LWO v1 + dedicated Shadowsocks IPv4"
          + (f" in {cc.upper()}" if cc else "") + f"  (source: {data.get('_source', API)})")
    print("# hostname             country        city               entry IPv4       SS IPv4")
    for r in rows:
        print(f"{r['hostname']:<22}{(r.get('country') or ''):<15}{(r.get('city') or ''):<19}{r['ipv4']:<17}{r['ss_ipv4'][0]}")


def main(argv):
    if len(argv) == 3 and argv[1] == "--snapshot":
        tmp = None
        try:
            data = normalize(fetch(API))
            if not any(r.get("active") for r in data["relays"]):
                raise ValueError("no active relays")
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False,
                                             dir=os.path.dirname(os.path.abspath(argv[2])),
                                             prefix=".relays-snapshot-") as output:
                tmp = output.name
                json.dump(data, output, indent=1, ensure_ascii=False)
            os.replace(tmp, argv[2])
            tmp = None
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            print(f"snapshot export failed: {exc}", file=sys.stderr)
            return 1
        finally:
            if tmp is not None:
                os.unlink(tmp)
        print(f"wrote {argv[2]}: {len(data['relays'])} relays")
        return 0
    if argv[1:2] == ["--list"]:
        data, _ = load()
        listing(data, argv[2] if len(argv) > 2 else None)
        return 0
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__)
        return 2
    data, src = load()
    key = argv[1].strip().lower()
    # the config generator may print the endpoint as an IP or as <hostname>.relays.mullvad.net
    key = key.replace(".relays.mullvad.net", "")
    for r in data["relays"]:
        if r["hostname"].lower() == key or r["ipv4"] == key or r.get("ipv6") == key:
            print(f"# source: {src}\n")
            show(r, data)
            return 0
    print(f"# no relay named {argv[1]!r} in {src}; try --list")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
