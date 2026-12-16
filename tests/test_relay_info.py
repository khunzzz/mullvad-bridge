import importlib.util
import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("relay_info", ROOT / "relay-info.py")
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)


class SnapshotTest(unittest.TestCase):
    def test_private_export(self):
        raw = {"locations": {}, "wireguard": {"relays": [{
            "hostname": "xx-demo-001", "active": True, "ipv4_addr_in": "192.0.2.1",
            "public_key": "fixture", "location": "xx-test",
        }], "port_ranges": [], "shadowsocks_port_ranges": []}}
        with tempfile.TemporaryDirectory() as d, patch.object(relay, "fetch", return_value=raw):
            dest = Path(d) / "out.json"
            dest.write_text("old")
            dest.chmod(0o644)
            self.assertEqual(relay.main(["tool", "--snapshot", str(dest)]), 0)
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
            self.assertEqual(json.loads(dest.read_text())["relays"][0]["ipv4"], "192.0.2.1")

    def test_failed_download_never_exports_stale_data(self):
        with tempfile.TemporaryDirectory() as d, patch.object(relay, "fetch", side_effect=OSError("offline")):
            dest = Path(d) / "out.json"
            dest.write_text('{"port_ranges": [], "relays": []}')
            with patch.object(relay, "SNAP", str(dest)):
                self.assertNotEqual(relay.main(["tool", "--snapshot", str(dest)]), 0)
            self.assertEqual(dest.read_text(), '{"port_ranges": [], "relays": []}')

    def test_show_does_not_print_quic_auth(self):
        import io
        from contextlib import redirect_stdout

        entry = {"hostname": "xx-demo-001", "ipv4": "192.0.2.1", "active": True,
                 "public_key": "fixture", "ss_ipv4": [], "quic": {
                     "domain": "demo.invalid", "token": "demo-only", "addr_in": ["192.0.2.2"]}}
        out = io.StringIO()
        with redirect_stdout(out):
            relay.show(entry, {"port_ranges": [], "shadowsocks_port_ranges": []})
        self.assertNotIn("demo-only", out.getvalue())
        self.assertIn("--auth-stdin", out.getvalue())

    def test_native_cache_lookup(self):
        snapshot = {"relays": [{"hostname": "xx-demo-001", "ipv4": "192.0.2.1",
                                "features": None, "ss_ipv4": None, "active": True,
                                "public_key": "fixture"}], "port_ranges": [],
                    "shadowsocks_port_ranges": []}
        with patch.object(relay, "load", return_value=(snapshot, "cache")):
            self.assertEqual(relay.main(["tool", "xx-demo-002"]), 1)
            self.assertEqual(relay.main(["tool", "--list"]), 0)
            self.assertEqual(relay.main(["tool", "xx-demo-001"]), 0)
