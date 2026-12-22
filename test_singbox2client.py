import importlib.util
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "singbox2client.py"

spec = importlib.util.spec_from_file_location("singbox2client", SCRIPT)
sbc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbc)


class ClientConfigTests(unittest.TestCase):
    def _build(self, outbounds):
        return sbc.build_singbox_client_config(outbounds, tun=False)

    def _assert_config(self, cfg, proxy_tag):
        text = json.dumps(cfg)
        self.assertNotIn("8.8.8.8", text)
        self.assertNotIn("223.5.5.5", text)
        self.assertNotIn("download_detour", text)

        servers = {s["tag"]: s for s in cfg["dns"]["servers"]}
        self.assertEqual(servers["dns-cn"]["type"], "https")
        self.assertEqual(servers["dns-cn"]["server"], "1.12.12.12")
        self.assertEqual(servers["dns-cn"]["path"], "/dns-query")
        self.assertEqual(servers["dns-remote"]["type"], "https")
        self.assertEqual(servers["dns-remote"]["server"], "1.1.1.1")
        self.assertEqual(servers["dns-remote"]["detour"], proxy_tag)
        self.assertEqual(cfg["dns"]["final"], "dns-remote")
        self.assertEqual(cfg["dns"]["strategy"], "ipv4_only")
        self.assertEqual(cfg["dns"]["rules"], [{"rule_set": "geosite-cn", "server": "dns-cn"}])
        self.assertEqual(cfg["route"]["default_domain_resolver"], "dns-cn")

        clients = {c["tag"]: c for c in cfg["http_clients"]}
        self.assertEqual(clients["rule-set-http"]["detour"], proxy_tag)

        rule_sets = {r["tag"]: r for r in cfg["route"]["rule_set"]}
        expected = {
            "geosite-cn": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs",
            "geoip-cn": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
        }
        for tag, url in expected.items():
            rs = rule_sets[tag]
            self.assertEqual(rs["type"], "remote")
            self.assertEqual(rs["format"], "binary")
            self.assertEqual(rs["url"], url)
            self.assertEqual(rs["http_client"], "rule-set-http")
            self.assertNotIn("download_detour", rs)

    def test_dns_and_rule_set_download_use_proxy_for_both_modes(self):
        outbounds = [
            {
                "type": "vless",
                "tag": "vless-reality",
                "server": "203.0.113.10",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"enabled": True, "reality": {"enabled": True, "public_key": "x", "short_id": "y"}},
            }
        ]
        for tun in (False, True):
            with self.subTest(tun=tun):
                cfg = sbc.build_singbox_client_config(outbounds, tun=tun)
                self._assert_config(cfg, "vless-reality")
                self.assertEqual(cfg["route"]["final"], "vless-reality")
                inbound_type = cfg["inbounds"][0]["type"]
                self.assertEqual(inbound_type, "tun" if tun else "mixed")

    def test_multiple_outbounds_use_selector_proxy(self):
        def ob(tag):
            return {
                "type": "vless",
                "tag": tag,
                "server": "203.0.113.10",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"enabled": True},
            }

        cfg = self._build([ob("node-a"), ob("node-b")])
        self._assert_config(cfg, "proxy")
        self.assertEqual(cfg["route"]["final"], "proxy")


class QRImportTests(unittest.TestCase):
    def test_qr_import_link_fetches_served_configs(self):
        with tempfile.TemporaryDirectory() as td:
            sb_path = Path(td) / "client-singbox.json"
            clash_path = Path(td) / "client-clash.yaml"
            sb_path.write_text('{"log": {"level": "info"}}\n')
            clash_path.write_text("proxies:\n  - name: test\n")

            sb_route, clash_route, routes = sbc.make_serve_routes(sb_path, clash_path)
            httpd = sbc.serve_configs(routes, "127.0.0.1", 0)
            try:
                port = httpd.server_address[1]
                config_url = f"http://127.0.0.1:{port}{sb_route}"
                clash_url = f"http://127.0.0.1:{port}{clash_route}"

                link = sbc.build_sfa_import_link(config_url, "unit-test-profile")
                parsed = urllib.parse.urlsplit(link)
                self.assertEqual(parsed.scheme, "sing-box")
                self.assertEqual(parsed.netloc, "import-remote-profile")
                query = urllib.parse.parse_qs(parsed.query)
                self.assertEqual(query["url"], [config_url])
                self.assertEqual(parsed.fragment, "unit-test-profile")

                fetched = urllib.request.urlopen(query["url"][0], timeout=5).read()
                self.assertEqual(fetched, sb_path.read_bytes())
                clash_fetched = urllib.request.urlopen(clash_url, timeout=5).read()
                self.assertEqual(clash_fetched, clash_path.read_bytes())
            finally:
                httpd.shutdown()
                httpd.server_close()


class GenerateCLITests(unittest.TestCase):
    def test_generate_writes_fresh_secrets_and_0600_config(self):
        with tempfile.TemporaryDirectory() as td:
            cmd = [
                sys.executable,
                str(SCRIPT),
                "generate",
                "--yes",
                "--protocol",
                "vless-reality",
                "--host",
                "203.0.113.10",
                "--server-out",
                "server.json",
                "--singbox-out",
                "client.json",
                "--clash-out",
                "clash.yaml",
                "--no-serve",
            ]
            first = subprocess.run(cmd, cwd=td, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr + first.stdout)

            server_path = Path(td) / "server.json"
            self.assertEqual(stat.S_IMODE(server_path.stat().st_mode), 0o600)
            server = json.loads(server_path.read_text())
            inbound = server["inbounds"][0]
            reality = inbound["tls"]["reality"]
            self.assertEqual(len(reality["short_id"][0]), 16)

            client_path = Path(td) / "client.json"
            client = json.loads(client_path.read_text())
            outbound = next(o for o in client["outbounds"] if o.get("type") == "vless")
            self.assertEqual(outbound["uuid"], inbound["users"][0]["uuid"])
            self.assertEqual(
                outbound["tls"]["reality"]["public_key"],
                sbc.derive_reality_public_key(reality["private_key"]),
            )
            self.assertEqual(outbound["server"], "203.0.113.10")

            if shutil.which("sing-box"):
                for path in (server_path, client_path):
                    res = subprocess.run(
                        ["sing-box", "check", "-c", str(path)],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

            second = subprocess.run(cmd + ["--force"], cwd=td, capture_output=True, text=True)
            self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
            server2 = json.loads(server_path.read_text())
            second_reality = server2["inbounds"][0]["tls"]["reality"]
            self.assertNotEqual(second_reality["private_key"], reality["private_key"])
            self.assertNotEqual(second_reality["short_id"], reality["short_id"])
            self.assertNotEqual(server2["inbounds"][0]["users"][0]["uuid"], inbound["users"][0]["uuid"])


if __name__ == "__main__":
    unittest.main()
