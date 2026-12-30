import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "singbox2client.py"

spec = importlib.util.spec_from_file_location("singbox2client", SCRIPT)
sbc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbc)

serve_spec = importlib.util.spec_from_file_location("tailnet_serve", ROOT / "tailnet_serve.py")
serve = importlib.util.module_from_spec(serve_spec)
serve_spec.loader.exec_module(serve)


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

    def test_custom_rule_set_urls_use_direct_download_by_default(self):
        outbounds = [
            {
                "type": "vless",
                "tag": "vless-reality",
                "server": "100.64.0.1",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"enabled": True},
            }
        ]
        urls = {
            "geosite-cn": "http://100.64.0.1:65530/tok/rule-sets/geosite-cn.srs",
            "geoip-cn": "http://100.64.0.1:65530/tok/rule-sets/geoip-cn.srs",
        }
        cfg = sbc.build_singbox_client_config(outbounds, rule_set_urls=urls)
        text = json.dumps(cfg)
        self.assertNotIn("jsdelivr", text)
        self.assertNotIn("githubusercontent", text)
        clients = {c["tag"]: c for c in cfg["http_clients"]}
        self.assertNotIn("detour", clients["rule-set-http"])
        rule_sets = {r["tag"]: r for r in cfg["route"]["rule_set"]}
        self.assertEqual(rule_sets["geosite-cn"]["url"], urls["geosite-cn"])
        self.assertEqual(rule_sets["geoip-cn"]["url"], urls["geoip-cn"])

        cfg_proxy = sbc.build_singbox_client_config(
            outbounds,
            rule_set_urls=urls,
            rule_set_detour="proxy",
        )
        self.assertEqual(cfg_proxy["http_clients"][0]["detour"], "vless-reality")

        cfg_noauto = sbc.build_singbox_client_config(
            outbounds,
            rule_set_urls=urls,
            auto_detect_interface=False,
        )
        self.assertNotIn("auto_detect_interface", cfg_noauto["route"])
        self.assertIn("auto_detect_interface", cfg["route"])

        cfg_tun_tailnet = sbc.build_singbox_client_config(
            outbounds,
            tun=True,
            rule_set_urls=urls,
            auto_detect_interface=False,
        )
        tun_inbound = cfg_tun_tailnet["inbounds"][0]
        self.assertEqual(tun_inbound["type"], "tun")
        self.assertEqual(
            tun_inbound["route_exclude_address"],
            sbc.TAILNET_EXCLUDE_ADDRESSES,
        )

        public_outbounds = [
            {
                "type": "vless",
                "tag": "vless-reality",
                "server": "203.0.113.10",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"enabled": True},
            }
        ]
        cfg_tun_public = sbc.build_singbox_client_config(public_outbounds, tun=True)
        self.assertNotIn("route_exclude_address", cfg_tun_public["inbounds"][0])

    def test_rule_set_options_from_cli_args(self):
        ns = SimpleNamespace(
            rule_set_base_url="http://100.64.0.1:65530/tok/rule-sets/",
            geosite_url=None,
            geoip_url=None,
            rule_set_detour=None,
        )
        urls, detour = sbc._rule_set_options_from_args(ns)
        self.assertEqual(
            urls,
            {
                "geosite-cn": "http://100.64.0.1:65530/tok/rule-sets/geosite-cn.srs",
                "geoip-cn": "http://100.64.0.1:65530/tok/rule-sets/geoip-cn.srs",
            },
        )
        self.assertEqual(detour, "direct")

        ns.geoip_url = "http://100.64.0.1:65530/tok/rule-sets/custom-geoip.srs"
        ns.rule_set_detour = "proxy"
        urls, detour = sbc._rule_set_options_from_args(ns)
        self.assertEqual(urls["geoip-cn"], ns.geoip_url)
        self.assertEqual(detour, "proxy")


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
            if os.name != "nt":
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


class TailscaleEndpointTests(unittest.TestCase):
    def _generate(self, td, extra):
        cmd = [
            sys.executable,
            str(SCRIPT),
            "generate",
            "--yes",
            "--tailscale",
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
        ] + extra
        return subprocess.run(cmd, cwd=td, capture_output=True, text=True)

    def test_generate_tailscale_guides_login_and_only_in_singbox_server(self):
        with tempfile.TemporaryDirectory() as td:
            res = self._generate(td, [])
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

            server = json.loads((Path(td) / "server.json").read_text())
            endpoints = server["endpoints"]
            self.assertEqual(len(endpoints), 1)
            endpoint = endpoints[0]
            self.assertEqual(endpoint["type"], "tailscale")
            self.assertEqual(endpoint["tag"], "tailscale")
            self.assertEqual(endpoint["state_directory"], "vless-reality-tailscale-state")
            self.assertNotIn("auth_key", endpoint)

            output = res.stdout + res.stderr
            self.assertIn("Waiting for authentication: https://login.tailscale.com/a/...", output)
            self.assertIn("https://login.tailscale.com/admin/settings/keys", output)
            self.assertIn("https://login.tailscale.com/admin/settings/oauth", output)
            self.assertIn("Windows", output)

            client = json.loads((Path(td) / "client.json").read_text())
            self.assertNotIn("endpoints", client)
            self.assertNotIn("endpoints", (Path(td) / "clash.yaml").read_text())

            if shutil.which("sing-box"):
                for name in ("server.json", "client.json"):
                    check = subprocess.run(
                        ["sing-box", "check", "-c", name],
                        cwd=td,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(check.returncode, 0, check.stderr + check.stdout)

    def test_tailscale_auth_key_hostname_and_state_dir(self):
        with tempfile.TemporaryDirectory() as td:
            res = self._generate(
                td,
                [
                    "--tailscale-auth-key",
                    "tskey-auth-test-123",
                    "--tailscale-hostname",
                    "test-node",
                    "--tailscale-state-dir",
                    "custom-ts-state",
                ],
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            endpoint = json.loads((Path(td) / "server.json").read_text())["endpoints"][0]
            self.assertEqual(endpoint["auth_key"], "tskey-auth-test-123")
            self.assertEqual(endpoint["hostname"], "test-node")
            self.assertEqual(
                endpoint["state_directory"],
                "custom-ts-state",
            )
            output = res.stdout + res.stderr
            self.assertIn("authenticate automatically", output)
            self.assertIn("Delete that directory", output)

    def test_command_path_quoting_for_spaces(self):
        self.assertEqual(sbc._quote_command_path(Path("server.json")), "server.json")
        self.assertEqual(
            sbc._quote_command_path(Path("C:/Program Files/sing-box/server.json")),
            '"C:/Program Files/sing-box/server.json"',
        )


class TailnetServeTests(unittest.TestCase):
    def test_bind_validation_only_allows_tailnet_or_loopback(self):
        for host in ("100.64.0.1", "127.0.0.1", "::1"):
            serve.check_private_bind(host, "--bind")
        for host in ("0.0.0.0", "::", "192.0.2.1", "8.8.8.8"):
            with self.assertRaises(SystemExit):
                serve.check_private_bind(host, "--bind")

    @unittest.skipUnless(importlib.util.find_spec("qrcode"), "qrcode not installed")
    def test_page_cards_are_folded_icons_and_scripts(self):
        state = SimpleNamespace(
            token="tok123",
            host="100.64.0.1",
            port=65530,
            name="testprof",
            rule_sets={},
        )
        html = serve.render_page(state)
        self.assertEqual(html.count('<details class="card">'), 4)
        self.assertNotIn("<details open", html)
        self.assertEqual(html.count('class="icon"'), 4)
        self.assertIn('class="qr"', html)
        self.assertIn("windows", html.lower())
        pos_windows = html.index('class="label">Windows')
        pos_mobile = html.index('class="label">Mobile devices')
        pos_unix = html.index('class="label">Unix / macOS / Linux')
        self.assertLess(pos_windows, pos_mobile)
        self.assertLess(pos_mobile, pos_unix)
        self.assertIn("Invoke-WebRequest", html)
        self.assertIn("curl.exe", html)
        self.assertIn("sing-box.exe tools fetch", html)
        self.assertIn("curl -fsSL", html)
        self.assertEqual(html.count('class="copy-btn"'), 10)
        self.assertEqual(html.count('class="code-box"'), 10)
        self.assertEqual(html.count('<div class="code-box"><div class="code-head">'), 10)
        self.assertIn("schtasks /Create", html)
        self.assertIn("(Get-Command sing-box.exe -ErrorAction Stop).Source", html)
        self.assertNotIn("Resolve-Path sing-box.exe", html)
        self.assertIn("AllowStartIfOnBatteries", html)
        self.assertIn("DontStopIfGoingOnBatteries", html)
        self.assertEqual(html.count("/RL HIGHEST"), 3)
        self.assertIn("Task Scheduler, run as Administrator", html)
        self.assertNotIn("Tailscale-only page", html)
        self.assertIn("Task Scheduler", html)
        self.assertIn("systemctl --user enable --now sing-box.service", html)
        self.assertIn("systemd user service", html)
        self.assertEqual(html.count('<details class="more-cmds">'), 2)
        self.assertNotIn('<details class="more-cmds" open', html)
        self.assertEqual(html.count("More commands"), 2)
        self.assertLess(
            html.index("PowerShell (persistent, Task Scheduler, run as Administrator)"),
            html.index("PowerShell (Invoke-WebRequest)"),
        )
        self.assertLess(
            html.index("Linux (persistent, systemd user service)"),
            html.index("Shell (curl)"),
        )
        self.assertNotIn("code-wrap", html)
        self.assertNotIn("position:absolute", html)
        self.assertNotIn(".\\sing-box.exe", html)
        self.assertNotIn(".\\client-singbox.json", html)
        self.assertIn("navigator.clipboard", html)
        self.assertIn('execCommand("copy")', html)
        self.assertIn('id="tun-toggle"', html)
        self.assertIn("client-singbox-tun.json", html)
        self.assertIn("client-clash-tun.yaml", html)
        self.assertIn("data-tun=", html)
        self.assertEqual(html.count("qr-grid mixed-qrs"), 1)
        self.assertEqual(html.count("qr-grid tun-qrs"), 1)
        self.assertIn("body.tun-mode", html)
        self.assertIn("applyMode", html)
        bash_cmd = serve._code_block("Bash (process substitution)", "sing-box run -c <(curl -fsSL 'x')")
        self.assertIn("&lt;(curl -fsSL", bash_cmd)
        self.assertIn("/tok123/client-singbox.json", html)
        self.assertIn("/tok123/client-clash.yaml", html)
        self.assertIn("/tok123/rule-sets", html)
        self.assertIn('addEventListener("pageshow"', html)
        self.assertTrue(html.lstrip().startswith("<!doctype html>"))


if __name__ == "__main__":
    unittest.main()
