import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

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

    def test_tun_google_ipv6_override_rule(self):
        def ob(tag):
            return {
                "type": "vless",
                "tag": tag,
                "server": "203.0.113.10",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"enabled": True},
            }

        google_ipv6 = "2001:db8::1234"
        expected_rule_base = {
            "domain_suffix": ["google.com"],
            "action": "route",
            "override_address": google_ipv6,
        }

        for outbounds, expected_tag in (
            ([ob("vless-reality")], "vless-reality"),
            ([ob("node-a"), ob("node-b")], "proxy"),
        ):
            with self.subTest(tags=[o["tag"] for o in outbounds]):
                cfg = sbc.build_singbox_client_config(
                    outbounds, tun=True, google_ipv6_override=google_ipv6,
                )
                rules = cfg["route"]["rules"]
                expected_rule = dict(expected_rule_base, outbound=expected_tag)
                self.assertEqual(
                    rules[:2],
                    [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}],
                )
                self.assertEqual(rules[2], expected_rule)
                self.assertEqual(rules[3:], [
                    {"ip_is_private": True, "outbound": "direct"},
                    {"rule_set": "geosite-cn", "outbound": "direct"},
                    {"rule_set": "geoip-cn", "outbound": "direct"},
                ])

        mixed_cfg = sbc.build_singbox_client_config(
            [ob("vless-reality")], tun=False, google_ipv6_override=google_ipv6,
        )
        self.assertFalse(any("override_address" in r for r in mixed_cfg["route"]["rules"]))

        tun_cfg_without_override = sbc.build_singbox_client_config(
            [ob("vless-reality")], tun=True,
        )
        self.assertFalse(any("override_address" in r for r in tun_cfg_without_override["route"]["rules"]))

    def test_google_ipv6_override_must_be_valid_ipv6(self):
        outbound = {
            "type": "vless",
            "tag": "vless-reality",
            "server": "203.0.113.10",
            "server_port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
            "tls": {"enabled": True},
        }
        with self.assertRaisesRegex(ValueError, "valid IPv6 address"):
            sbc.build_singbox_client_config(
                [outbound], tun=True, google_ipv6_override="not-an-ip",
            )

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


class ClientTailscaleTests(unittest.TestCase):
    def _outbounds(self):
        return [
            {
                "type": "vless",
                "tag": "ts-node",
                "server": "100.64.0.5",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
            },
            {
                "type": "vless",
                "tag": "public-node",
                "server": "203.0.113.10",
                "server_port": 443,
                "uuid": "22222222-2222-4222-8222-222222222222",
            },
        ]

    def test_client_tailscale_builder_bootstrap_and_tun_share_cache(self):
        outbounds = self._outbounds()
        urls = {
            "geosite-cn": "http://100.64.0.1:65530/tok/rule-sets/geosite-cn.srs",
            "geoip-cn": "http://100.64.0.1:65530/tok/rule-sets/geoip-cn.srs",
        }
        cfgs = {}
        for tun, suffix in ((False, "bootstrap"), (True, "tun")):
            with self.subTest(tun=tun):
                cfg = sbc.build_singbox_client_config(
                    outbounds,
                    tun=tun,
                    rule_set_urls=urls,
                    rule_set_detour="ts-ep",
                    client_tailscale={
                        "tag": "ts-ep",
                        "state_directory": f"s2c-ts-{suffix}",
                        "hostname": f"phone-{suffix}",
                        "auth_key": "tskey-auth-unit-test",
                    },
                    rule_set_cache_file="s2c-rules-cache.db",
                )
                cfgs[tun] = cfg
                ep = cfg["endpoints"][0]
                self.assertEqual(ep["type"], "tailscale")
                self.assertEqual(ep["tag"], "ts-ep")
                self.assertEqual(ep["state_directory"], f"s2c-ts-{suffix}")
                self.assertEqual(ep["hostname"], f"phone-{suffix}")
                self.assertEqual(ep["auth_key"], "tskey-auth-unit-test")
                self.assertFalse(ep["ephemeral"])
                self.assertNotIn("detour", ep)
                self.assertEqual(
                    cfg["experimental"]["cache_file"],
                    {"enabled": True, "path": "s2c-rules-cache.db"},
                )
                self.assertNotIn("cache_id", cfg["experimental"]["cache_file"])

                obs = {o["tag"]: o for o in cfg["outbounds"] if "tag" in o}
                self.assertEqual(obs["ts-node"]["detour"], "ts-ep")
                self.assertNotIn("detour", obs["public-node"])

                clients = {c["tag"]: c for c in cfg["http_clients"]}
                self.assertEqual(clients["rule-set-http"]["detour"], "ts-ep")

                rules = cfg["route"]["rules"]
                ts_rule = {
                    "ip_cidr": sbc.TAILNET_EXCLUDE_ADDRESSES,
                    "action": "route",
                    "outbound": "ts-ep",
                }
                self.assertIn(ts_rule, rules)
                self.assertLess(rules.index(ts_rule), next(i for i, r in enumerate(rules) if r.get("ip_is_private")))

                if tun:
                    self.assertEqual(cfg["inbounds"][0]["type"], "tun")
                    self.assertNotIn("route_exclude_address", cfg["inbounds"][0])
                else:
                    self.assertEqual(cfg["inbounds"][0]["type"], "mixed")

                if shutil.which("sing-box"):
                    with tempfile.TemporaryDirectory() as td:
                        p = Path(td) / "client.json"
                        p.write_text(json.dumps(cfg))
                        res = subprocess.run(
                            ["sing-box", "check", "-c", str(p)],
                            capture_output=True,
                            text=True,
                        )
                        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

        # Identical cache file path, cache_id (absent), rule-set tags and URLs for cache sharing.
        self.assertEqual(
            cfgs[False]["experimental"]["cache_file"],
            cfgs[True]["experimental"]["cache_file"],
        )
        self.assertEqual(cfgs[False]["route"]["rule_set"], cfgs[True]["route"]["rule_set"])
        # Caller's outbound dicts are not mutated.
        self.assertNotIn("detour", outbounds[0])

    def test_client_tailscale_disabled_preserves_defaults(self):
        outbounds = self._outbounds()[:1]
        cfg = sbc.build_singbox_client_config(outbounds, tun=True)
        self.assertNotIn("endpoints", cfg)
        self.assertNotIn("experimental", cfg)
        self.assertEqual(
            cfg["inbounds"][0]["route_exclude_address"],
            sbc.TAILNET_EXCLUDE_ADDRESSES,
        )

    def test_cli_convert_client_tailscale_uses_env_auth_key(self):
        with tempfile.TemporaryDirectory() as td:
            server_cfg = {
                "inbounds": [{
                    "type": "vless",
                    "tag": "vless-in",
                    "listen": "::",
                    "listen_port": 443,
                    "users": [{"uuid": "11111111-1111-4111-8111-111111111111"}],
                    "tls": {"enabled": True, "server_name": "example.com"},
                }]
            }
            server_path = Path(td) / "server.json"
            server_path.write_text(json.dumps(server_cfg))
            client_path = Path(td) / "client.json"
            clash_path = Path(td) / "client.yaml"
            auth_key = "tskey-auth-env-secret-999"
            env = dict(os.environ, SINGBOX2CLIENT_TS_AUTH_KEY=auth_key)
            res = subprocess.run(
                [
                    sys.executable, str(SCRIPT), "convert", str(server_path),
                    "--host", "100.64.0.8",
                    "--client-tailscale",
                    "--client-tailscale-state-dir", "s2c-ts-bootstrap",
                    "--client-tailscale-hostname", "phone-bootstrap",
                    "--rule-set-base-url", "http://100.64.0.8:8080/tok/rule-sets",
                    "--rule-set-detour", "ts-ep",
                    "--rule-set-cache-file", "s2c-rules-cache.db",
                    "--tun",
                    "--singbox-out", str(client_path),
                    "--clash-out", str(clash_path),
                    "--no-serve",
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertNotIn(auth_key, res.stdout)
            self.assertNotIn(auth_key, res.stderr)
            cfg = json.loads(client_path.read_text())
            ep = cfg["endpoints"][0]
            self.assertEqual(ep["auth_key"], auth_key)
            self.assertEqual(ep["state_directory"], "s2c-ts-bootstrap")
            self.assertEqual(ep["hostname"], "phone-bootstrap")
            self.assertEqual(cfg["outbounds"][0]["detour"], "ts-ep")
            self.assertEqual(cfg["experimental"]["cache_file"]["path"], "s2c-rules-cache.db")

    def test_rule_set_detour_ts_ep_requires_client_tailscale(self):
        with tempfile.TemporaryDirectory() as td:
            server_path = Path(td) / "server.json"
            server_path.write_text(json.dumps({
                "inbounds": [{
                    "type": "vless",
                    "tag": "vless-in",
                    "listen_port": 443,
                    "users": [{"uuid": "11111111-1111-4111-8111-111111111111"}],
                }]
            }))
            env = {k: v for k, v in os.environ.items() if k != "SINGBOX2CLIENT_TS_AUTH_KEY"}
            res = subprocess.run(
                [
                    sys.executable, str(SCRIPT), "convert", str(server_path),
                    "--rule-set-detour", "ts-ep",
                    "--singbox-out", str(Path(td) / "c.json"),
                    "--no-serve",
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("requires --client-tailscale", res.stderr)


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
        self.assertIn("Step 1", html)
        self.assertIn("Step 2", html)

    def test_tailscale_hostname_sanitizes_label(self):
        self.assertEqual(serve._tailscale_hostname("My Phone_tun"), "my-phone-tun")
        self.assertEqual(serve._tailscale_hostname("***"), "singbox-client")
        self.assertLessEqual(len(serve._tailscale_hostname("a" * 100)), 63)

    def test_oauth_minter_caches_token_and_mints_expected_key_payload(self):
        calls = []

        class FakeResp:
            def __init__(self, payload):
                self.payload = json.dumps(payload).encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return self.payload

        def fake_urlopen(req, timeout=0):
            calls.append(req)
            if req.full_url.endswith("/oauth/token"):
                return FakeResp({"access_token": "oauth-token-1", "expires_in": 3600})
            self.assertTrue(req.full_url.endswith("/tailnet/-/keys"))
            return FakeResp({"key": f"tskey-auth-minted-{len(calls)}"})

        minter = serve.TailscaleKeyMinter(
            "cid", "csecret", ["tag:phone"], expiry_seconds=900, api_base="https://api.example.test/v2"
        )
        with mock.patch.object(serve.urllib.request, "urlopen", side_effect=fake_urlopen):
            k1 = minter.mint_auth_key()
            k2 = minter.mint_auth_key()

        self.assertEqual(k1, "tskey-auth-minted-2")
        self.assertEqual(k2, "tskey-auth-minted-3")
        self.assertEqual(len(calls), 3)
        token_req = calls[0]
        self.assertEqual(token_req.full_url, "https://api.example.test/v2/oauth/token")
        form = urllib.parse.parse_qs(token_req.data.decode("utf-8"))
        self.assertEqual(form["grant_type"], ["client_credentials"])
        self.assertEqual(form["client_id"], ["cid"])
        self.assertEqual(form["client_secret"], ["csecret"])

        key_req = calls[1]
        self.assertEqual(key_req.get_header("Authorization"), "Bearer oauth-token-1")
        body = json.loads(key_req.data.decode("utf-8"))
        self.assertEqual(body["expirySeconds"], 900)
        create = body["capabilities"]["devices"]["create"]
        self.assertEqual(create, {
            "reusable": False,
            "ephemeral": False,
            "preauthorized": True,
            "tags": ["tag:phone"],
        })

        # Expired cached token triggers a fresh OAuth token fetch.
        minter._token_expires_at = time.time() - 1
        with mock.patch.object(serve.urllib.request, "urlopen", side_effect=fake_urlopen):
            minter.mint_auth_key()
        self.assertTrue(calls[-2].full_url.endswith("/oauth/token"))

    def test_main_requires_oauth_settings_and_valid_expiry(self):
        base = ["--bind", "127.0.0.1", "--port", "65530", "--tailscale-tags", "tag:phone"]
        with mock.patch.dict(os.environ, {}, clear=False):
            for key in ("TS_OAUTH_CLIENT_ID", "TS_OAUTH_CLIENT_SECRET", "TS_TAGS"):
                os.environ.pop(key, None)
            with self.assertRaises(SystemExit) as cm:
                serve.main(base)
            self.assertIn("Tailscale OAuth credentials", str(cm.exception))

            creds = [
                "--tailscale-oauth-client-id", "cid",
                "--tailscale-oauth-client-secret", "secret",
                "--tailscale-key-expiry-seconds", "30",
            ]
            with self.assertRaises(SystemExit) as cm:
                serve.main(base + creds)
            self.assertIn("expiry", str(cm.exception))

    def _make_tailnet_state(self, td, minter, name="Test Phone"):
        cfg = {
            "inbounds": [{
                "type": "vless",
                "tag": "vless-in",
                "listen": "::",
                "listen_port": 443,
                "users": [{"uuid": "11111111-1111-4111-8111-111111111111"}],
                "tls": {"enabled": True, "server_name": "example.com"},
            }]
        }
        cfg_path = Path(td) / "server.json"
        cfg_path.write_text(json.dumps(cfg))
        httpd = serve.Server(("127.0.0.1", 0), serve.Handler)
        port = httpd.server_address[1]
        args = serve.parse_args([
            "--bind", "127.0.0.1",
            "--host", "100.64.0.1",
            "--port", str(port),
            "--config", str(cfg_path),
            "--script", str(SCRIPT),
            "--token", "tok123",
            "--name", name,
        ])
        state = serve.TailnetState(args, {}, minter=minter)
        httpd.state = state
        return httpd

    def test_serve_generated_singbox_embeds_minted_key_and_shared_cache(self):
        class StubMinter:
            def __init__(self):
                self.calls = 0

            def mint_auth_key(self):
                self.calls += 1
                return f"tskey-auth-e2e-{self.calls}"

        with tempfile.TemporaryDirectory() as td:
            minter = StubMinter()
            httpd = self._make_tailnet_state(td, minter)
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{httpd.server_address[1]}/tok123"
            try:
                with urllib.request.urlopen(f"{base}/client-singbox.json", timeout=60) as r:
                    boot = json.loads(r.read().decode("utf-8"))
                with urllib.request.urlopen(f"{base}/client-singbox-tun.json", timeout=60) as r:
                    tun = json.loads(r.read().decode("utf-8"))
                with urllib.request.urlopen(f"{base}/client-clash.yaml", timeout=60) as r:
                    clash_text = r.read().decode("utf-8")
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=5)

        self.assertEqual(minter.calls, 2)
        boot_ep = boot["endpoints"][0]
        tun_ep = tun["endpoints"][0]
        self.assertEqual(boot_ep["auth_key"], "tskey-auth-e2e-1")
        self.assertEqual(tun_ep["auth_key"], "tskey-auth-e2e-2")
        self.assertEqual(boot_ep["state_directory"], "s2c-ts-bootstrap")
        self.assertEqual(tun_ep["state_directory"], "s2c-ts-tun")
        self.assertNotEqual(boot_ep["hostname"], tun_ep["hostname"])
        self.assertEqual(boot_ep["hostname"], "test-phone-bootstrap")
        self.assertEqual(tun_ep["hostname"], "test-phone-tun")

        self.assertEqual(boot["outbounds"][0]["server"], "100.64.0.1")
        self.assertEqual(boot["outbounds"][0]["detour"], "ts-ep")
        self.assertEqual(boot["http_clients"][0]["detour"], "ts-ep")
        self.assertEqual(tun["http_clients"][0]["detour"], "ts-ep")

        # Shared persistent rule-set cache and identical remote rule-set URLs/tags.
        self.assertEqual(
            boot["experimental"]["cache_file"],
            {"enabled": True, "path": "s2c-rules-cache.db"},
        )
        self.assertEqual(tun["experimental"]["cache_file"], boot["experimental"]["cache_file"])
        self.assertEqual(boot["route"]["rule_set"], tun["route"]["rule_set"])
        self.assertIn("http://100.64.0.1:", boot["route"]["rule_set"][0]["url"])
        self.assertNotIn("route_exclude_address", tun["inbounds"][0])

        # Clash configs still work and never mint Tailscale keys.
        self.assertIn("proxies:", clash_text)
        self.assertNotIn("tskey-auth", clash_text)

    def test_serve_generated_passes_auth_key_via_env_not_argv_and_handles_mint_failure(self):
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = kwargs.get("env") or {}
            sb_out = Path(cmd[cmd.index("--singbox-out") + 1])
            sb_out.write_text('{"ok": true}')
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        minter = SimpleNamespace(mint_auth_key=lambda: "tskey-auth-argv-check")
        with tempfile.TemporaryDirectory() as td:
            httpd = self._make_tailnet_state(td, minter)
            handler = serve.Handler.__new__(serve.Handler)
            handler.server = httpd
            sent = []
            handler._send = lambda status, body, ct, extra_headers=None: sent.append((status, body, ct))
            try:
                with mock.patch.object(serve.subprocess, "run", side_effect=fake_run):
                    handler._serve_generated("singbox-tun")
            finally:
                httpd.server_close()

        self.assertEqual(sent[0][0], 200)
        self.assertEqual(captured["env"].get("SINGBOX2CLIENT_TS_AUTH_KEY"), "tskey-auth-argv-check")
        self.assertTrue(all("tskey-auth-argv-check" not in str(part) for part in captured["cmd"]))
        self.assertIn("--client-tailscale", captured["cmd"])
        self.assertIn("--client-tailscale-state-dir", captured["cmd"])
        self.assertIn("s2c-ts-tun", captured["cmd"])
        detour_idx = captured["cmd"].index("--rule-set-detour")
        self.assertEqual(captured["cmd"][detour_idx + 1], "ts-ep")

        # Mint failure returns 502 and never spawns the converter.
        failing_minter = SimpleNamespace(
            mint_auth_key=lambda: (_ for _ in ()).throw(RuntimeError("oauth secret exploded"))
        )
        with tempfile.TemporaryDirectory() as td:
            httpd = self._make_tailnet_state(td, failing_minter)
            try:
                handler = serve.Handler.__new__(serve.Handler)
                handler.server = httpd
                sent = []
                handler._send = lambda status, body, ct, extra_headers=None: sent.append((status, body, ct))
                with mock.patch.object(serve.subprocess, "run", side_effect=AssertionError("must not run")):
                    handler._serve_generated("singbox")
            finally:
                httpd.server_close()
        self.assertEqual(sent[0][0], 502)
        self.assertNotIn(b"oauth secret exploded", sent[0][1])


if __name__ == "__main__":
    unittest.main()
