#!/usr/bin/env python3
"""
singbox2client.py - convert sing-box SERVER config to client artifacts.

Supports inbound types: vless, hysteria2
Outputs:
  - share links (vless://, hy2://) + terminal QR (ASCII/Unicode)
  - Clash/Mihomo YAML proxy config
  - sing-box client JSON (for `sing-box check` / import)

Reuses system tools: sing-box (check), python qrcode (terminal QR), PyYAML.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import socket
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from copy import deepcopy
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

# ------------------------- small utils -------------------------

def eprint(*a):
    print(*a, file=sys.stderr)


def b64url(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def first(x, default=None):
    if isinstance(x, list):
        return x[0] if x else default
    return x if x is not None else default


def ensure_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def load_json(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"[error] config not found: {p}")
    with p.open() as f:
        return json.load(f)


def find_server_config(arg: str | None) -> str:
    if arg:
        return arg
    candidates = [
        "server.json",
        "config.json",
        "/etc/sing-box/config.json",
        "/usr/local/etc/sing-box/config.json",
        "/etc/sing-box/config.json.bak",
    ]
    for c in candidates:
        if Path(c).exists():
            eprint(f"[info] auto-detected server config: {c}")
            return c
    raise SystemExit("[error] no server config specified and none auto-detected (tried ./server.json, ./config.json, /etc/sing-box/config.json)")


def dump_json(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"


# ------------------------- host resolution -------------------------

def fetch_public_ip() -> str:
    services = [
        "https://api.ipify.org",
        "https://api4.my-ip.io/ip",
        "https://checkip.amazonaws.com",
        "https://icanhazip.com",
    ]
    for url in services:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                ip = resp.read().decode().strip()
                if ip:
                    eprint(f"[info] auto-detected public IP: {ip} (via {url})")
                    return ip
        except Exception:
            continue
    raise SystemExit("[error] cannot determine server host; pass --host")


def resolve_host(cfg: dict, cli_host: str | None) -> str:
    if cli_host:
        return cli_host
    # try common top-level keys (user said "read from server config input")
    for k in ("server_address", "server", "host", "public_ip", "domain"):
        v = cfg.get(k)
        if isinstance(v, str) and v and v not in ("0.0.0.0", "::", ""):
            eprint(f"[info] using host from config field '{k}': {v}")
            return v
    # try inbound-level hint
    for ib in cfg.get("inbounds", []):
        for k in ("server", "server_name", "domain"):
            v = ib.get(k)
            if isinstance(v, str) and v and v not in ("0.0.0.0", "::", ""):
                eprint(f"[info] using host from inbound field '{k}': {v}")
                return v
        listen = ib.get("listen")
        if isinstance(listen, str) and listen not in ("", "0.0.0.0", "::", "::1", "127.0.0.1"):
            eprint(f"[info] using host from inbound.listen: {listen}")
            return listen
    eprint("[warn] no host found in config; falling back to public IP detection")
    return fetch_public_ip()


# ------------------------- reality helpers -------------------------

def _b64url_raw(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64url_decode_raw(s: str) -> bytes:
    s = s.strip().replace('+', '-').replace('/', '_')
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def derive_reality_public_key(private_key: str) -> str:
    """Derive X25519 public key (base64url, no padding) from sing-box reality private key."""
    if not private_key:
        return ""
    raw = _b64url_decode_raw(private_key)
    # try cryptography
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = X25519PrivateKey.from_private_bytes(raw)
        pub = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return _b64url_raw(pub)
    except Exception:
        pass
    # try pynacl
    try:
        from nacl.public import PrivateKey
        pk = PrivateKey(raw)
        return _b64url_raw(bytes(pk.public_key))
    except Exception:
        pass
    eprint("[warn] cannot derive reality public key (need cryptography or pynacl); leave empty")
    return ""


def normalize_short_id(sid) -> str:
    if isinstance(sid, list):
        # pick first non-empty, else first
        for x in sid:
            if str(x).strip():
                return str(x).strip()
        return str(sid[0]) if sid else ""
    return "" if sid is None else str(sid)


# ------------------------- TLS extraction -------------------------

def extract_tls(inbound: dict) -> dict:
    tls = inbound.get("tls") or {}
    if not tls.get("enabled"):
        return {"enabled": False}
    out = {"enabled": True}
    sni = tls.get("server_name") or tls.get("sni") or ""
    # reality handshake server can be a hint but not the SNI
    alpn = tls.get("alpn")
    if sni:
        out["server_name"] = sni
    if alpn:
        out["alpn"] = alpn
    reality = tls.get("reality") or {}
    if reality.get("enabled"):
        pub = reality.get("public_key") or ""
        if not pub and reality.get("private_key"):
            pub = derive_reality_public_key(reality["private_key"])
            if pub:
                reality.setdefault("_derived_public_key", pub)
                if not reality.get("_pubkey_logged"):
                    eprint("[info] derived reality public_key from private_key")
                    reality["_pubkey_logged"] = True
        short_id = normalize_short_id(reality.get("short_id", ""))
        rsni = sni or (reality.get("handshake") or {}).get("server", "")
        out["server_name"] = rsni
        out["reality"] = {"enabled": True, "public_key": pub, "short_id": short_id}
        utls = tls.get("utls") or {}
        fp = utls.get("fingerprint") or "chrome"
        out["utls"] = {"enabled": True, "fingerprint": fp}
    else:
        out["reality"] = {"enabled": False}
        if tls.get("insecure") is True:
            out["insecure"] = True
        utls = tls.get("utls") or {}
        if utls.get("enabled") and utls.get("fingerprint"):
            out["utls"] = {"enabled": True, "fingerprint": utls["fingerprint"]}
    return out

# ------------------------- share-link builders -------------------------

def _tls_params_for_link(tls: dict) -> dict:
    p = {}
    if not tls.get("enabled"):
        return p
    if tls.get("server_name"):
        p["sni"] = tls["server_name"]
    alpn = tls.get("alpn")
    if alpn:
        p["alpn"] = ",".join(alpn) if isinstance(alpn, list) else str(alpn)
    reality = tls.get("reality") or {}
    if reality.get("enabled"):
        p["security"] = "reality"
        if reality.get("public_key"):
            p["pbk"] = reality["public_key"]
        if reality.get("short_id"):
            p["sid"] = reality["short_id"]
        fp = ((tls.get("utls") or {}).get("fingerprint")) or "chrome"
        p["fp"] = fp
    else:
        p["security"] = "tls"
        if tls.get("insecure"):
            p["allowInsecure"] = "1"
        fp = ((tls.get("utls") or {}).get("fingerprint"))
        if fp:
            p["fp"] = fp
    return p


def _transport_params(transport: dict) -> dict:
    p = {}
    ttype = (transport or {}).get("type", "tcp")
    if not ttype or ttype == "tcp":
        p["type"] = "tcp"
        return p
    p["type"] = ttype
    if ttype == "ws":
        if transport.get("path"):
            p["path"] = transport["path"]
        headers = transport.get("headers") or {}
        host = headers.get("Host") or headers.get("host")
        if host:
            p["host"] = host
    elif ttype == "grpc":
        if transport.get("service_name"):
            p["serviceName"] = transport["service_name"]
        if transport.get("service_name") is None and transport.get("serviceName"):
            p["serviceName"] = transport["serviceName"]
    elif ttype == "httpupgrade":
        if transport.get("path"):
            p["path"] = transport["path"]
        if transport.get("host"):
            p["host"] = transport["host"]
    return p


def build_vless_link(ib: dict, host: str, tag: str) -> str:
    users = ib.get("users") or []
    user = users[0] if users else {}
    uuid = user.get("uuid", "")
    port = ib.get("listen_port", ib.get("port", 443))
    params = {"encryption": "none"}
    flow = user.get("flow")
    if flow:
        params["flow"] = flow
    tls = extract_tls(ib)
    params.update(_tls_params_for_link(tls))
    transport = ib.get("transport") or {}
    params.update(_transport_params(transport))
    return f"vless://{uuid}@{host}:{port}?{urlencode(params)}#{quote(tag)}"


def build_hysteria2_link(ib: dict, host: str, tag: str) -> str:
    users = ib.get("users") or []
    password = (users[0].get("password") if users else None) or ib.get("password", "")
    port = ib.get("listen_port", ib.get("port", 443))
    params = {}
    tls = extract_tls(ib)
    if tls.get("server_name"):
        params["sni"] = tls["server_name"]
    alpn = tls.get("alpn")
    if alpn:
        params["alpn"] = ",".join(alpn) if isinstance(alpn, list) else str(alpn)
    if tls.get("insecure"):
        params["insecure"] = "1"
    obfs = ib.get("obfs") or {}
    if obfs:
        params["obfs"] = obfs.get("type", "salamander")
        obfs_pw = obfs.get("password") or ((obfs.get("salamander") or {}).get("password"))
        if obfs_pw:
            params["obfs-password"] = obfs_pw
    if ib.get("up_mbps"):
        params["upmbps"] = ib["up_mbps"]
    if ib.get("down_mbps"):
        params["downmbps"] = ib["down_mbps"]
    uri = f"hy2://{quote(str(password), safe='')}@{host}:{port}"
    if params:
        uri += "?" + urlencode(params)
    uri += f"#{quote(tag)}"
    return uri


LINK_BUILDERS = {
    "vless": build_vless_link,
    "hysteria2": build_hysteria2_link,
}


def build_share_link(inbound: dict, host: str, tag: str) -> str | None:
    t = (inbound.get("type") or "").lower()
    b = LINK_BUILDERS.get(t)
    return b(inbound, host, tag) if b else None

# ------------------------- sing-box client outbound builders -------------------------

def _tls_client(tls: dict) -> dict:
    if not tls.get("enabled"):
        return {"enabled": False}
    out = {"enabled": True}
    if tls.get("server_name"):
        out["server_name"] = tls["server_name"]
    if tls.get("alpn"):
        out["alpn"] = tls["alpn"]
    reality = tls.get("reality") or {}
    if reality.get("enabled"):
        out["reality"] = {
            "enabled": True,
            "public_key": reality.get("public_key", ""),
            "short_id": reality.get("short_id", ""),
        }
        utls = tls.get("utls") or {}
        out["utls"] = {"enabled": True, "fingerprint": utls.get("fingerprint", "chrome")}
    else:
        if tls.get("insecure"):
            out["insecure"] = True
        utls = tls.get("utls") or {}
        if utls.get("enabled"):
            out["utls"] = {"enabled": True, "fingerprint": utls.get("fingerprint", "chrome")}
    return out


def build_vless_outbound(inbound: dict, host: str, tag: str) -> dict:
    users = inbound.get("users") or []
    user = users[0] if users else {}
    out = {
        "type": "vless",
        "tag": tag,
        "server": host,
        "server_port": inbound.get("listen_port", inbound.get("port", 443)),
        "uuid": user.get("uuid", ""),
    }
    if user.get("flow"):
        out["flow"] = user["flow"]
    transport = inbound.get("transport")
    if transport and transport.get("type") not in (None, "tcp"):
        out["transport"] = deepcopy(transport)
    tls = extract_tls(inbound)
    if tls.get("enabled"):
        out["tls"] = _tls_client(tls)
    # packet_encoding is helpful for xudp; keep optional
    if user.get("flow"):
        out["packet_encoding"] = "xudp"
    return out


def build_hysteria2_outbound(inbound: dict, host: str, tag: str) -> dict:
    users = inbound.get("users") or []
    password = (users[0].get("password") if users else None) or inbound.get("password", "")
    out = {
        "type": "hysteria2",
        "tag": tag,
        "server": host,
        "server_port": inbound.get("listen_port", inbound.get("port", 443)),
        "password": password,
    }
    if inbound.get("up_mbps"):
        out["up_mbps"] = inbound["up_mbps"]
    if inbound.get("down_mbps"):
        out["down_mbps"] = inbound["down_mbps"]
    obfs = inbound.get("obfs")
    if obfs:
        out["obfs"] = deepcopy(obfs)
    tls = extract_tls(inbound)
    if tls.get("enabled"):
        out["tls"] = _tls_client(tls)
    return out


SB_OUTBOUND_BUILDERS = {
    "vless": build_vless_outbound,
    "hysteria2": build_hysteria2_outbound,
}


def build_singbox_outbound(inbound: dict, host: str, tag: str) -> dict | None:
    t = (inbound.get("type") or "").lower()
    b = SB_OUTBOUND_BUILDERS.get(t)
    return b(inbound, host, tag) if b else None

# ------------------------- Clash/Mihomo builders -------------------------

def build_clash_vless(inbound: dict, host: str, tag: str) -> dict:
    users = inbound.get("users") or []
    user = users[0] if users else {}
    tls = extract_tls(inbound)
    transport = inbound.get("transport") or {}
    network = transport.get("type") or "tcp"
    proxy = {
        "name": tag,
        "type": "vless",
        "server": host,
        "port": int(inbound.get("listen_port", inbound.get("port", 443))),
        "uuid": user.get("uuid", ""),
        "network": network,
        "udp": True,
    }
    if user.get("flow"):
        proxy["flow"] = user["flow"]
    if tls.get("enabled"):
        proxy["tls"] = True
        if tls.get("server_name"):
            proxy["servername"] = tls["server_name"]
        reality = tls.get("reality") or {}
        if reality.get("enabled"):
            ropts = {"public-key": reality.get("public_key", "")}
            if reality.get("short_id"):
                ropts["short-id"] = reality["short_id"]
            proxy["reality-opts"] = ropts
            fp = ((tls.get("utls") or {}).get("fingerprint")) or "chrome"
            proxy["client-fingerprint"] = fp
        else:
            fp = ((tls.get("utls") or {}).get("fingerprint"))
            if fp:
                proxy["client-fingerprint"] = fp
            if tls.get("insecure"):
                proxy["skip-cert-verify"] = True
    else:
        proxy["tls"] = False
    # transport opts
    if network == "ws":
        ws_opts = {}
        if transport.get("path"):
            ws_opts["path"] = transport["path"]
        headers = transport.get("headers") or {}
        if headers:
            ws_opts["headers"] = headers
        if ws_opts:
            proxy["ws-opts"] = ws_opts
    elif network == "grpc":
        grpc_opts = {}
        if transport.get("service_name"):
            grpc_opts["grpc-service-name"] = transport["service_name"]
        if grpc_opts:
            proxy["grpc-opts"] = grpc_opts
    return proxy


def build_clash_hysteria2(inbound: dict, host: str, tag: str) -> dict:
    users = inbound.get("users") or []
    password = (users[0].get("password") if users else None) or inbound.get("password", "")
    tls = extract_tls(inbound)
    proxy = {
        "name": tag,
        "type": "hysteria2",
        "server": host,
        "port": int(inbound.get("listen_port", inbound.get("port", 443))),
        "password": str(password),
    }
    if tls.get("server_name"):
        proxy["sni"] = tls["server_name"]
    alpn = tls.get("alpn")
    if alpn:
        proxy["alpn"] = alpn if isinstance(alpn, list) else [alpn]
    if tls.get("insecure"):
        proxy["skip-cert-verify"] = True
    obfs = inbound.get("obfs") or {}
    if obfs:
        proxy["obfs"] = obfs.get("type", "salamander")
        obfs_pw = obfs.get("password") or ((obfs.get("salamander") or {}).get("password"))
        if obfs_pw:
            proxy["obfs-password"] = obfs_pw
    if inbound.get("up_mbps"):
        proxy["up"] = inbound["up_mbps"]
    if inbound.get("down_mbps"):
        proxy["down"] = inbound["down_mbps"]
    return proxy


CLASH_BUILDERS = {
    "vless": build_clash_vless,
    "hysteria2": build_clash_hysteria2,
}


def build_clash_proxy(inbound: dict, host: str, tag: str) -> dict | None:
    t = (inbound.get("type") or "").lower()
    b = CLASH_BUILDERS.get(t)
    return b(inbound, host, tag) if b else None

# ------------------------- full config assembly -------------------------

def build_singbox_client_config(outbounds: list[dict], tun: bool = False) -> dict:
    tags = [o["tag"] for o in outbounds if o.get("type") not in ("direct", "block", "dns", "selector", "urltest")]
    proxy_tag = "proxy" if len(tags) > 1 else (tags[0] if tags else "direct")
    outs = []
    if len(tags) > 1:
        outs.append({
            "type": "selector",
            "tag": "proxy",
            "outbounds": tags,
            "default": tags[0],
        })
    outs.extend(outbounds)
    outs.append({"type": "direct", "tag": "direct"})
    if tun:
        inbounds = [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "tun0",
                "mtu": 1500,
                "address": "172.19.0.1/30",
                "auto_route": True,
                "strict_route": True,
                "stack": "system",
            }
        ]
        dns = {
            "servers": [
                {"type": "https", "tag": "dns-cn", "server": "1.12.12.12", "path": "/dns-query"},
                {"type": "https", "tag": "dns-remote", "detour": proxy_tag, "server": "1.1.1.1", "path": "/dns-query"},
            ],
            "rules": [
                {"rule_set": "geosite-cn", "server": "dns-cn"},
            ],
            "final": "dns-remote",
            "strategy": "ipv4_only",
        }
        default_domain_resolver = "dns-cn"
    else:
        inbounds = [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 7890,
            }
        ]
        dns = {
            "servers": [
                {"tag": "local", "type": "udp", "server": "223.5.5.5"},
                {"tag": "google", "type": "udp", "server": "8.8.8.8"},
            ],
            "final": "local",
        }
        default_domain_resolver = "local"
    return {
        "log": {"level": "info", "timestamp": True},
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outs,
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "outbound": "direct"},
                {"rule_set": "geosite-cn", "outbound": "direct"},
                {"rule_set": "geoip-cn", "outbound": "direct"},
            ],
            "rule_set": [
                {
                    "tag": "geoip-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
                    "download_detour": "direct",
                },
                {
                    "tag": "geosite-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs",
                    "download_detour": "direct",
                },
            ],
            "default_domain_resolver": default_domain_resolver,
            "auto_detect_interface": True,
            "final": proxy_tag,
        },
    }


def build_clash_config(proxies: list[dict], tun: bool = False) -> dict:
    names = [p["name"] for p in proxies]
    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "PROXY",
                "type": "select",
                "proxies": names + ["DIRECT"],
            }
        ],
        "rules": [
            "GEOIP,PRIVATE,DIRECT",
            "GEOSITE,CN,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,PROXY",
        ],
    }
    if tun:
        cfg["tun"] = {
            "enable": True,
            "stack": "mixed",
            "auto-route": True,
            "auto-detect-interface": True,
            "dns-hijack": ["any:53"],
        }
    return cfg


# ------------------------- QR -------------------------

def _qr_matrix(data: str):
    import qrcode
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=1,
        border=2,
    )
    qr.add_data(data)
    qr.make(fit=True)
    return qr.get_matrix()


def _print_qr_ascii_fallback(matrix):
    # Pure ASCII fallback (works in any locale): black='##', white='  '
    # matrix: True = black module
    for row in matrix:
        print("".join("##" if cell else "  " for cell in row))


def print_qr_terminal(data: str, label: str = ""):
    try:
        import qrcode  # noqa: F401
    except ImportError as ex:
        eprint(f"[warn] qrcode module not available: {ex}")
        eprint("[warn] share link (copy manually):")
        print(data)
        return
    matrix = _qr_matrix(data)
    if label:
        print(label)
    # Prefer unicode blocks (compact); fall back to pure ASCII on encoding errors.
    try:
        # Reconfigure stdout to UTF-8 when possible (e.g. SSH latin-1 locale)
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
        # Use qrcode's unicode printer
        import io
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=1, border=2)
        qr.add_data(data)
        qr.make(fit=True)
        buf = io.StringIO()
        qr.print_ascii(out=buf, invert=True)
        text = buf.getvalue()
        # write safely
        try:
            print(text, end="")
        except UnicodeEncodeError:
            _print_qr_ascii_fallback(matrix)
    except Exception:
        _print_qr_ascii_fallback(matrix)
    print()


# ------------------------- serve / import URL helpers -------------------------

def detect_lan_ip() -> str:
    # Best-effort LAN IP detection without external dependency.
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            sock.close()
    except Exception:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"


def detect_public_ip() -> str | None:
    services = [
        "https://api.ipify.org",
        "https://api4.my-ip.io/ip",
        "https://checkip.amazonaws.com",
        "https://icanhazip.com",
    ]
    for url in services:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                ip = resp.read().decode().strip()
                if ip:
                    return ip
        except Exception:
            continue
    return None


def default_profile_name(cfg: dict) -> str:
    try:
        host = socket.gethostname().strip()
        if host and host not in ("localhost",):
            return host.split(".")[0]
    except Exception:
        pass
    for ib in cfg.get("inbounds", []):
        tag = ib.get("tag")
        if isinstance(tag, str) and tag.strip():
            return tag.strip()
    return "proxy"


def build_sfa_import_link(config_url: str, name: str) -> str:
    # sing-box official scheme: sing-box://import-remote-profile?url=<urlEncodedURL>#<urlEncodedName>
    return f"sing-box://import-remote-profile?url={quote(config_url, safe='')}#{quote(name, safe='')}"


class _ConfigHandler(BaseHTTPRequestHandler):
    routes: dict[str, tuple[Path, str]] = {}

    def do_GET(self):  # noqa: N802
        path = urlsplit(self.path).path
        item = self.routes.get(path)
        if not item:
            self.send_error(404)
            return
        file_path, content_type = item
        try:
            data = file_path.read_bytes()
        except Exception:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        eprint(f"[http] {self.address_string()} - {fmt % args}")


def serve_configs(routes: dict[str, tuple[Path, str]], listen: str, port: int) -> ThreadingHTTPServer:
    handler = type("_H", (_ConfigHandler,), {"routes": routes})
    httpd = ThreadingHTTPServer((listen, port), handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def make_serve_routes(sb_path: Path, clash_path: Path) -> tuple[str, str, dict[str, tuple[Path, str]]]:
    token = secrets.token_urlsafe(16)
    sb_route = f"/{token}/{sb_path.name}"
    clash_route = f"/{token}/{clash_path.name}"
    routes = {
        sb_route: (sb_path.resolve(), "application/json; charset=utf-8"),
        clash_route: (clash_path.resolve(), "text/yaml; charset=utf-8"),
    }
    return sb_route, clash_route, routes


# ------------------------- main -------------------------

def parse_args():
    p = argparse.ArgumentParser(
        description="Convert sing-box server config to client configs (vless/hysteria2)."
    )
    p.add_argument("server_config", nargs="?", default=None, help="Path to sing-box server config JSON (default: auto-detect)")
    p.add_argument("--host", default=None, help="Public server host/IP for proxies (default: read from config or auto-detect)")
    p.add_argument("--name-prefix", default="", help="Optional prefix for generated names")
    p.add_argument("--singbox-out", default="client-singbox.json", help="Output sing-box client JSON path")
    p.add_argument("--clash-out", default="client-clash.yaml", help="Output Clash/Mihomo YAML path")
    p.add_argument("--print-clash", action="store_true", help="Print Clash YAML to stdout as well")
    p.add_argument("--serve", action=argparse.BooleanOptionalAction, default=True, help="Serve generated configs over HTTP and print QR codes for SFA/CMFA import (default: true)")
    p.add_argument("--serve-port", type=int, default=8765, help="Port for --serve (default: 8765)")
    p.add_argument("--listen", default="0.0.0.0", help="Listen address for --serve (default: 0.0.0.0)")
    p.add_argument("--public-host", default=None, help="Host/IP to use in served URLs/QR codes (default: auto-detect public IP)")
    p.add_argument("--singbox-url", default=None, help="Already-hosted URL for sing-box JSON (prints SFA import QR)")
    p.add_argument("--clash-url", default=None, help="Already-hosted URL for Clash YAML (prints CMFA import QR)")
    p.add_argument("--name", default=None, help="Profile name used in SFA import link (default: hostname/config tag)")
    p.add_argument("--target", choices=["sfa", "cmfa", "all"], default="all", help="Which import QR to show (default: all)")
    p.add_argument("--tun", action="store_true", help="Include TUN inbound/settings in generated client configs")
    return p.parse_args()


def main():
    args = parse_args()
    config_path = find_server_config(args.server_config)
    cfg = load_json(config_path)
    host = resolve_host(cfg, args.host)
    profile_name = args.name or default_profile_name(cfg)

    inbounds = cfg.get("inbounds") or []
    if not inbounds:
        raise SystemExit("[error] no inbounds found in server config")

    share_links = []
    sb_outbounds = []
    clash_proxies = []
    skipped = []

    for idx, ib in enumerate(inbounds):
        proto = (ib.get("type") or "").lower()
        if proto not in SB_OUTBOUND_BUILDERS:
            skipped.append(proto or f"<unknown-{idx}>")
            continue
        tag = ib.get("tag") or f"{proto}-{idx}"
        if args.name_prefix:
            tag = f"{args.name_prefix}{tag}"
        link = build_share_link(ib, host, tag)
        sb = build_singbox_outbound(ib, host, tag)
        clash = build_clash_proxy(ib, host, tag)
        if link:
            share_links.append((tag, link))
        if sb:
            sb_outbounds.append(sb)
        if clash:
            clash_proxies.append(clash)

    if not sb_outbounds:
        raise SystemExit(f"[error] no supported inbounds found (supported: {', '.join(SB_OUTBOUND_BUILDERS)}). found: {skipped}")

    if skipped:
        eprint(f"[warn] skipped unsupported inbound(s): {', '.join(sorted(set(skipped)))}")

    # B: sing-box client JSON (also needed for sing-box check)
    sb_client = build_singbox_client_config(sb_outbounds, tun=args.tun)
    sb_path = Path(args.singbox_out)
    sb_path.write_text(dump_json(sb_client))
    eprint(f"[ok] sing-box client config written: {sb_path}")

    # C: Clash/Mihomo YAML
    clash_cfg = build_clash_config(clash_proxies, tun=args.tun)
    try:
        import yaml
        clash_text = yaml.safe_dump(clash_cfg, sort_keys=False, allow_unicode=True, default_flow_style=False)
    except Exception as ex:
        eprint(f"[warn] PyYAML dump failed ({ex}), falling back to JSON")
        clash_text = json.dumps(clash_cfg, ensure_ascii=False, indent=2)
    clash_path = Path(args.clash_out)
    clash_path.write_text(clash_text)
    eprint(f"[ok] Clash/Mihomo config written: {clash_path}")

    # Share links (plain text only; QR import for SFA/CMFA uses served URLs below)
    if share_links:
        print("=" * 60)
        print("SHARE LINKS (text)")
        print("=" * 60)
        for tag, link in share_links:
            print(f"[{tag}] {link}")

    # Resolve URLs for SFA / CMFA QR import
    singbox_url = args.singbox_url
    clash_url = args.clash_url
    httpd = None
    if args.serve:
        public_host = args.public_host or detect_public_ip() or detect_lan_ip()
        sb_route, clash_route, routes = make_serve_routes(sb_path, clash_path)
        httpd = serve_configs(routes, args.listen, args.serve_port)
        base = f"http://{public_host}:{args.serve_port}"
        singbox_url = singbox_url or f"{base}{sb_route}"
        clash_url = clash_url or f"{base}{clash_route}"
        eprint(f"[ok] serving 2 files only (tokenized paths) on http://{args.listen}:{args.serve_port}/")
        eprint(f"[ok] SFA URL:  {singbox_url}")
        eprint(f"[ok] CMFA URL: {clash_url}")

    show_sfa = args.target in ("sfa", "all")
    show_cmfa = args.target in ("cmfa", "all")

    # SFA (sing-box official Android) QR import
    if singbox_url and show_sfa:
        sfa_link = build_sfa_import_link(singbox_url, profile_name)
        print("=" * 60)
        print("SFA (sing-box official Android)")
        print("=" * 60)
        print(f"URL: {singbox_url}")
        print_qr_terminal(sfa_link, label=f"Scan (SFA, name={profile_name}):")

    # CMFA (Clash Meta for Android) QR import
    if clash_url and show_cmfa:
        print("=" * 60)
        print("CMFA (Clash Meta for Android)")
        print("=" * 60)
        print(f"URL: {clash_url}")
        print_qr_terminal(clash_url, label="Scan (CMFA):")

    if args.print_clash:
        print("=" * 60)
        print("CLASH/MIHOMO YAML")
        print("=" * 60)
        print(clash_text)

    # summary
    print("=" * 60)
    print("OUTPUT FILES")
    print("=" * 60)
    print(f"sing-box client: {sb_path}")
    print(f"clash/mihomo:    {clash_path}")
    print(f"proxy host used: {host}")
    print(f"proxies:         {len(sb_outbounds)}")
    if singbox_url:
        print(f"SFA URL:         {singbox_url}")
    if clash_url:
        print(f"CMFA URL:        {clash_url}")

    if httpd:
        print()
        print(f"HTTP server running (Ctrl+C to stop). Listening on {args.listen}:{args.serve_port}")
        try:
            while True:
                threading.Event().wait(3600)
        except KeyboardInterrupt:
            print("\n[info] stopped")
        finally:
            httpd.shutdown()


if __name__ == "__main__":
    main()
