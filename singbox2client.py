#!/usr/bin/env python3
"""
singbox2client.py - generate fresh sing-box server configs, or convert an existing server config to client artifacts.

Modes:
  generate - create a server config with fresh secrets (vless-reality, vless-ws, hysteria2)
  convert  - turn a server config JSON into client artifacts

Supported inbound types: vless, hysteria2, naive
Outputs:
  - share links (vless://, hy2://, naive+https://) + terminal QR (ASCII/Unicode)
  - Clash/Mihomo YAML proxy config
  - sing-box client JSON (for `sing-box check` / import)

Reuses system tools: sing-box (check), python qrcode (terminal QR), PyYAML.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import urllib.request
import uuid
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


_KNOWN_REALITY_PUBLIC_KEYS: dict[str, str] = {}


def derive_reality_public_key(private_key: str) -> str:
    """Derive X25519 public key (base64url, no padding) from sing-box reality private key."""
    if not private_key:
        return ""
    cached = _KNOWN_REALITY_PUBLIC_KEYS.get(private_key)
    if cached:
        return cached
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


def build_naive_link(ib: dict, host: str, tag: str) -> str:
    users = ib.get("users") or []
    user = users[0] if users else {}
    username = str(user.get("username", ""))
    password = str(user.get("password", ""))
    port = ib.get("listen_port", ib.get("port", 443))
    scheme = "naive+https"
    if (ib.get("network") or "").lower() == "udp":
        scheme = "naive+quic"
    auth = ""
    if username or password:
        auth = f"{quote(username, safe='')}:{quote(password, safe='')}@"
    return f"{scheme}://{auth}{host}:{port}#{quote(tag)}"


LINK_BUILDERS = {
    "vless": build_vless_link,
    "hysteria2": build_hysteria2_link,
    "naive": build_naive_link,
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


def build_naive_outbound(inbound: dict, host: str, tag: str) -> dict:
    users = inbound.get("users") or []
    user = users[0] if users else {}
    out = {
        "type": "naive",
        "tag": tag,
        "server": host,
        "server_port": inbound.get("listen_port", inbound.get("port", 443)),
        "username": str(user.get("username", "")),
        "password": str(user.get("password", "")),
    }
    tls = extract_tls(inbound)
    if tls.get("enabled"):
        tls_out = {"enabled": True}
        if tls.get("server_name"):
            tls_out["server_name"] = tls["server_name"]
        # naive outbound only supports server_name/certificate/certificate_path/ech
        out["tls"] = tls_out
    else:
        # naive outbound requires TLS; keep a minimal enabled tls block
        out["tls"] = {"enabled": True}
    network = (inbound.get("network") or "").lower()
    if network == "udp":
        out["quic"] = True
    return out


SB_OUTBOUND_BUILDERS = {
    "vless": build_vless_outbound,
    "hysteria2": build_hysteria2_outbound,
    "naive": build_naive_outbound,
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

DEFAULT_RULE_SET_URLS = {
    "geoip-cn": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
    "geosite-cn": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs",
}
TAILNET_EXCLUDE_ADDRESSES = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
CLIENT_TAILSCALE_TAG = "ts-ep"
CLIENT_TS_AUTH_KEY_ENV = "SINGBOX2CLIENT_TS_AUTH_KEY"
GOOGLE_IPV6_OVERRIDE_ENV = "SINGBOX2CLIENT_GOOGLE_IPV6_OVERRIDE"


def _is_tailnet_address(host: str) -> bool:
    if not isinstance(host, str):
        return False
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    networks = [ipaddress.ip_network(cidr) for cidr in TAILNET_EXCLUDE_ADDRESSES]
    return any(address in network for network in networks)


def _uses_tailnet_server(outbounds: list[dict]) -> bool:
    return any(_is_tailnet_address(outbound.get("server")) for outbound in outbounds)


def _normalize_ipv6_address(address: str) -> str:
    try:
        return str(ipaddress.IPv6Address(address))
    except ipaddress.AddressValueError as exc:
        raise ValueError("must be a valid IPv6 address") from exc


def build_singbox_client_config(
    outbounds: list[dict],
    tun: bool = False,
    rule_set_urls: dict[str, str] | None = None,
    rule_set_detour: str | None = None,
    auto_detect_interface: bool = True,
    client_tailscale: dict | None = None,
    rule_set_cache_file: str | None = None,
    google_ipv6_override: str | None = None,
) -> dict:
    ts_tag = (client_tailscale or {}).get("tag") or CLIENT_TAILSCALE_TAG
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
    for outbound in outbounds:
        out = dict(outbound)
        if client_tailscale and _is_tailnet_address(out.get("server")):
            # Proxy server lives on the tailnet: dial through the embedded tailscale endpoint.
            out["detour"] = ts_tag
        outs.append(out)
    outs.append({"type": "direct", "tag": "direct"})
    if tun:
        tun_inbound = {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "tun0",
            "mtu": 1500,
            "address": "172.19.0.1/30",
            "auto_route": True,
            "strict_route": True,
            "stack": "system",
        }
        if _uses_tailnet_server(outbounds) and not client_tailscale:
            tun_inbound["route_exclude_address"] = list(TAILNET_EXCLUDE_ADDRESSES)
        inbounds = [tun_inbound]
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
            {"type": "https", "tag": "dns-cn", "server": "1.12.12.12", "path": "/dns-query"},
            {"type": "https", "tag": "dns-remote", "detour": proxy_tag, "server": "1.1.1.1", "path": "/dns-query"},
        ],
        "rules": [
            {"rule_set": "geosite-cn", "server": "dns-cn"},
        ],
        "final": "dns-remote",
        "strategy": "ipv4_only",
    }
    rule_set_client = "rule-set-http"
    if rule_set_detour is None:
        detour = None if rule_set_urls else proxy_tag
    elif rule_set_detour in ("", "direct"):
        detour = None
    elif rule_set_detour == "proxy":
        detour = proxy_tag
    else:
        detour = rule_set_detour
    rule_set_http_client = {"tag": rule_set_client}
    if detour:
        rule_set_http_client["detour"] = detour
    urls = dict(DEFAULT_RULE_SET_URLS)
    if rule_set_urls:
        urls.update(rule_set_urls)
    route_rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    if tun and google_ipv6_override:
        # Keep this after hijack-dns and before direct CN rules.
        route_rules.append({
            "domain_suffix": ["google.com"],
            "action": "route",
            "outbound": proxy_tag,
            "override_address": _normalize_ipv6_address(google_ipv6_override),
        })
    if client_tailscale:
        # Route tailnet ranges (incl. ULA fd7a:... which matches ip_is_private) via embedded tailnet.
        route_rules.append({
            "ip_cidr": list(TAILNET_EXCLUDE_ADDRESSES),
            "action": "route",
            "outbound": ts_tag,
        })
    route_rules.extend([
        {"ip_is_private": True, "outbound": "direct"},
        {"rule_set": "geosite-cn", "outbound": "direct"},
        {"rule_set": "geoip-cn", "outbound": "direct"},
    ])
    route = {
        "rules": route_rules,
        "rule_set": [
            {
                "tag": "geoip-cn",
                "type": "remote",
                "format": "binary",
                "url": urls["geoip-cn"],
                "http_client": rule_set_client,
            },
            {
                "tag": "geosite-cn",
                "type": "remote",
                "format": "binary",
                "url": urls["geosite-cn"],
                "http_client": rule_set_client,
            },
        ],
        "default_domain_resolver": "dns-cn",
        "final": proxy_tag,
    }
    if auto_detect_interface:
        route["auto_detect_interface"] = True
    cfg = {
        "log": {"level": "info", "timestamp": True},
        "dns": dns,
        "http_clients": [rule_set_http_client],
        "inbounds": inbounds,
        "outbounds": outs,
        "route": route,
    }
    if client_tailscale:
        endpoint = {
            "type": "tailscale",
            "tag": ts_tag,
            "state_directory": client_tailscale["state_directory"],
            "ephemeral": False,
        }
        if client_tailscale.get("hostname"):
            endpoint["hostname"] = client_tailscale["hostname"]
        if client_tailscale.get("auth_key"):
            endpoint["auth_key"] = client_tailscale["auth_key"]
        cfg["endpoints"] = [endpoint]
    if rule_set_cache_file:
        cfg["experimental"] = {"cache_file": {"enabled": True, "path": rule_set_cache_file}}
    return cfg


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


# ------------------------- server config generation -------------------------

GEN_PROTOCOLS = ("vless-reality", "vless-ws", "hysteria2")
TLS_MODES = ("selfsigned", "cert", "acme")


def write_bytes_secure(path: Path, data: bytes, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def write_text_secure(path: Path, text: str, mode: int = 0o600) -> None:
    write_bytes_secure(path, text.encode("utf-8"), mode)


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _safe_filename(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-") or "server"


def _ask(text: str, default=None, *, allow_blank: bool = False, interactive: bool = True):
    if not interactive:
        return default
    suffix = f" [{default}]" if default not in (None, "") else ""
    while True:
        try:
            answer = input(f"{text}{suffix}: ").strip()
        except EOFError:
            return default
        if answer == "":
            if default is not None:
                return default
            if allow_blank:
                return None
            eprint("  a value is required")
            continue
        return answer


def _ask_choice(text: str, options: list[tuple[str, str]], default: str, interactive: bool) -> str:
    if not interactive:
        return default
    default_index = next(i for i, (value, _) in enumerate(options, 1) if value == default)
    print(f"{text}:")
    for i, (_, label) in enumerate(options, 1):
        print(f"  {i}) {label}")
    lookup = {str(i): value for i, (value, _) in enumerate(options, 1)}
    lookup.update({value.lower(): value for value, _ in options})
    while True:
        try:
            raw = input(f"Choice [{default_index}]: ").strip().lower()
        except EOFError:
            return default
        if not raw:
            return default
        choice = lookup.get(raw)
        if choice:
            return choice
        eprint("  invalid choice")


def _ask_port(args, interactive: bool) -> int:
    if args.port is not None:
        port = int(args.port)
        if not 1 <= port <= 65535:
            raise SystemExit(f"[error] port out of range: {port}")
        return port
    if not interactive:
        return 443
    while True:
        try:
            raw = input("Listen port [443]: ").strip() or "443"
        except EOFError:
            return 443
        try:
            port = int(raw)
        except ValueError:
            eprint("  port must be a number between 1 and 65535")
            continue
        if 1 <= port <= 65535:
            return port
        eprint("  port must be a number between 1 and 65535")


def _ask_obfs(args, interactive: bool) -> bool:
    if args.obfs is not None:
        return bool(args.obfs)
    if not interactive:
        return True
    try:
        raw = input("Enable Hysteria2 obfs (salamander)? [Y/n]: ").strip().lower()
    except EOFError:
        return True
    return raw not in ("n", "no", "0", "false")


def generate_reality_keypair() -> tuple[str, str]:
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        key = X25519PrivateKey.generate()
        private_raw = key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_raw = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return _b64url_raw(private_raw), _b64url_raw(public_raw)
    except Exception:
        pass
    try:
        from nacl.public import PrivateKey
        key = PrivateKey.generate()
        return _b64url_raw(bytes(key)), _b64url_raw(bytes(key.public_key))
    except Exception:
        pass
    exe = shutil.which("sing-box")
    if exe:
        result = subprocess.run([exe, "generate", "reality-keypair"], capture_output=True, text=True)
        if result.returncode == 0:
            fields = {}
            for line in result.stdout.splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    fields[key.strip().lower()] = value.strip()
            top, bottom = fields.get("privatekey"), fields.get("publickey")
            if top and bottom:
                return top, bottom
    raise SystemExit(
        "[error] cannot generate a Reality X25519 keypair; install cryptography "
        "(`pip install cryptography`), pynacl, or the sing-box binary"
    )


def generate_self_signed_cert(cert_path: Path, key_path: Path, name: str) -> None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError:
        x509 = None
    if x509 is not None:
        try:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
            alt = x509.IPAddress(ipaddress.ip_address(name)) if _is_ip_address(name) else x509.DNSName(name)
            now = datetime.datetime.now(datetime.timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=3650))
                .add_extension(x509.SubjectAlternativeName([alt]), critical=False)
                .sign(key, hashes.SHA256())
            )
            write_bytes_secure(cert_path, cert.public_bytes(serialization.Encoding.PEM), 0o644)
            write_bytes_secure(
                key_path,
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                ),
                0o600,
            )
            return
        except Exception as ex:
            eprint(f"[warn] cryptography certificate generation failed ({ex}); trying openssl")
    openssl = shutil.which("openssl")
    if not openssl:
        raise SystemExit("[error] cannot generate a self-signed certificate; install cryptography or openssl")
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    prefix = "IP" if _is_ip_address(name) else "DNS"
    result = subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_path), "-out", str(cert_path), "-days", "3650",
            "-subj", f"/CN={name}", "-addext", f"subjectAltName={prefix}:{name}",
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise SystemExit(f"[error] openssl failed to generate certificate: {(result.stderr or result.stdout).strip()}")
    os.chmod(key_path, 0o600)
    os.chmod(cert_path, 0o644)


def build_tls_config(args, interactive: bool, tag: str, server_path: Path) -> dict:
    tls_mode = args.tls_mode
    if tls_mode is None:
        tls_mode = _ask_choice(
            "TLS certificate source",
            [
                ("selfsigned", "self-signed certificate (automatic, best for testing)"),
                ("cert", "existing certificate and key files"),
                ("acme", "ACME / Let's Encrypt (needs a domain)"),
            ],
            "selfsigned",
            interactive,
        )
    if tls_mode == "selfsigned":
        name = args.sni or _ask("Server name (SNI)", default="localhost", interactive=interactive) or "localhost"
        stem = _safe_filename(tag)
        cert_path = (server_path.parent / f"{stem}-cert.pem").resolve()
        key_path = (server_path.parent / f"{stem}-key.pem").resolve()
        generate_self_signed_cert(cert_path, key_path, name)
        eprint(f"[info] generated self-signed certificate: {cert_path} (key: {key_path})")
        return {
            "enabled": True,
            "server_name": name,
            "certificate_path": str(cert_path),
            "key_path": str(key_path),
            "insecure": True,
        }
    if tls_mode == "cert":
        cert = args.cert or _ask("Certificate path", interactive=interactive)
        key = args.key or _ask("Key path", interactive=interactive)
        if not cert or not key:
            raise SystemExit("[error] --cert and --key are required for --tls-mode cert")
        name = args.sni or _ask("Server name (SNI)", default="localhost", interactive=interactive) or "localhost"
        cert_path = Path(cert).expanduser().resolve()
        key_path = Path(key).expanduser().resolve()
        if not cert_path.is_file():
            raise SystemExit(f"[error] certificate not found: {cert}")
        if not key_path.is_file():
            raise SystemExit(f"[error] key not found: {key}")
        return {"enabled": True, "server_name": name, "certificate_path": str(cert_path), "key_path": str(key_path)}
    domain = args.sni or _ask("Domain for ACME (also used as SNI)", interactive=interactive)
    if not domain:
        raise SystemExit("[error] --sni (domain) is required for --tls-mode acme")
    email = args.acme_email or _ask("ACME account email (optional)", allow_blank=True, interactive=interactive)
    acme = {"domain": [domain]}
    if email:
        acme["email"] = email
    return {"enabled": True, "server_name": domain, "acme": acme}


def build_tailscale_endpoint(args, interactive: bool, server_path: Path, tag: str) -> dict:
    if args.tailscale_state_dir:
        state_dir = Path(args.tailscale_state_dir).expanduser()
    else:
        state_dir = Path(f"{_safe_filename(tag)}-tailscale-state")
    endpoint = {
        "type": "tailscale",
        "tag": "tailscale",
        "state_directory": str(state_dir),
    }
    if args.tailscale_hostname:
        endpoint["hostname"] = args.tailscale_hostname
    auth_key = args.tailscale_auth_key
    if auth_key is not None:
        auth_key = auth_key.strip() or None
    elif interactive:
        auth_key = _ask(
            "Tailscale auth key (optional; leave blank for browser login URL)",
            allow_blank=True,
            interactive=True,
        )
        auth_key = auth_key.strip() if auth_key else None
    if auth_key:
        endpoint["auth_key"] = auth_key
    return endpoint


def _quote_command_path(path: Path) -> str:
    text = str(path)
    return f'"{text}"' if any(ch.isspace() for ch in text) else text


def print_tailscale_guidance(endpoint: dict, server_path: Path) -> None:
    print("=" * 60)
    print("TAILSCALE ENDPOINT")
    print("=" * 60)
    state_dir = endpoint["state_directory"]
    if endpoint.get("auth_key"):
        print("Tailscale endpoint included and will authenticate automatically with the provided auth key.")
        print(f"Tailscale state directory: {state_dir}")
        print("Relative paths resolve from the directory where you start sing-box.")
        print("Delete that directory to force a fresh Tailscale identity later.")
        return
    run_path = _quote_command_path(server_path)
    print("The generated sing-box server config includes a Tailscale endpoint that is not authenticated yet.")
    print("1) Start sing-box with the generated config:")
    print(f"     sing-box run -c {run_path}")
    print("2) Open the login URL that sing-box prints in its log:")
    print("     Waiting for authentication: https://login.tailscale.com/a/...")
    print("   Approve the device in your browser to grant tailnet permissions.")
    print("   Windows: run the same command in PowerShell or Command Prompt, or use")
    print("            the sing-box dashboard under Tools > Endpoints.")
    print("3) The authenticated state is saved in:")
    print(f"     {state_dir}")
    print("   Relative paths resolve from the directory where you start sing-box.")
    print("   Delete that directory to force a fresh Tailscale authentication later.")
    print("To skip the browser step, create an auth key and pass it with --tailscale-auth-key:")
    print("  https://login.tailscale.com/admin/settings/keys")
    print("Automated key creation via OAuth client:")
    print("  https://login.tailscale.com/admin/settings/oauth")
    print("=" * 60)


def build_generated_server_config(args, interactive: bool) -> tuple[dict, str]:
    protocol = args.protocol
    if protocol is None:
        protocol = _ask_choice(
            "Choose protocol",
            [
                ("vless-reality", "VLESS + Reality (recommended, no certificate needed)"),
                ("vless-ws", "VLESS + WebSocket + TLS"),
                ("hysteria2", "Hysteria2 (QUIC)"),
            ],
            "vless-reality",
            interactive,
        )
    port = _ask_port(args, interactive)
    default_tags = {"vless-reality": "vless-reality", "vless-ws": "vless-ws", "hysteria2": "hysteria2"}
    tag = args.tag or _ask("Inbound tag", default=default_tags[protocol], interactive=interactive) or default_tags[protocol]
    server_path = Path(args.server_out).expanduser()
    inbound = {"tag": tag, "listen": "::", "listen_port": port}

    if protocol == "vless-reality":
        sni = args.sni or _ask("Reality SNI / handshake domain", default="www.microsoft.com", interactive=interactive) or "www.microsoft.com"
        private_key, public_key = generate_reality_keypair()
        _KNOWN_REALITY_PUBLIC_KEYS[private_key] = public_key
        inbound.update({
            "type": "vless",
            "users": [{"uuid": str(uuid.uuid4()), "flow": "xtls-rprx-vision"}],
            "tls": {
                "enabled": True,
                "server_name": sni,
                "reality": {
                    "enabled": True,
                    "handshake": {"server": sni, "server_port": 443},
                    "private_key": private_key,
                    "short_id": [secrets.token_hex(8)],
                },
            },
        })
    elif protocol == "vless-ws":
        tls = build_tls_config(args, interactive, tag, server_path)
        ws_path = args.ws_path or f"/{secrets.token_hex(8)}"
        if not ws_path.startswith("/"):
            ws_path = "/" + ws_path
        inbound.update({
            "type": "vless",
            "users": [{"uuid": str(uuid.uuid4())}],
            "transport": {"type": "ws", "path": ws_path},
            "tls": tls,
        })
    else:
        tls = build_tls_config(args, interactive, tag, server_path)
        inbound.update({
            "type": "hysteria2",
            "users": [{"password": secrets.token_urlsafe(24)}],
            "tls": tls,
        })
        if _ask_obfs(args, interactive):
            inbound["obfs"] = {"type": "salamander", "password": secrets.token_urlsafe(16)}

    cfg = {
        "log": {"level": "info", "timestamp": True},
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "direct"}],
    }
    if args.tailscale:
        cfg["endpoints"] = [build_tailscale_endpoint(args, interactive, server_path, tag)]
    return cfg, tag


def validate_singbox_config(path: Path) -> None:
    exe = shutil.which("sing-box")
    if not exe:
        eprint("[warn] sing-box binary not found; skipping config validation")
        return
    result = subprocess.run([exe, "check", "-c", str(path)], capture_output=True, text=True)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise SystemExit(f"[error] sing-box check failed for {path}:\n{detail}")
    eprint(f"[ok] sing-box check passed: {path}")


# ------------------------- main -------------------------

def add_conversion_output_args(p):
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
    p.add_argument("--rule-set-base-url", default=None, help="Serve geosite-cn.srs/geoip-cn.srs from this base URL in the sing-box client config")
    p.add_argument("--geosite-url", default=None, help="Explicit geosite-cn rule-set URL override for the sing-box client config")
    p.add_argument("--geoip-url", default=None, help="Explicit geoip-cn rule-set URL override for the sing-box client config")
    p.add_argument("--rule-set-detour", choices=["direct", "proxy", CLIENT_TAILSCALE_TAG], default=None, help="Outbound detour for remote rule-set downloads (default: proxy, or direct with custom URLs; ts-ep uses the embedded client Tailscale endpoint)")
    p.add_argument("--google-ipv6-override", default=os.environ.get(GOOGLE_IPV6_OVERRIDE_ENV), help=f"IPv6 address to override google.com to in TUN configs (default: ${GOOGLE_IPV6_OVERRIDE_ENV}; omitted means disabled)")
    p.add_argument("--no-auto-detect-interface", dest="auto_detect_interface", action="store_false", default=True, help="Do not bind client sockets to the default interface (needed when connecting through Tailscale)")
    p.add_argument("--client-tailscale", action="store_true", help="Embed a Tailscale endpoint (ts-ep) in the sing-box client so the phone joins the tailnet itself (sing-box only)")
    p.add_argument("--client-tailscale-auth-key", default=None, help=f"Tailscale auth key for the client endpoint (default: ${CLIENT_TS_AUTH_KEY_ENV}, or interactive login URL when omitted)")
    p.add_argument("--client-tailscale-hostname", default=None, help="Tailscale node hostname for the client endpoint")
    p.add_argument("--client-tailscale-state-dir", default=None, help="Tailscale state directory for the client endpoint (relative paths use the app's working dir; default: client-tailscale-state)")
    p.add_argument("--rule-set-cache-file", default=None, help="Enable experimental.cache_file at this path so remote rule sets persist on disk (use the same path in non-TUN bootstrap and TUN profiles to share the cache)")


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Convert sing-box server config to client configs (vless/hysteria2). Use 'generate' to create a fresh server config interactively."
    )
    p.add_argument("server_config", nargs="?", default=None, help="Path to sing-box server config JSON (default: auto-detect)")
    add_conversion_output_args(p)
    return p.parse_args(argv)


def parse_generate_args(argv=None):
    p = argparse.ArgumentParser(
        prog="singbox2client.py generate",
        description="Interactively generate a fresh sing-box server config with new secrets, then emit client configs.",
    )
    p.add_argument("--protocol", choices=list(GEN_PROTOCOLS), default=None, help="Protocol to generate (default: ask, or vless-reality non-interactively)")
    p.add_argument("--port", type=int, default=None, help="Inbound listen port (default: 443)")
    p.add_argument("--tag", default=None, help="Inbound tag (default: protocol name)")
    p.add_argument("--sni", default=None, help="SNI / handshake domain (Reality) or server name / ACME domain (TLS)")
    p.add_argument("--tls-mode", choices=list(TLS_MODES), default=None, help="TLS certificate source for TLS protocols (default: selfsigned)")
    p.add_argument("--cert", default=None, help="Existing certificate path for --tls-mode cert")
    p.add_argument("--key", default=None, help="Existing private key path for --tls-mode cert")
    p.add_argument("--acme-email", default=None, help="Optional ACME account email")
    p.add_argument("--obfs", action=argparse.BooleanOptionalAction, default=None, help="Enable Hysteria2 salamander obfs (default: yes)")
    p.add_argument("--ws-path", default=None, help="WebSocket path for --protocol vless-ws (default: random)")
    p.add_argument("--tailscale", action="store_true", help="Add a Tailscale endpoint to the generated server config (sing-box only; Clash has no endpoints)")
    p.add_argument("--tailscale-auth-key", default=None, help="Tailscale auth key for --tailscale (default: interactive browser login URL)")
    p.add_argument("--tailscale-hostname", default=None, help="Tailscale node hostname for --tailscale (default: system hostname)")
    p.add_argument("--tailscale-state-dir", default=None, help="Tailscale state directory for --tailscale (default: <server-dir>/<tag>-tailscale-state)")
    p.add_argument("--server-out", default="server.json", help="Output path for the generated server config (default: server.json)")
    p.add_argument("--force", action="store_true", help="Overwrite an existing server config file")
    p.add_argument("--yes", action="store_true", help="Accept defaults without prompting")
    add_conversion_output_args(p)
    return p.parse_args(argv)


def _rule_set_options_from_args(args):
    urls = {}
    base = getattr(args, "rule_set_base_url", None)
    if base:
        base = base.rstrip("/")
        urls["geosite-cn"] = f"{base}/geosite-cn.srs"
        urls["geoip-cn"] = f"{base}/geoip-cn.srs"
    if getattr(args, "geosite_url", None):
        urls["geosite-cn"] = args.geosite_url
    if getattr(args, "geoip_url", None):
        urls["geoip-cn"] = args.geoip_url
    detour = getattr(args, "rule_set_detour", None)
    if detour is None and urls:
        detour = "direct"
    return (urls or None), detour


def emit_clients(cfg: dict, args) -> None:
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
        elif proto == "naive":
            eprint(f"[warn] Clash/Mihomo does not support naive natively; skipped in clash config: {tag}")

    if not sb_outbounds:
        raise SystemExit(f"[error] no supported inbounds found (supported: {', '.join(SB_OUTBOUND_BUILDERS)}). found: {skipped}")

    if skipped:
        eprint(f"[warn] skipped unsupported inbound(s): {', '.join(sorted(set(skipped)))}")

    # B: sing-box client JSON (also needed for sing-box check)
    rule_set_urls, rule_set_detour = _rule_set_options_from_args(args)
    client_auth_key = getattr(args, "client_tailscale_auth_key", None) or os.environ.get(CLIENT_TS_AUTH_KEY_ENV)
    if client_auth_key:
        client_auth_key = client_auth_key.strip() or None
    client_tailscale_enabled = bool(getattr(args, "client_tailscale", False) or client_auth_key)
    client_tailscale = None
    if rule_set_detour == CLIENT_TAILSCALE_TAG and not client_tailscale_enabled:
        raise SystemExit(f"[error] --rule-set-detour {CLIENT_TAILSCALE_TAG} requires --client-tailscale or ${CLIENT_TS_AUTH_KEY_ENV}")
    if client_tailscale_enabled:
        client_tailscale = {
            "tag": CLIENT_TAILSCALE_TAG,
            "state_directory": getattr(args, "client_tailscale_state_dir", None) or "client-tailscale-state",
        }
        if client_auth_key:
            client_tailscale["auth_key"] = client_auth_key
        if getattr(args, "client_tailscale_hostname", None):
            client_tailscale["hostname"] = args.client_tailscale_hostname
    google_ipv6_override = getattr(args, "google_ipv6_override", None)
    if google_ipv6_override:
        try:
            google_ipv6_override = _normalize_ipv6_address(google_ipv6_override)
        except ValueError as exc:
            raise SystemExit(f"[error] --google-ipv6-override: {exc}") from exc
    sb_client = build_singbox_client_config(
        sb_outbounds,
        tun=args.tun,
        rule_set_urls=rule_set_urls,
        rule_set_detour=rule_set_detour,
        auto_detect_interface=getattr(args, "auto_detect_interface", True),
        client_tailscale=client_tailscale,
        rule_set_cache_file=getattr(args, "rule_set_cache_file", None),
        google_ipv6_override=google_ipv6_override,
    )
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
        if clash_proxies:
            print("=" * 60)
            print("CMFA (Clash Meta for Android)")
            print("=" * 60)
            print(f"URL: {clash_url}")
            print_qr_terminal(clash_url, label="Scan (CMFA):")
        else:
            eprint("[warn] no Clash/Mihomo proxies generated; skipping CMFA QR")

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


def main_convert(argv=None) -> None:
    args = parse_args(argv)
    config_path = find_server_config(args.server_config)
    cfg = load_json(config_path)
    emit_clients(cfg, args)


def main_generate(argv=None) -> None:
    args = parse_generate_args(argv)
    interactive = sys.stdin.isatty() and not args.yes
    server_path = Path(args.server_out).expanduser()
    if server_path.exists() and not args.force:
        raise SystemExit(
            f"[error] {server_path} already exists; pass --force to overwrite "
            "(regenerating secrets invalidates existing clients)"
        )
    cfg, tag = build_generated_server_config(args, interactive)
    if args.host is None:
        args.host = _ask(
            "Client server address (blank = auto-detect public IP)",
            allow_blank=True,
            interactive=interactive,
        )
    write_text_secure(server_path, dump_json(cfg), 0o600)
    eprint(f"[ok] server config written: {server_path} (mode 0600)")
    validate_singbox_config(server_path)
    if args.tailscale:
        print_tailscale_guidance(cfg["endpoints"][0], server_path)
    if args.name is None:
        args.name = tag
    emit_clients(cfg, args)


def main():
    argv = sys.argv[1:]
    if argv and argv[0] == "generate":
        main_generate(argv[1:])
    elif argv and argv[0] == "convert":
        main_convert(argv[1:])
    else:
        main_convert(argv)


if __name__ == "__main__":
    main()
