#!/usr/bin/env python3
"""Tailnet-only config page server.

Calls singbox2client.py as a subprocess to generate fresh client configs on
demand. Serves the page, generated configs, and locally cached geo rule sets
only on the Tailscale interface (or loopback for testing).
"""
from __future__ import annotations

import argparse
import html
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

TAILSCALE_API_BASE = "https://api.tailscale.com/api/v2"
CLIENT_TS_AUTH_KEY_ENV = "SINGBOX2CLIENT_TS_AUTH_KEY"

TAILNET_RANGE = ipaddress.ip_network("100.64.0.0/10")
RULE_SET_FILES = {
    "geosite-cn.srs": [
        "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs",
        "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs",
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
    ],
    "geoip-cn.srs": [
        "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
        "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
    ],
}


def eprint(*args):
    print(*args, file=sys.stderr, flush=True)


def check_private_bind(host: str, label: str) -> None:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise SystemExit(f"[error] {label} must be a literal IP address: {host}")
    if ip.is_unspecified or ip.is_global or not (ip.is_loopback or ip in TAILNET_RANGE):
        raise SystemExit(
            f"[error] refusing {label}={host}: use the Tailscale IP (100.64.0.0/10) or loopback; "
            "do not bind to a global/wildcard address"
        )


def url_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def ensure_rule_sets(directory: Path) -> dict[str, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, urls in RULE_SET_FILES.items():
        path = directory / name
        data = path.read_bytes() if path.is_file() else b""
        if not data.startswith(b"SRS") or len(data) < 100:
            data = None
            last_error = None
            for url in urls:
                try:
                    eprint(f"[serve] downloading {name} from {url}")
                    with urllib.request.urlopen(url, timeout=30) as resp:
                        candidate = resp.read()
                    if candidate.startswith(b"SRS") and len(candidate) > 100:
                        data = candidate
                        break
                    last_error = f"invalid SRS payload from {url}"
                except Exception as ex:
                    last_error = f"{url}: {ex}"
            if data is None:
                raise SystemExit(f"[error] cannot download rule set {name}: {last_error}")
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, path)
            eprint(f"[serve] cached {path} ({len(data)} bytes)")
        else:
            eprint(f"[serve] using cached {path} ({len(data)} bytes)")
        paths[name] = path
    return paths


def qr_svg(data: str) -> str:
    try:
        import qrcode
    except ImportError:
        raise SystemExit("[error] python qrcode module is required for page QR codes (pip install qrcode)")
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=1, border=4)
    qr.add_data(data)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    size = len(matrix)
    rects = []
    for y, row in enumerate(matrix):
        for x, cell in enumerate(row):
            if cell:
                rects.append(f'<rect x="{x}" y="{y}" width="1" height="1"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
        f'class="qr" role="img" aria-label="QR code">'
        f'<rect width="{size}" height="{size}" fill="#fff"/>'
        f'<g fill="#000">{"".join(rects)}</g></svg>'
    )


ICON_WINDOWS = (
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" '
    'd="M3 3h8.4v8.4H3zm9.6 0H21v8.4h-8.4zM3 12.6h8.4V21H3zm9.6 0H21V21h-8.4z"/></svg>'
)
ICON_MOBILE = (
    '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7">'
    '<rect x="6" y="2.2" width="12" height="19.6" rx="2.2"/>'
    '<line x1="10.5" y1="18.4" x2="13.5" y2="18.4"/></svg>'
)
ICON_TERMINAL = (
    '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7">'
    '<rect x="2.5" y="4" width="19" height="16" rx="2"/>'
    '<path d="M6.5 9l3 3-3 3M11.5 15h6"/></svg>'
)
ICON_LINK = (
    '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7">'
    '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.5 1.5"/>'
    '<path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.5-1.5"/></svg>'
)


def _code_block(label: str, command: str, tun_command: str | None = None) -> str:
    tun_command = command if tun_command is None else tun_command
    return (
        '<div class="cmd-block">'
        '<div class="code-box">'
        f'<div class="code-head"><span class="cmd-label">{html.escape(label)}</span>'
        '<button type="button" class="copy-btn" aria-label="Copy command">Copy</button></div>'
        f'<pre><code data-mixed="{html.escape(command, quote=True)}" '
        f'data-tun="{html.escape(tun_command, quote=True)}">{html.escape(command)}</code></pre>'
        "</div>"
        "</div>"
    )


def _detail_card(icon: str, title: str, body: str) -> str:
    return (
        '<details class="card">'
        f'<summary><span class="icon">{icon}</span>'
        f'<span class="label">{html.escape(title)}</span>'
        '<span class="chevron" aria-hidden="true">›</span></summary>'
        f'<div class="card-body">{body}</div>'
        "</details>"
    )


def _more_commands(body: str) -> str:
    return (
        '<details class="more-cmds">'
        '<summary><span class="more-label">More commands</span>'
        '<span class="chevron" aria-hidden="true">›</span></summary>'
        f'<div class="more-body">{body}</div>'
        "</details>"
    )


def render_page(state) -> str:
    base = f"http://{url_host(state.host)}:{state.port}/{state.token}"
    sb_url = f"{base}/client-singbox.json"
    sb_tun_url = f"{base}/client-singbox-tun.json"
    clash_url = f"{base}/client-clash.yaml"
    clash_tun_url = f"{base}/client-clash-tun.yaml"
    rules_base = f"{base}/rule-sets"
    sfa_link = f"sing-box://import-remote-profile?url={quote(sb_url, safe='')}#{quote(state.name, safe='')}"
    sfa_tun_link = f"sing-box://import-remote-profile?url={quote(sb_tun_url, safe='')}#{quote(state.name, safe='')}"

    def win_persist(url: str) -> str:
        return (
            f"Invoke-WebRequest -Uri '{url}' -OutFile client-singbox.json\n"
            "$exe = (Get-Command sing-box.exe -ErrorAction Stop).Source\n"
            "$cfg = (Resolve-Path client-singbox.json).Path\n"
            "$tr = '\"' + $exe + '\" run -c \"' + $cfg + '\"'\n"
            'schtasks /Create /TN "sing-box" /TR $tr /SC ONLOGON /RL HIGHEST /F\n'
            "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)\n"
            'Set-ScheduledTask -TaskName "sing-box" -Settings $settings\n'
            'schtasks /Run /TN "sing-box"'
        )

    def unix_persist(url: str) -> str:
        return (
            f"curl -fsSL '{url}' -o client-singbox.json\n"
            "mkdir -p ~/.config/systemd/user\n"
            "printf '[Unit]\\nDescription=sing-box client\\n[Service]\\nExecStart=%s run -c %s\\n"
            "Restart=always\\n[Install]\\nWantedBy=default.target\\n' "
            "\"$(command -v sing-box)\" \"$PWD/client-singbox.json\" > ~/.config/systemd/user/sing-box.service\n"
            "systemctl --user daemon-reload\n"
            "systemctl --user enable --now sing-box.service"
        )

    windows_body = (
        _code_block(
            "PowerShell (persistent, Task Scheduler, run as Administrator)",
            win_persist(sb_url),
            win_persist(sb_tun_url),
        )
        + _code_block(
            "PowerShell (Invoke-WebRequest)",
            f"Invoke-WebRequest -Uri '{sb_url}' -OutFile client-singbox.json\n"
            "sing-box.exe run -c client-singbox.json",
            f"Invoke-WebRequest -Uri '{sb_tun_url}' -OutFile client-singbox.json\n"
            "sing-box.exe run -c client-singbox.json",
        )
        + _more_commands(
            _code_block(
                "PowerShell (curl.exe)",
                f"curl.exe -fsSL '{sb_url}' -o client-singbox.json\n"
                "sing-box.exe run -c client-singbox.json",
                f"curl.exe -fsSL '{sb_tun_url}' -o client-singbox.json\n"
                "sing-box.exe run -c client-singbox.json",
            )
            + _code_block(
                "Command Prompt (sing-box tools fetch)",
                f'sing-box.exe tools fetch "{sb_url}" > client-singbox.json\n'
                "sing-box.exe run -c client-singbox.json",
                f'sing-box.exe tools fetch "{sb_tun_url}" > client-singbox.json\n'
                "sing-box.exe run -c client-singbox.json",
            )
        )
    )

    mobile_body = (
        '<div class="qr-grid mixed-qrs">'
        f'<figure><figcaption>sing-box (SFA) — Step 1: Bootstrap</figcaption>{qr_svg(sfa_link)}</figure>'
        f'<figure><figcaption>Clash Meta (CMFA)</figcaption>{qr_svg(clash_url)}</figure>'
        "</div>"
        '<div class="qr-grid tun-qrs">'
        f'<figure><figcaption>sing-box (SFA, TUN) — Step 2</figcaption>{qr_svg(sfa_tun_link)}</figure>'
        f'<figure><figcaption>Clash Meta (CMFA, TUN)</figcaption>{qr_svg(clash_tun_url)}</figure>'
        "</div>"
        '<p class="hint"><strong>sing-box (SFA) two-step bootstrap:</strong><br>'
        "Step 1 (Bootstrap, non-TUN): scan the Step 1 SFA QR. To download the config the phone must reach this page "
        "(open the Tailscale app on cellular/wifi first). Start the profile for ~60 seconds: sing-box joins the tailnet "
        "itself (embedded Tailscale endpoint, no Tailscale app VPN needed afterwards) and downloads geosite/geoip rule "
        "sets into the shared persistent cache.<br>"
        "Step 2 (TUN): enable <em>TUN mode</em> above, scan the Step 2 SFA QR and switch to it. Rule sets load from the "
        "same persistent cache, and tailnet routes (100.64.0.0/10) stay inside sing-box so you can disconnect the "
        "Tailscale app.</p>"
    )

    unix_body = (
        _code_block(
            "Linux (persistent, systemd user service)",
            unix_persist(sb_url),
            unix_persist(sb_tun_url),
        )
        + _code_block(
            "Shell (curl)",
            f"curl -fsSL '{sb_url}' -o client-singbox.json && "
            "sing-box run -c client-singbox.json",
            f"curl -fsSL '{sb_tun_url}' -o client-singbox.json && "
            "sing-box run -c client-singbox.json",
        )
        + _more_commands(
            _code_block(
                "Bash (process substitution)",
                f"sing-box run -c <(curl -fsSL '{sb_url}')",
                f"sing-box run -c <(curl -fsSL '{sb_tun_url}')",
            )
        )
    )

    urls_body = (
        _code_block("sing-box config URL", sb_url, sb_tun_url)
        + _code_block("Clash config URL", clash_url, clash_tun_url)
        + _code_block("Rule-set base URL (served on tailnet)", rules_base)
        + '<p class="hint">You must be connected to Tailscale to reach this page and these URLs. '
        "Check with <code>tailscale status</code> and <code>tailscale ip -4</code>.</p>"
    )

    cards = "".join([
        _detail_card(ICON_WINDOWS, "Windows", windows_body),
        _detail_card(ICON_MOBILE, "Mobile devices", mobile_body),
        _detail_card(ICON_TERMINAL, "Unix / macOS / Linux", unix_body),
        _detail_card(ICON_LINK, "URLs & Tailscale check", urls_body),
    ])

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>sing-box client config</title>
<style>
:root {{ color-scheme: light dark; --bg:#f4f5f7; --card:#fff; --text:#111827; --muted:#6b7280; --border:#e5e7eb; --accent:#2563eb; --code-bg:#f3f4f6; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#111827; --card:#1f2937; --text:#f9fafb; --muted:#9ca3af; --border:#374151; --accent:#60a5fa; --code-bg:#111827; }} }}
* {{ box-sizing: border-box; }}
body {{ margin:0; padding:22px 14px 40px; background:var(--bg); color:var(--text); font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
main {{ max-width:720px; margin:0 auto; }}
h1 {{ font-size:22px; margin:0 0 4px; }}
.sub {{ color:var(--muted); margin:0 0 14px; font-size:14px; }}
.mode-bar {{ display:flex; align-items:center; gap:12px; margin:0 0 14px; flex-wrap:wrap; }}
.mode-toggle {{ display:inline-flex; align-items:center; gap:8px; padding:6px 12px; border:1px solid var(--border); border-radius:999px; background:var(--card); cursor:pointer; font-size:14px; font-weight:600; user-select:none; }}
.mode-toggle input {{ width:16px; height:16px; accent-color:var(--accent); margin:0; }}
.tun-hint {{ color:var(--muted); font-size:13px; display:none; }}
body.tun-mode .tun-hint {{ display:inline; }}
.card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; margin:10px 0; overflow:hidden; }}
summary {{ list-style:none; cursor:pointer; display:flex; align-items:center; gap:12px; padding:15px 16px; user-select:none; }}
summary::-webkit-details-marker {{ display:none; }}
summary:hover {{ background:rgba(127,127,127,.08); }}
.icon {{ width:24px; height:24px; display:inline-flex; color:var(--accent); flex:0 0 auto; }}
.icon svg {{ width:24px; height:24px; }}
.label {{ font-weight:600; font-size:16px; flex:1; }}
.chevron {{ color:var(--muted); font-size:24px; line-height:1; transition:transform .15s; }}
details[open] .chevron {{ transform:rotate(90deg); }}
.card-body {{ padding:0 16px 16px; border-top:1px solid var(--border); }}
.more-cmds {{ margin-top:12px; border-top:1px dashed var(--border); padding-top:4px; }}
.more-cmds > summary {{ padding:7px 0; gap:6px; color:var(--muted); }}
.more-cmds > summary:hover {{ background:transparent; color:var(--text); }}
.more-label {{ font-size:13px; font-weight:600; flex:1; }}
.more-cmds .chevron {{ font-size:18px; }}
.more-body {{ padding-top:2px; }}
.cmd-block {{ margin-top:14px; }}
.code-box {{ background:var(--code-bg); border:1px solid var(--border); border-radius:8px; overflow:hidden; }}
.code-head {{ display:flex; align-items:center; justify-content:space-between; gap:10px; padding:6px 10px; border-bottom:1px solid var(--border); background:rgba(127,127,127,.06); }}
.cmd-label {{ color:var(--muted); font-size:12px; font-weight:600; text-transform:uppercase; letter-spacing:.03em; margin:0; }}
.copy-btn {{ border:1px solid var(--border); background:var(--card); color:var(--muted); border-radius:6px; padding:2px 9px; font-size:12px; font-weight:600; cursor:pointer; flex:0 0 auto; }}
.copy-btn:hover {{ color:var(--text); border-color:var(--accent); }}
pre {{ margin:0; padding:10px 12px; background:transparent; overflow-x:auto; font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }}
code {{ font-family:inherit; word-break:break-all; }}
.qr-grid {{ display:flex; flex-wrap:wrap; gap:20px; padding-top:14px; justify-content:center; }}
.qr-grid.tun-qrs {{ display:none; }}
body.tun-mode .qr-grid.mixed-qrs {{ display:none; }}
body.tun-mode .qr-grid.tun-qrs {{ display:flex; }}
figure {{ margin:0; text-align:center; }}
figcaption {{ font-size:13px; color:var(--muted); margin-bottom:8px; }}
.qr {{ width:190px; height:190px; max-width:100%; border:1px solid var(--border); border-radius:8px; background:#fff; }}
.hint {{ color:var(--muted); font-size:13px; margin:12px 0 0; }}
</style>
</head>
<body>
<main>
<h1>sing-box client configuration</h1>
<p class="sub">Choose a platform below to view commands or QR codes.</p>
<div class="mode-bar">
  <label class="mode-toggle"><input type="checkbox" id="tun-toggle"><span>TUN mode</span></label>
  <span class="tun-hint">Run as Administrator / root</span>
</div>
{cards}
</main>
<script>
var tunToggle = document.getElementById("tun-toggle");
function applyMode() {{
  var on = !!(tunToggle && tunToggle.checked);
  document.body.classList.toggle("tun-mode", on);
  document.querySelectorAll("pre code[data-mixed]").forEach(function (code) {{
    code.textContent = on ? code.dataset.tun : code.dataset.mixed;
  }});
}}
if (tunToggle) {{
  tunToggle.addEventListener("change", applyMode);
}}
window.addEventListener("pageshow", function () {{
  document.querySelectorAll("details").forEach(function (d) {{ d.open = false; }});
  if (tunToggle) {{ tunToggle.checked = false; }}
  applyMode();
}});
applyMode();
document.querySelectorAll(".copy-btn").forEach(function (btn) {{
  btn.addEventListener("click", function () {{
    var block = btn.closest(".cmd-block");
    var code = block ? block.querySelector("pre code") : null;
    var text = code ? code.textContent : "";
    function done() {{
      var old = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(function () {{ btn.textContent = old; }}, 1400);
    }}
    function fallback() {{
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      var ok = false;
      try {{ ok = document.execCommand("copy"); }} catch (e) {{}}
      document.body.removeChild(ta);
      if (ok) done();
    }}
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(text).then(done, fallback);
    }} else {{
      fallback();
    }}
  }});
}});
</script>
</body>
</html>
"""


def _tailscale_hostname(label: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", (label or "").lower()).strip("-")
    return (cleaned or "singbox-client")[:63].strip("-")


class TailscaleKeyMinter:
    """Mints short-lived, single-use, non-ephemeral Tailscale auth keys via an OAuth client."""

    def __init__(self, client_id: str, client_secret: str, tags: list[str],
                 expiry_seconds: int = 1800, api_base: str = TAILSCALE_API_BASE):
        self.client_id = client_id
        self.client_secret = client_secret
        self.tags = list(tags)
        self.expiry_seconds = int(expiry_seconds)
        self.api_base = api_base.rstrip("/")
        self._token = None
        self._token_expires_at = 0.0
        self._lock = threading.Lock()

    def _get_oauth_token(self) -> str:
        now = time.time()
        if self._token and now < self._token_expires_at:
            return self._token
        form = urlencode({
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.api_base}/oauth/token",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        token = data.get("access_token")
        if not token:
            raise RuntimeError("Tailscale OAuth response missing access_token")
        expires_in = int(data.get("expires_in", 3600))
        self._token = token
        self._token_expires_at = now + max(60, expires_in - 120)
        return token

    def mint_auth_key(self) -> str:
        with self._lock:
            token = self._get_oauth_token()
            payload = {
                "capabilities": {
                    "devices": {
                        "create": {
                            "reusable": False,
                            "ephemeral": False,
                            "preauthorized": True,
                            "tags": self.tags,
                        }
                    }
                },
                "expirySeconds": self.expiry_seconds,
            }
            req = urllib.request.Request(
                f"{self.api_base}/tailnet/-/keys",
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            key = data.get("key")
            if not key:
                raise RuntimeError("Tailscale keys response missing key")
            return key


class TailnetState:
    def __init__(self, args, rule_set_paths, minter=None):
        self.token = args.token
        self.bind = args.bind
        self.host = args.host
        self.port = args.port
        self.config_path = Path(args.config).expanduser()
        self.script_path = Path(args.script).expanduser()
        self.rule_sets = rule_set_paths
        self.name = args.name
        self.minter = minter
        self.client_ts_state_dir = getattr(args, "client_tailscale_state_dir", None) or "s2c-ts"
        self.rule_set_cache_file = getattr(args, "rule_set_cache_file", None) or "s2c-rules-cache.db"

    @property
    def prefix(self) -> str:
        return f"/{self.token}"


class Handler(BaseHTTPRequestHandler):
    server_version = "tailnet-serve"

    def _send(self, status: int, body: bytes, content_type: str, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        state: TailnetState = self.server.state
        path = urlsplit(self.path).path
        prefix = state.prefix

        if path in (prefix, prefix + "/"):
            body = render_page(state).encode("utf-8")
            self._send(200, body, "text/html; charset=utf-8")
            return
        if path == prefix + "/client-singbox.json":
            self._serve_generated("singbox")
            return
        if path == prefix + "/client-singbox-tun.json":
            self._serve_generated("singbox-tun")
            return
        if path == prefix + "/client-clash.yaml":
            self._serve_generated("clash")
            return
        if path == prefix + "/client-clash-tun.yaml":
            self._serve_generated("clash-tun")
            return
        if "/rule-sets/" in path:
            name = path.rsplit("/rule-sets/", 1)[1]
            rule_path = state.rule_sets.get(name)
            if not rule_path:
                self._send(404, b"not found\n", "text/plain; charset=utf-8")
                return
            try:
                data = rule_path.read_bytes()
            except OSError:
                self._send(404, b"not found\n", "text/plain; charset=utf-8")
                return
            self._send(200, data, "application/octet-stream")
            return
        self._send(404, b"not found\n", "text/plain; charset=utf-8")

    def _serve_generated(self, kind: str):
        state: TailnetState = self.server.state
        is_singbox = kind.startswith("singbox")
        base_rules = f"http://{url_host(state.host)}:{state.port}{state.prefix}/rule-sets"
        env = None
        if is_singbox:
            if state.minter is None:
                self._send(
                    503,
                    b"Tailscale OAuth key minter is not configured on this server\n",
                    "text/plain; charset=utf-8",
                )
                return
            try:
                auth_key = state.minter.mint_auth_key()
            except Exception as ex:
                # Do not leak tokens/keys in error details; only log the exception type/message safely.
                eprint(f"[serve] Tailscale auth key mint failed ({type(ex).__name__}): {ex}")
                self._send(
                    502,
                    b"failed to mint Tailscale auth key; check server OAuth settings\n",
                    "text/plain; charset=utf-8",
                )
                return
            suffix = "tun" if kind.endswith("-tun") else "bootstrap"
            state_dir = f"{state.client_ts_state_dir.rstrip('/')}-{suffix}"
            hostname = _tailscale_hostname(f"{state.name}-{suffix}")
            env = dict(os.environ, **{CLIENT_TS_AUTH_KEY_ENV: auth_key})
        eprint(f"[serve] generating fresh {kind} config via {state.script_path}")
        with tempfile.TemporaryDirectory(prefix="tailnet-serve-") as td:
            sb_path = Path(td) / "client-singbox.json"
            clash_path = Path(td) / "client-clash.yaml"
            cmd = [
                sys.executable,
                str(state.script_path),
                "convert",
                str(state.config_path),
                "--host",
                state.host,
                "--rule-set-base-url",
                base_rules,
                "--rule-set-detour",
                "ts-ep" if is_singbox else "direct",
                "--no-auto-detect-interface",
                "--singbox-out",
                str(sb_path),
                "--clash-out",
                str(clash_path),
                "--no-serve",
            ]
            if is_singbox:
                cmd.extend([
                    "--client-tailscale",
                    "--client-tailscale-state-dir",
                    state_dir,
                    "--client-tailscale-hostname",
                    hostname,
                    "--rule-set-cache-file",
                    state.rule_set_cache_file,
                ])
            if kind.endswith("-tun"):
                cmd.append("--tun")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=90, env=env)
            if result.returncode != 0:
                detail = (result.stderr or result.stdout).strip()
                eprint(f"[serve] generation failed: {detail}")
                self._send(
                    500,
                    f"config generation failed:\n{detail}\n".encode("utf-8"),
                    "text/plain; charset=utf-8",
                )
                return
            target = sb_path if kind.startswith("singbox") else clash_path
            try:
                data = target.read_bytes()
            except OSError:
                self._send(500, b"generated file missing\n", "text/plain; charset=utf-8")
                return
            content_type = (
                "application/json; charset=utf-8"
                if kind.startswith("singbox")
                else "text/yaml; charset=utf-8"
            )
            self._send(200, data, content_type)

    def log_message(self, fmt, *args):
        eprint(f"[http] {self.address_string()} - {fmt % args}")


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Tailnet-only sing-box config web page")
    p.add_argument("--config", default="/etc/sing-box/config.json", help="Live sing-box server config")
    p.add_argument(
        "--script",
        default=str(Path(__file__).resolve().with_name("singbox2client.py")),
        help="Path to singbox2client.py",
    )
    p.add_argument("--bind", required=True, help="Tailscale IP (or loopback for testing) to bind")
    p.add_argument("--host", default=None, help="Host/IP used in URLs (default: --bind)")
    p.add_argument("--port", type=int, required=True, help="HTTP port to listen on")
    p.add_argument(
        "--rule-sets-dir",
        default=str(Path(__file__).resolve().parent / "tailnet-serve" / "rule-sets"),
        help="Directory for cached geosite-cn.srs / geoip-cn.srs",
    )
    p.add_argument("--token", default=None, help="URL token (default: read/create <rule-sets-parent>/token)")
    p.add_argument("--name", default="singbox", help="Profile name in SFA import link")
    p.add_argument(
        "--tailscale-oauth-client-id",
        default=os.environ.get("TS_OAUTH_CLIENT_ID"),
        help="Tailscale OAuth client ID with auth_keys scope (env: TS_OAUTH_CLIENT_ID)",
    )
    p.add_argument(
        "--tailscale-oauth-client-secret",
        default=os.environ.get("TS_OAUTH_CLIENT_SECRET"),
        help="Tailscale OAuth client secret (env: TS_OAUTH_CLIENT_SECRET)",
    )
    p.add_argument(
        "--tailscale-tags",
        default=os.environ.get("TS_TAGS"),
        help="Comma-separated ACL tags for minted devices, e.g. tag:phone (env: TS_TAGS; tags must be in tagOwners)",
    )
    p.add_argument(
        "--tailscale-key-expiry-seconds",
        type=int,
        default=1800,
        help="Lifetime of minted single-use auth keys for joining the tailnet (default: 1800s)",
    )
    p.add_argument(
        "--client-tailscale-state-dir",
        default="s2c-ts",
        help="Base Tailscale state directory for client endpoints (-bootstrap/-tun appended; default: s2c-ts)",
    )
    p.add_argument(
        "--rule-set-cache-file",
        default="s2c-rules-cache.db",
        help="Shared client experimental.cache_file path for persisted rule sets (default: s2c-rules-cache.db)",
    )
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    check_private_bind(args.bind, "--bind")
    args.host = args.host or args.bind
    check_private_bind(args.host, "--host")
    if not 1 <= args.port <= 65535:
        raise SystemExit(f"[error] invalid port: {args.port}")
    tags = [t.strip() for t in (args.tailscale_tags or "").split(",") if t.strip()]
    if not args.tailscale_oauth_client_id or not args.tailscale_oauth_client_secret or not tags:
        raise SystemExit(
            "[error] Tailscale OAuth credentials and tags are required to mint client auth keys:\n"
            "  set --tailscale-oauth-client-id (or TS_OAUTH_CLIENT_ID),\n"
            "      --tailscale-oauth-client-secret (or TS_OAUTH_CLIENT_SECRET),\n"
            "      --tailscale-tags tag:phone (or TS_TAGS).\n"
            "Create an OAuth client with auth_keys scope at https://login.tailscale.com/admin/settings/oauth\n"
            "and add the tag to tagOwners in your tailnet ACL policy."
        )
    if args.tailscale_key_expiry_seconds < 60:
        raise SystemExit("[error] --tailscale-key-expiry-seconds must be >= 60")
    rule_sets_dir = Path(args.rule_sets_dir).expanduser()
    token_path = rule_sets_dir.parent / "token"
    if args.token is None:
        if token_path.is_file() and token_path.read_text().strip():
            args.token = token_path.read_text().strip()
            eprint(f"[serve] using persistent token from {token_path}")
        else:
            args.token = secrets.token_urlsafe(16)
            token_path.parent.mkdir(parents=True, exist_ok=True)
            token_path.write_text(args.token + "\n")
            try:
                os.chmod(token_path, 0o600)
            except OSError:
                pass
            eprint(f"[serve] wrote persistent token to {token_path}")
    if "/" in args.token:
        raise SystemExit("[error] token must not contain '/'")

    script_path = Path(args.script).expanduser()
    config_path = Path(args.config).expanduser()
    if not script_path.is_file():
        raise SystemExit(f"[error] generator script not found: {script_path}")
    if not config_path.is_file():
        raise SystemExit(f"[error] server config not found: {config_path}")
    try:
        json.loads(config_path.read_text())
    except Exception as ex:
        raise SystemExit(f"[error] invalid server config JSON {config_path}: {ex}")

    rule_set_paths = ensure_rule_sets(rule_sets_dir)
    minter = TailscaleKeyMinter(
        client_id=args.tailscale_oauth_client_id,
        client_secret=args.tailscale_oauth_client_secret,
        tags=tags,
        expiry_seconds=args.tailscale_key_expiry_seconds,
    )
    state = TailnetState(args, rule_set_paths, minter=minter)
    httpd = Server((args.bind, args.port), Handler)
    httpd.state = state
    page_url = f"http://{url_host(args.host)}:{args.port}/{args.token}/"
    print(f"Serving tailnet-only config page at {page_url}", flush=True)
    eprint(f"[serve] bound to {args.bind}:{args.port}; rule sets from {args.rule_sets_dir}")
    eprint(f"[serve] generator: {script_path}; source config: {config_path}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
