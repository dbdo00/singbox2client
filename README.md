# singbox2client

Generate a fresh sing-box server config (`vless` + Reality or WebSocket/TLS, `hysteria2`) with new secrets, or convert an existing server config into sing-box and Clash/Mihomo client configs, with SFA/CMFA import QR codes.

## Generate a fresh server config

```bash
singbox2client generate
```

Walks through a few options (protocol, port, SNI/TLS mode, tag), generates new keys/passwords/tokens, writes `server.json` with mode `0600`, validates it with `sing-box check`, then produces the client artifacts and QR codes. Non-interactive use is supported via flags (`--yes`, `--protocol`, `--host`, etc.); see `singbox2client generate --help`.

### Tailscale endpoint

```bash
singbox2client generate --tailscale
```

Adds a `tailscale` endpoint to the generated `server.json` using a relative state directory (`<tag>-tailscale-state` by default, resolved by sing-box from its working directory so the config stays portable across Linux and Windows; override with `--tailscale-state-dir`). This is sing-box only (Clash/Mihomo has no endpoint concept) and requires sing-box 1.12+ (validated on 1.14.9).

- **Browser login (default):** start `sing-box run -c server.json`; sing-box prints `Waiting for authentication: https://login.tailscale.com/a/...`. Open that URL in a browser to grant tailnet permissions. The URL is generated fresh by sing-box on each unauthenticated start. On Windows, run the same command in PowerShell or Command Prompt, or use the sing-box dashboard under **Tools > Endpoints**.
- **Auth key:** create one at <https://login.tailscale.com/admin/settings/keys> and pass `--tailscale-auth-key <key>` (optional `--tailscale-hostname`, `--tailscale-state-dir`). For automated key creation, see OAuth clients at <https://login.tailscale.com/admin/settings/oauth>.

## Tailnet-only config page

`tailnet_serve.py` serves a Tailscale-IP-only page with collapsed platform cards (Windows, mobile/QR, Unix/macOS/Linux), copies commands/QRs, and local `geosite-cn.srs`/`geoip-cn.srs` rule sets. It calls `singbox2client.py convert` per config request instead of serving a fixed file:

```bash
tailnet-serve --bind <tailnet-ip> --host <tailnet-ip> --port <port> \
  --config /etc/sing-box/config.json \
  --rule-sets-dir ./tailnet-serve/rule-sets
```

You can pre-populate the folder specified by `--rule-sets-dir` or let the server download them automatically at startup.

Rule-set URLs can also be overridden in `convert`/`generate` with `--rule-set-base-url`, `--geosite-url`, `--geoip-url`, and `--rule-set-detour direct|proxy`.

## Convert an existing server config

```bash
singbox2client convert server.json
# or: singbox2client server.json
```

## Install

```bash
mkdir -p ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/dbdo00/singbox2client/master/singbox2client.py -o ~/.local/bin/singbox2client
curl -fsSL https://raw.githubusercontent.com/dbdo00/singbox2client/master/tailnet_serve.py -o ~/.local/bin/tailnet-serve
chmod +x ~/.local/bin/singbox2client ~/.local/bin/tailnet-serve
ln -sf singbox2client ~/.local/bin/singbox2client.py
```

Requires Python 3 and: `pip install qrcode pyyaml`. Reality key generation and self-signed certificates use `cryptography` (or `pynacl`/`sing-box`/`openssl` fallbacks); install with `pip install cryptography` for the smoothest experience.

## Uninstall

```bash
rm -f ~/.local/bin/singbox2client ~/.local/bin/singbox2client.py ~/.local/bin/tailnet-serve
```
