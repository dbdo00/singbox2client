# singbox2client

Generate a fresh sing-box server config (`vless` + Reality or WebSocket/TLS, `hysteria2`) with new secrets, or convert an existing server config into sing-box and Clash/Mihomo client configs, with SFA/CMFA import QR codes.

## Generate a fresh server config

```bash
singbox2client generate
```

Walks through a few options (protocol, port, SNI/TLS mode, tag), generates new keys/passwords/tokens, writes `server.json` with mode `0600`, validates it with `sing-box check`, then produces the client artifacts and QR codes. Non-interactive use is supported via flags (`--yes`, `--protocol`, `--host`, etc.); see `singbox2client generate --help`.

## Config page (`tailnet_serve.py`)

`tailnet_serve.py` serves a Tailscale-IP-only web page with collapsed platform cards (Windows, mobile/QR, Unix/macOS/Linux) and import QR codes. It calls `singbox2client.py convert` per config request.

```bash
tailnet-serve --bind <tailnet-ip> --host <tailnet-ip> --port <port> \
  --config /etc/sing-box/config.json \
  --rule-sets-dir ./tailnet-serve/rule-sets
```

### How generated client configs work

- **Direct public-IP proxy:** `vless` / `hysteria2` outbounds connect to the server's auto-detected public IP (no Tailscale endpoint is embedded in the client config).
- **Rule sets (`geosite-cn`, `geoip-cn`):** Downloaded from `fastly.jsdelivr.net` via the proxy outbound (`--rule-set-detour proxy`), so CN direct routing works without needing Tailscale on the phone.
- **Google IPv6 DNS rule:** `sing-box` client configs include a dynamic DNS rule (`{"domain_suffix": ["google.com"], "server": "dns-remote", "strategy": "ipv6_only"}`) with no hardcoded IP, and TUN mode (`tun-in`) enables both IPv4 (`172.19.0.1/30`) and IPv6 (`fdfe:dcba:9876::1/126`) addresses plus `route.auto_detect_interface: true` to avoid Android TUN routing loops.
- **Optional `google.com` IPv6 override:** If needed, you can still set `--google-ipv6-override <IPv6-address>` or `SINGBOX2CLIENT_GOOGLE_IPV6_OVERRIDE`.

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
