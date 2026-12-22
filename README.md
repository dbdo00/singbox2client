# singbox2client

Generate a fresh sing-box server config (`vless` + Reality or WebSocket/TLS, `hysteria2`) with new secrets, or convert an existing server config into sing-box and Clash/Mihomo client configs, with SFA/CMFA import QR codes.

## Generate a fresh server config

```bash
singbox2client generate
```

Walks through a few options (protocol, port, SNI/TLS mode, tag), generates new keys/passwords/tokens, writes `server.json` with mode `0600`, validates it with `sing-box check`, then produces the client artifacts and QR codes. Non-interactive use is supported via flags (`--yes`, `--protocol`, `--host`, etc.); see `singbox2client generate --help`.

## Convert an existing server config

```bash
singbox2client convert server.json
# or: singbox2client server.json
```

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/dbdo00/singbox2client/main/singbox2client.py -o ~/.local/bin/singbox2client
chmod +x ~/.local/bin/singbox2client
```

Requires Python 3 and: `pip install qrcode pyyaml`. Reality key generation and self-signed certificates use `cryptography` (or `pynacl`/`sing-box`/`openssl` fallbacks); install with `pip install cryptography` for the smoothest experience.

## Uninstall

```bash
rm -f ~/.local/bin/singbox2client
```
