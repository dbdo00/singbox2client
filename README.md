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

`tailnet_serve.py` serves a Tailscale-IP-only page with collapsed platform cards (Windows, mobile/QR, Unix/macOS/Linux), copies commands/QRs, and local `geosite-cn.srs`/`geoip-cn.srs` rule sets. It calls `singbox2client.py convert` per config request instead of serving a fixed file.

### One-time Tailscale setup (OAuth auth-key minting)

sing-box configs fetched from `tailnet-serve` embed their own Tailscale endpoint (`ts-ep`), so the phone joins the tailnet inside sing-box without keeping the Tailscale app VPN running. `tailnet-serve` mints a fresh, single-use Tailscale auth key for each sing-box config download using a Tailscale OAuth client:

1. **ACL tag:** in your tailnet policy (<https://login.tailscale.com/admin/acls>), add the tag under `tagOwners` (tags disable node key expiry by default):
   ```json
   "tagOwners": {
     "tag:phone": ["autogroup:admin"]
   }
   ```
2. **OAuth client:** create one at <https://login.tailscale.com/admin/settings/oauth> with scope **`auth_keys`** (Keys write) and assign the tag (`tag:phone`). Save the client ID and secret.

### Run the server

Pass OAuth credentials via flags or environment variables (`TS_OAUTH_CLIENT_ID`, `TS_OAUTH_CLIENT_SECRET`, `TS_TAGS`):

```bash
export TS_OAUTH_CLIENT_ID='...'
export TS_OAUTH_CLIENT_SECRET='...'
export TS_TAGS='tag:phone'   # comma-separated for multiple tags

tailnet-serve --bind <tailnet-ip> --host <tailnet-ip> --port <port> \
  --config /etc/sing-box/config.json \
  --rule-sets-dir ./tailnet-serve/rule-sets
```

Optional flags: `--tailscale-key-expiry-seconds` (default `1800`, minimum `60` — only the join window expires; node state persists), `--client-tailscale-state-dir` (base directory on the client, default `s2c-ts`, with `-bootstrap`/`-tun` appended), and `--rule-set-cache-file` (default `s2c-rules-cache.db`).

You can pre-populate the folder specified by `--rule-sets-dir` or let the server download them automatically at startup.

### Two-step phone workflow (SFA / sing-box for Android)

The **Mobile devices** card on the web page shows two SFA QR codes:

- **Step 1 — Bootstrap (non-TUN, `client-singbox.json`):** briefly open the Tailscale app on your phone (cellular or Wi-Fi) so it can reach `<tailnet-ip>` and scan/import the Step 1 QR (`sing-box://import-remote-profile`). Start the profile for ~60 seconds. sing-box's embedded `ts-ep` endpoint registers itself on the tailnet with the minted auth key and dials tailnet proxies through `ts-ep`. Rule sets download through the phone's existing Tailscale VPN (`direct` detour), avoiding a startup race while the embedded endpoint is coming online, and are saved into persistent `experimental.cache_file` (`s2c-rules-cache.db`).
- **Step 2 — TUN (`client-singbox-tun.json`):** enable **TUN mode** on the web page, scan/import the Step 2 SFA QR and switch to it. It shares the exact same `cache_file` path and rule-set tags/URLs (SFA resolves relative paths against its app-global working directory), so rule sets load from the cache populated in Step 1 — even on flaky Wi-Fi. TUN routes `100.64.0.0/10` and `fd7a:115c:a1e0::/48` into `ts-ep` instead of excluding them from TUN, so tailnet access and SFA profile auto-updates keep working. You can now disconnect the Tailscale app.

Notes on persistence and updates:
- Non-TUN and TUN use separate `state_directory` (`s2c-ts-bootstrap` / `s2c-ts-tun`) and hostnames (`<name>-bootstrap` / `<name>-tun`) so they never collide. Once a node is registered in its `state_directory`, sing-box ignores `auth_key`, so SFA remote-profile auto-updates (which fetch fresh configs with newly minted keys) do not re-register or break enrollment.
- Keys are single-use (`reusable: false`), non-ephemeral (`ephemeral: false`), pre-authorized, and tagged. Auth keys are passed to `singbox2client.py` via the `SINGBOX2CLIENT_TS_AUTH_KEY` environment variable (never command-line arguments, URLs, or logs).
- Clash/Mihomo configs from `tailnet-serve` do not embed Tailscale or use OAuth minting (they use direct rule-set downloads from `tailnet-serve`).

Rule-set URLs can also be overridden in `convert`/`generate` with `--rule-set-base-url`, `--geosite-url`, `--geoip-url`, and `--rule-set-detour direct|proxy|ts-ep`. To embed a client Tailscale endpoint outside `tailnet-serve`, pass `--client-tailscale` (auth key via `SINGBOX2CLIENT_TS_AUTH_KEY` or `--client-tailscale-auth-key`, plus optional `--client-tailscale-state-dir` and `--client-tailscale-hostname`) and `--rule-set-cache-file <path>`.

For TUN client configs, the optional `google.com` IPv6 override can be set with `--google-ipv6-override <IPv6-address>` or the `SINGBOX2CLIENT_GOOGLE_IPV6_OVERRIDE` environment variable. If neither is set, no override rule is added. The value must be a valid IPv6 address; the setting affects only sing-box TUN configs, not mixed-mode or Clash configs.

```bash
singbox2client convert server.json --tun --google-ipv6-override '<your-IPv6-address>'
# Or configure it through the environment:
SINGBOX2CLIENT_GOOGLE_IPV6_OVERRIDE='<your-IPv6-address>' singbox2client convert server.json --tun
```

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
