# Memory

## Project Overview
Single-file Python CLI `singbox2client.py` (plus `README.md`, `test_singbox2client.py`).

Two modes:
- `generate`: interactively or via flags create a fresh sing-box server config with new secrets (UUID, Reality X25519 keypair + short_id, WS path, Hysteria2 password/obfs, self-signed cert), write it with mode `0600`, validate with `sing-box check`, then emit client artifacts.
- `convert`: read an existing server config JSON and emit client artifacts (sing-box client JSON, Clash/Mihomo YAML, share links, SFA/CMFA QR codes, tokenized HTTP serve).

Supported server inbounds for conversion: `vless`, `hysteria2`, `naive`.
Supported `generate` protocols: `vless-reality`, `vless-ws`, `hysteria2` (TLS modes: `selfsigned`, `cert`, `acme`).

See `@README.md` for user-facing usage. There is no package.json/Node tooling.

## Code Style Guidelines
- Use descriptive variable names.
- Follow existing patterns in the single-file script.
- Extract complex conditions into meaningful boolean variables.
- Do not duplicate client-building logic between generator and converter.

## Architecture Notes
- Core direction: the server config dict is the single source of truth. `build_generated_server_config()` builds an inbound with fresh secrets; `emit_clients(cfg, args)` reuses the existing builders to generate all client artifacts.
- `emit_clients(cfg, args)` handles host resolution, name prefixing, client file writes, share links, optional HTTP serve and SFA/CMFA QR output.
- `build_singbox_client_config(outbounds, tun=...)` shares the same DoH DNS configuration for TUN and mixed/non-TUN:
  - `dns-cn`: HTTPS DoH `1.12.12.12/dns-query` (direct).
  - `dns-remote`: HTTPS DoH `1.1.1.1/dns-query` with `detour` set to the proxy outbound.
  - `final: dns-remote`, `strategy: ipv4_only`, `default_domain_resolver: dns-cn`.
  - Avoid plain UDP DNS (`223.5.5.5`, `8.8.8.8`); it caused rule-set resolution failures (`geosite-cn context canceled`).
- Remote rule sets `geosite-cn` / `geoip-cn` use SagerNet `@rule-set` binary `.srs` files from `fastly.jsdelivr.net`. In sing-box 1.14+, download them through the proxy using top-level `http_clients` (`detour: <proxy_tag>`) and per-rule-set `http_client`. Do not use deprecated `download_detour` (removed in 1.16).
- Reality public key is derived from `private_key` via `cryptography`/`pynacl`; generated configs also populate `_KNOWN_REALITY_PUBLIC_KEYS` so conversion works even when the keypair came from `sing-box generate reality-keypair`.
- Avoid overwriting an existing generated server config unless `--force` is passed, because regenerating secrets invalidates all existing clients.
- Queqiao (`bojieli/queqiao`) is out of scope for config generation: its gateway state, mTLS identities and invitation URIs are managed by `queqiaod provider` commands, not JSON/YAML files.

## Common Workflows
Generate server + client configs:
```bash
python3 singbox2client.py generate
python3 singbox2client.py generate --yes --protocol vless-reality --host 203.0.113.10 --no-serve
```

Convert an existing server config:
```bash
python3 singbox2client.py convert server.json
# legacy positional form is also supported:
python3 singbox2client.py server.json
```

Run unit tests:
```bash
python3 -m unittest -v test_singbox2client.py
```

Validate generated configs manually (requires `sing-box`):
```bash
sing-box check -c server.json
sing-box check -c client-singbox.json
```

Dependencies: Python 3; `qrcode` and `pyyaml` for artifacts/QR; optional `cryptography`/`pynacl`/`openssl`/`sing-box` for Reality keys and self-signed certificates.
