# singbox2client

Convert a sing-box server config (`vless`/`hysteria2`) into sing-box and Clash/Mihomo client configs, with SFA/CMFA import QR codes.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/dbdo00/singbox2client/main/singbox2client.py -o ~/.local/bin/singbox2client
chmod +x ~/.local/bin/singbox2client
```

Requires Python 3 and: `pip install qrcode pyyaml`

## Uninstall

```bash
rm -f ~/.local/bin/singbox2client
```
