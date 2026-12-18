# MixGate

[![Release](https://img.shields.io/github/v/release/Mrzinex/MixGate?style=flat-square&color=0ea5e9)](https://github.com/Mrzinex/MixGate/releases)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Mrzinex/MixGate?style=flat-square&color=00add8)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Mrzinex/MixGate/ci.yml?branch=main&style=flat-square)](.github/workflows/ci.yml)

**English** | [فارسی (Persian)](README.fa.md)

**MixGate** is a multi-node, Quad-Engine VPN & Auto-Tunnel management panel built in Go and React — uniting Native Linux Kernel WireGuard/AmneziaWG, full Xray-core protocol parity, MTProto Fake-TLS proxies with Sponsor Ad-Tags, Classic VPNs, optional Iran-to-Foreign auto-tunneling, and multi-panel federation behind a zero-shell mTLS control plane.

---

## Preview

> **Demo & Screenshots**
>
> Replace these placeholders with your 15-second walkthrough GIF and live dashboard captures before publishing a release.

| Dashboard & Node Telemetry | Inbound & Managed Hosts |
| :---: | :---: |
| `![MixGate Dashboard](docs/assets/dashboard.png)` | `![MixGate Inbounds](docs/assets/inbounds.png)` |

---

## Key Capabilities

| Capability | Description |
| :--- | :--- |
| **Engine A — Kernel WireGuard & AmneziaWG** | Native Linux kernel-space WireGuard (`wgctrl-go` + `netlink`) and AmneziaWG for maximum throughput and minimal latency without user-space overhead. |
| **Engine B — Xray-core Parity** | Full `3x-ui`-grade support for `VLESS`, `VMess`, `Trojan`, `Shadowsocks` (2022/AEAD), `Hysteria2` (Salamander obfs & port hopping), `SOCKS5`, `HTTP`, and `Dokodemo-door` across `TCP`, `XHTTP`, `WS`, `gRPC`, `HTTPUpgrade`, and `KCP` with `TLS` & `REALITY`. |
| **Engine C — MTProto v2 Fake-TLS** | Built-in MTProto proxy engine supporting bare 32-hex keys, Fake-TLS `ee...` decoy domains, and global/per-client Telegram Sponsor Channel `ad_tag`. |
| **Engine D — Classic VPNs** | Typed configuration management for `L2TP/IPsec`, `IKEv2` (EAP-MSCHAPv2), and `OpenVPN` with automatic `.ovpn` profile export. |
| **Optional Auto-Tunneling (`mixel`)** | Dedicated Iran relay agent supporting Direct/Reverse UDP and TCP-Mux / FakeTCP encapsulation with configurable MTU, keepalive, and live RTT/packet-loss telemetry. |
| **Multi-Panel Federation** | Aggregate remote **MixGate** panels (with `Read-Only`, `Client-Management`, or `Full-Control` RBAC) and external **`MHSanaei/3x-ui`** panels into a single control plane and unified subscription link. |
| **Managed Hosts** | Per-inbound client-facing endpoints for Iran tunnels, CDNs, custom domains, SNI/Host/path/ALPN/ECH overrides, and live export previews. |
| **Isolated Per-Inbound Routing & WARP** | Reusable `WireGuard`, `WARP` (with `reserved` bytes), `VMess`, and `VLESS` outbounds with strict per-inbound isolation, IP/CIDR allow/block lists, and `netlink` PBR offload only for routed WireGuard interfaces. |
| **Multi-Admin Reseller Quotas** | Independent reseller login paths, granular node/inbound permissions, traffic/expiry/user quotas (`0` = unlimited), and strict UI/API isolation. |
| **Dedicated Subscription Server** | Isolated HTTP/HTTPS listener and port with customizable themes, QR codes, device app links, `Subscription-Userinfo` headers, and automatic domain fallback. |
| **Public Bot API & Webhooks** | Versioned `/api/v1` REST API with scoped API keys, built-in OpenAPI 3.1 docs, HMAC-signed webhooks, and Telegram Bot reporting + encrypted `.mgbak` backups. |
| **Zero-Shell mTLS Security** | Mutual TLS with internal Master CA, single-use 10-minute `SHA-256` enrollment tokens, `Argon2id` passwords, `AES-256-GCM` database encryption at rest, CSRF, rate-limiting, TOTP 2FA, and zero remote shell execution on agents. |

---

## Architecture

```text
                         +-----------------------------------------+
                         |          MixGate Master Panel           |
                         |  - Hardened Admin UI (Secret Base Path) |
                         |  - Encrypted SQLite WAL (AES-256-GCM)   |
                         |  - Public Bot API (/api/v1) & Webhooks  |
                         |  - Telegram Bot & Encrypted Backups     |
                         +------+--------------+------------+------+
                                |              |            |
           Dedicated Port       |   mTLS 1.3   |            |  REST / Token
      +-------------------------+   Control    |            +----------------------+
      |                             Plane      |                                   |
      v                           (Port 2083)  |                                   v
+------------------+                           |                        +---------------------+
| Subscription     |               +-----------+-----------+            | Federated Panels    |
| Server           |               |                       |            | - Remote MixGate    |
| - Isolated Port  |               v                       v            | - MHSanaei/3x-ui    |
| - Unified Configs|      +-----------------+     +-----------------+   +---------------------+
| - QR & Themes    |      | node_mix Agent  |     | mixel Agent     |
+------------------+      | (Foreign/Direct)|<--->| (Iran Relay)    |
                          | - Kernel WG/AWG | Tun | - Direct/Rev UDP|
                          | - Xray-core     |     | - TCP-Mux/FakeTCP
                          | - MTProto v2    |     | - RTT Telemetry |
                          | - Classic VPN   |     +-----------------+
                          +-----------------+
```

---

## Quick Install

### One-Line Linux Installer (Recommended)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Mrzinex/MixGate/main/scripts/install.sh)
```

During installation, you will be prompted for the Panel Port and Sub Link Port. Press `Enter` to automatically assign conflict-free random ports in `10000-60000`.

### Docker Compose

```bash
git clone https://github.com/Mrzinex/MixGate.git
cd mixgate
docker compose up -d
docker compose logs -f mixgate
```

Initial one-time Super-Admin credentials and secret login path are printed to stdout on first boot.

---

## CLI Management Reference

### Master Panel CLI (`mix` / `mixgate`)

Run `mix` (or `mixgate`) on the Master server to open the interactive management menu:

1. `Install / Update`
2. `Change Installed Version`
3. `Change Panel Port`
4. `Change Sub Link Port`
5. `Obtain SSL Certificate for Panel Domain`
6. `Set Panel Domain`
7. `Set Sub Link Domain`
8. `Start / Stop Panel`
9. `Debugger`
10. `Uninstall Panel`

### Node Server CLI (`node_mix`)

Enrolled via the single-use `bash <(curl -fsSL ...)` command generated in **Node Servers & Node Panels**. Run `node_mix` with no arguments:

1. `Update & Sync with Master Panel Version`
2. `Start / Stop Node Agent`
3. `Troubleshoot / Diagnostics`
4. `Uninstall Node Agent`

### Iran Tunnel CLI (`mixel`)

Enrolled via the single-use `bash <(curl -fsSL ...)` command generated for Iran relay nodes. Run `mixel` with no arguments:

1. `Update & Sync with Master Panel Version`
2. `View Active Tunnels & Latency`
3. `Troubleshoot / Diagnostics`
4. `Uninstall Tunnel Agent`

---

## Building from Source

```bash
make audit
make test
make build-all
```

To build multi-arch Linux release artifacts (`amd64`, `arm64`, `armv7`) with SHA-256 `checksums.txt`:

```bash
make release-local
```

---

## Security & Contributing

- Please read [SECURITY.md](SECURITY.md) before reporting vulnerabilities.
- Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
- Licensed under the [MIT License](LICENSE).
