# MixGate

[![Release](https://img.shields.io/github/v/release/Mrzinex/MixGate?style=flat-square&color=007aff)](https://github.com/Mrzinex/MixGate/releases)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Mrzinex/MixGate?style=flat-square&color=00add8)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-34c759.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Mrzinex/MixGate/ci.yml?branch=main&style=flat-square)](.github/workflows/ci.yml)

**English** | [فارسی (Persian)](README.fa.md)

**MixGate v0.4.0** is an open-source, multi-node VPN and multi-engine Iran-to-Foreign tunnel control plane written in Go and React. It unites **Native Linux Kernel WireGuard & AmneziaWG**, full **Xray-core** protocol parity, **MTProto v2** Fake-TLS proxies, **Classic VPNs**, and **4 Managed Tunnel Engines** (`Native Pure-Go`, official `Musixal/Backhaul`, `rathole-org/rathole`, and `go-gost/gost` v3) behind a zero-shell mTLS architecture and an **Apple Liquid Glass** bilingual (`EN` LTR / `FA` RTL) interface.

---

## Preview

| Apple Liquid Glass Dashboard | Multi-Engine Tunnel Matrix |
| :---: | :---: |
| ![MixGate Dashboard](docs/assets/dashboard.png) | ![MixGate Tunnels](docs/assets/tunnels.png) |

---

## What's New in v0.4.0

- **4 Managed Tunnel Engines:** Choose between MixGate's expanded **Native Pure-Go Engine** (12 transports: `tcp`, `tcpmux`, `stealth`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`, `udp_kcp`, `udp_quic`, `icmp`, `direct`) or auto-installed official binaries for **`Backhaul`**, **`Rathole`**, and **`GOST v3`** — all downloaded in pure Go from official GitHub Releases and supervised without shell execution.
- **Immediate Dual-Side Tunnel Sync & Live Diagnostics:** Every tunnel create/edit/toggle pushes configuration immediately to both Iran (`mixel`) and Foreign (`node_mix`) agents, defaults to reliable `tcpmux` (with `carry_udp` for WireGuard/AmneziaWG/Hysteria2), displays required Iran firewall ports, and surfaces separate live Iran Listener & Foreign Dialer diagnostics.
- **Atomic Inbound-to-Client Propagation:** Editing any inbound's port, SNI, shortId, flow, MTU, or subnet automatically cascades to attached clients, managed hosts, linked tunnels, live `/sub/:token` subscriptions, and both `node_mix` and `mixel` agents.
- **Dedicated Tunnels Workspace:** Cleanly separated **Tunnels** (`/tunnels`: Tunnels, Iran Relays, Tunnel Engines) from **Nodes** (`/nodes`: VPN Nodes and Federated Remote Panels).
- **Apple Liquid Glass UI Redesign:** Calm, translucent Liquid Glass surfaces in Dark and Light mode, Apple System Blue accents, floating detached sidebar, segmented capsules, zero native `<select>` or `<input type="date">` controls, and full EN/FA RTL support.
- **Complete OpenAPI 3.1 & Documentation Suite:** 100% documented Panel + Public Bot v1 APIs and HMAC-signed Webhooks with an interactive in-panel runner.

---

## Feature Matrix

| Area | Capabilities |
| :--- | :--- |
| **VPN Engines (`node_mix`)** | Kernel **WireGuard** & **AmneziaWG** (`wgctrl-go` + `netlink`), **Xray-core** (`VLESS`, `VMess`, `Trojan`, `Shadowsocks 2022/AEAD`, `Hysteria2`, `SOCKS5`, `HTTP`, `Dokodemo-door`, `REALITY` + Anti-Abuse shield), **MTProto v2** (`mtg/v2` Fake-TLS + Sponsor `ad_tag`), **OpenVPN / L2TP / IKEv2**. |
| **Tunnel Engines (`mixel` <-> `node_mix`)** | **Native Pure-Go** (12 transports, `carry_tcp` / `carry_udp`, presets, traffic limits, auto-fallback), **Backhaul**, **Rathole** (TCP / Noise X25519 / TLS / WebSocket), **GOST v3** (`relay+tcp/tls/ws/wss/mwss/kcp/quic/grpc/h2` + live metrics). |
| **Clients & Subscriptions** | Multi-inbound clients, client groups, smart search, bulk actions, on-hold activation, device limits, dedicated Subscription Server with QR codes, app deep-links, and dynamic live config rendering. |
| **Routing & Federation** | Reusable `WARP`, `WireGuard`, `VLESS`, `VMess` outbounds with per-inbound routing/PBR isolation, plus remote **MixGate** and **`3x-ui`** panel federation. |
| **Migration Center** | Preview and one-click database import from **`3x-ui`**, **`PasarGuard`**, **`Marzban`**, and **`Hiddify`**. |
| **Database & Backups** | Encrypted **SQLite WAL** (default) or **PostgreSQL**, encrypted `.mgbak` export/restore, and scheduled **Nightly Telegram Backups**. |
| **Security Model** | Zero-shell agents (`exec.CommandContext` only), internal Master CA with mTLS 1.3, 10-minute single-use `SHA-256` enrollment tokens, `Argon2id` passwords, `AES-256-GCM` secrets at rest, CSRF, TOTP 2FA, and reseller RBAC quotas. |

---

## Quick Install

### One-Line Linux Installer (Recommended)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Mrzinex/MixGate/main/scripts/install.sh)
```

During installation, you can specify the Panel Port and Subscription Port or press `Enter` to assign conflict-free random ports in `10000-60000`.

### Docker Compose

```bash
git clone https://github.com/Mrzinex/MixGate.git
cd MixGate
docker compose up -d
docker compose logs -f mixgate
```

On first boot, MixGate prints the one-time Super-Admin credentials and secret login URL to stdout.

---

## Documentation

Full guides live in [`docs/`](docs/):

| Guide | Description |
| :--- | :--- |
| [**Architecture & Security**](docs/architecture.md) | Control plane (`mixgate-master`), VPN Node (`node_mix`), Iran Relay (`mixel`), mTLS zero-shell model, SQLite vs PostgreSQL. |
| [**Multi-Engine Tunnels**](docs/tunnels.md) | Native (12 transports), Backhaul, Rathole, GOST v3, transport matrix, Carry TCP/UDP rules, firewall ports checklist, and troubleshooting. |
| [**Inbounds & Clients**](docs/inbounds-and-clients.md) | Kernel WireGuard, AmneziaWG, Xray Reality + Anti-Abuse shield, MTProto v2, multi-inbound clients, groups, smart search, and Subscription Server. |
| [**Migration Center**](docs/migration.md) | Step-by-step migration from `3x-ui`, `PasarGuard`, `Marzban`, and `Hiddify`. |
| [**CLI & Operations**](docs/cli-and-ops.md) | `mix`, `node_mix`, and `mixel` CLI menus, `reset-admin`, `migrate-db`, `enroll-local-node`, nightly Telegram backups, and version switching. |
| [**REST API & Webhooks**](docs/api.md) | Panel API, Public Bot API v1 (`/api/v1/*`), API key scopes, rate limits, and HMAC-SHA256 webhook verification in Python, Node.js, and Go. |

---

## Building from Source

All three binaries compile as pure-Go static executables (`CGO_ENABLED=0`) for `linux/amd64`, `linux/arm64`, and `linux/arm` (`GOARM=7`):

```bash
cd web && npm ci && npm run build && cd ..
bash scripts/audit.sh
go test -race ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/mixgate-master ./cmd/master
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/node_mix ./cmd/node_mix
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/mixel ./cmd/mixel
```

---

## Security & License

- Report security issues via [SECURITY.md](SECURITY.md).
- Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
- Released under the [MIT License](LICENSE).
