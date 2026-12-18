# Inbounds, Clients & Subscription Server Guide

MixGate manages four native VPN engines on `node_mix` alongside unified multi-inbound client identities and a live-derived Subscription Server.

---

## Supported Inbound Engines

### 1. Kernel WireGuard & AmneziaWG
- Managed directly in the Linux kernel via `wgctrl-go` and `netlink` — zero user-space packet copies.
- Automatically allocates unique per-client `/32` IPs from the inbound's configured CIDR subnet and generates per-client Curve25519 keypairs (private keys stored encrypted with `AES-256-GCM`).
- **AmneziaWG** adds configurable DPI obfuscation parameters (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`–`H4`) directly exported into `.conf` profiles and QR codes.

### 2. Xray-core Parity & REALITY Anti-Abuse Shield
- Supports `VLESS`, `VMess`, `Trojan`, `Shadowsocks` (2022 & AEAD), `Hysteria2` (with Salamander obfuscation and port hopping), `SOCKS5`, `HTTP`, and `Dokodemo-door`.
- Transports: `raw` (TCP), `xhttp`, `ws`, `grpc`, `httpupgrade`, `kcp` with `none`, `tls`, and `reality` security.
- **Built-in Reality SNI Probe:** Test candidate destinations directly from the target `node_mix` server to confirm TLS 1.3 + H2/X25519 compatibility and lowest RTT before saving.
- **REALITY Anti-Abuse Shield:** Protects REALITY inbounds from unauthorized probing and abuse while maintaining accurate per-client traffic telemetry via Xray's loopback gRPC stats API.
- **One-Click Auto-Config:** Analyzes target node ports, MTU, fastest DNS, and Reality SNI, then provisions optimized inbounds, an optional `tcpmux` Iran tunnel, and managed hosts in one flow.

### 3. MTProto v2 (`mtg/v2`)
- Embedded pure-Go Telegram MTProto v2 proxy supporting Fake-TLS (`ee...` secrets with decoy SNI domain) and Telegram Sponsor Channel `ad_tag`.
- Exports clickable `tg://proxy?...` deep links and QR codes directly in client exports and subscription pages.

### 4. Classic VPNs
- Typed configuration and client profile generation for `OpenVPN` (`.ovpn`), `L2TP/IPsec`, and `IKEv2` (EAP-MSCHAPv2 / `.mobileconfig`).

---

## Live Inbound-to-Client Propagation (v0.4.0)

In MixGate v0.4.0, client exports (`GET /api/clients/:id/export`) and subscription links (`GET /sub/:token`) **always derive inbound parameters dynamically** from the live `inbounds` table rather than reading stale per-client copies.

When you edit an existing inbound (`PUT /api/inbounds/:id`), MixGate executes an atomic cascade:
1. Updates `client_inbounds.flow` for all attached clients (for example, setting `xtls-rprx-vision` for VLESS+REALITY+TCP or clearing it when switching to `gRPC`/`XHTTP`/`WS` so Xray never rejects the config).
2. Auto-provisions any missing per-client credentials (`uuid`, `password`, or WireGuard keypair + IP) if protocol requirements changed.
3. Re-allocates WireGuard/AmneziaWG client IPs if the inbound's `subnet` CIDR changed and an existing IP falls outside the new range.
4. Updates linked **Managed Hosts** whose port matched the old inbound port, and updates linked **Tunnels** (`target_port` and `carry_udp`) automatically.
5. Immediately pushes `SYNC_STATE` / `SYNC_TUNNELS` to both the target `node_mix` server and every Iran `mixel` relay tunneling to that inbound.

---

## Multi-Inbound Clients, Groups & Smart Search

- **Single Client, Many Protocols:** One client identity can attach to any combination of Xray, WireGuard, AmneziaWG, MTProto, and federated remote panel inbounds under a single traffic quota, expiry date, and subscription URL.
- **On-Hold Activation:** Set `on_hold = true` with a duration (e.g. `30 days`) so the expiry countdown starts only upon the client's first connection.
- **Client Groups:** Organize clients into color-coded groups with optional group-level defaults and instant filtering.
- **Smart Search & Bulk Actions:** Filter by name, UUID, note, group, status (`online`, `active`, `on_hold`, `expired`, `depleted`, `disabled`), or inbound, and apply bulk enable/disable, traffic reset, `+days` extension, or group assignment.

---

## Dedicated Subscription Server

- Runs on an isolated listener and port (`sub_port`) separate from the admin panel.
- Serves:
  - Browser-friendly HTML subscription portal with Light/Dark themes, traffic gauge, countdown timer, QR codes, and one-click app deep-links (v2rayNG, Streisand, Hiddify, Nekobox, WireGuard, AmneziaWG, Telegram).
  - Plain/Base64 subscription responses with standard `Subscription-Userinfo: upload=...; download=...; total=...; expire=...` headers when requested by VPN client apps.
  - Per-inbound **Managed Hosts** overrides (Iran tunnel entry IPs, CDN domains, SNI/Host/Path/ALPN/ECH overrides) so every client immediately receives tunnel or CDN endpoints without touching the underlying inbound.
