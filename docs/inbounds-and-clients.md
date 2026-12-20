# Inbounds, Clients & Subscriptions

`node_mix` runs four VPN engines on exit servers, while `mixgate-master` tracks client identities, quotas, managed hosts, and subscription rendering.

## Inbound Engines

### Kernel WireGuard & AmneziaWG

- Interfaces and peers are configured directly in the Linux kernel via `wgctrl-go` and `netlink`.
- Each client attached to a WireGuard or AmneziaWG inbound gets a unique `/32` IP from the inbound's CIDR subnet and a Curve25519 keypair. Private keys are stored encrypted with `AES-256-GCM`.
- AmneziaWG adds obfuscation parameters (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1` through `H4`), exported directly in `.conf` files and QR codes.

### Xray-core

- Supported protocols: `VLESS`, `VMess`, `Trojan`, `Shadowsocks` (2022 and AEAD), `Hysteria2` (Salamander obfuscation and port hopping), `SOCKS5`, `HTTP`, and `Dokodemo-door`.
- Supported transports: `raw` (TCP), `xhttp`, `ws`, `grpc`, `httpupgrade`, `kcp` with `none`, `tls`, or `reality` security.
- **Reality SNI Probe:** Probes candidate target domains from the selected `node_mix` server to verify TLS 1.3 + H2/X25519 support and measure RTT before creating the inbound.
- **Auto-Config:** Checks open ports, MTU, DNS latency, and Reality SNI on the selected server, then creates the inbound, an optional `tcpmux` relay tunnel, and matching managed hosts.

### MTProto v2 (`mtg/v2`)

- Embedded Go MTProto proxy supporting standard 32-hex secrets, Fake-TLS `ee...` secrets with a decoy domain, and Telegram sponsor `ad_tag`.
- Exports `tg://proxy?...` links and QR codes on client exports and subscription pages.

### Classic VPNs

- Manages configuration and client profile exports for OpenVPN (`.ovpn`), L2TP/IPsec, and IKEv2 (`.mobileconfig`).

## Inbound Edit Propagation

Client exports (`GET /api/clients/:id/export`) and subscription links (`GET /sub/:token`) read inbound settings directly from the live `inbounds` table rather than cached per-client snapshots.

Updating an inbound (`PUT /api/inbounds/:id`) performs a single transaction that:

1. Updates `client_inbounds.flow` for all attached clients (for example, applying `xtls-rprx-vision` on VLESS + Reality + TCP, or clearing `flow` when switching to `gRPC`, `XHTTP`, or `WS` so Xray accepts the config).
2. Generates missing per-client credentials (`uuid`, `password`, or WireGuard keypair and IP) if the updated protocol needs them.
3. Re-allocates client `wg_ip` addresses if a WireGuard or AmneziaWG inbound's subnet changes and an old IP falls outside the new CIDR.
4. Updates managed hosts (`inbound_hosts`) whose port matched the old inbound port, and updates linked tunnels (`target_port` and `carry_udp`).
5. Immediately pushes `SYNC_STATE` and `SYNC_TUNNELS` to the target `node_mix` server and any `mixel` relay tunneling to that inbound.

## Clients, Groups & Bulk Actions

- **Multi-inbound clients:** Attach any combination of Xray, WireGuard, AmneziaWG, MTProto, and federated remote inbounds to one client. Traffic and expiry limits apply across all attached inbounds.
- **On-hold activation:** Enable `on_hold` with a day count so the expiry timer starts on first connection rather than at creation time.
- **Groups:** Assign clients to named groups for filtering and organization.
- **Search and bulk actions:** Filter clients by name, UUID, note, group, inbound, or status (`online`, `active`, `on_hold`, `expired`, `depleted`, `disabled`), then apply bulk enable/disable, traffic reset, expiry extension, or group changes.
- **Operational views:** Quickly filter enabled clients expiring within seven days, clients at 90% traffic usage, or currently online clients. Sort by name, expiry, or consumed traffic.
- **Saved views and CSV:** Save reusable node/inbound/group/status and operational filters in this browser (search text is deliberately not saved because it may contain a pasted subscription token). Export the currently filtered client list as CSV; exported traffic values are in GiB and subscription tokens are excluded.

## Managed Hosts & Subscription Server

The subscription server listens on its own port (`sub_port`), separate from the admin panel.

- Browser requests receive an HTML status page with traffic usage, expiry countdown, QR codes, and app links (v2rayNG, Streisand, Hiddify, Nekobox, WireGuard, AmneziaWG, Telegram).
- The responsive subscription page supports English, Persian, Russian, and Simplified Chinese, automatically detects the browser locale, and provides a mobile action bar for copying the link or jumping to app downloads.
- VPN client app requests receive Base64/plain configuration text with standard `Subscription-Userinfo: upload=...; download=...; total=...; expire=...` headers.
- **Managed Hosts** override the client-facing address, port, SNI, Host header, path, ALPN, or ECH settings per inbound (for example, pointing clients to an Iran relay IP or a CDN domain without changing the origin inbound).
