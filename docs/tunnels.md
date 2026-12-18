# Multi-Engine Tunnels Guide

MixGate v0.4.0 introduces a **Multi-Engine Tunnel Architecture** that orchestrates both sides of every Iran (`mixel`) <-> Foreign (`node_mix`) link automatically from a single UI under **Tunnels** (`/tunnels`).

Whenever you create, edit, toggle, or delete a tunnel, `mixgate-master` immediately pushes `SYNC_TUNNELS` over mTLS to **both** the Iran `mixel` relay and the Foreign `node_mix` exit server.

---

## Supported Tunnel Engines

| Engine | Implementation | Auto-Installed From | Best For |
| :--- | :--- | :--- | :--- |
| **`native`** | MixGate built-in pure-Go engine (0 external deps) | Built-in | Instant setup, full 12-transport BackPack suite, automatic fallback, per-tunnel traffic limits, and deep diagnostics |
| **`backhaul`** | Official `Musixal/Backhaul` binary | `https://github.com/Musixal/Backhaul/releases` | Battle-tested high-throughput reverse TCP/TCP-Mux/WS/WSS/UDP pools with native TOML config & sniffer stats |
| **`rathole`** | Official `rathole-org/rathole` Rust binary | `https://github.com/rathole-org/rathole/releases` | Ultra-low-overhead Rust reverse tunnel with Curve25519 **Noise** encryption, TLS, and WebSocket |
| **`gost`** | Official `go-gost/gost` v3 binary | `https://github.com/go-gost/gost/releases` | Versatile relay over `gRPC`, `HTTP/2`, `QUIC`, `KCP`, `MWSS`, `TLS`, and Prometheus metrics scraping |

> **Zero-Shell Guarantee:** Official `backhaul`, `rathole`, and `gost` binaries are downloaded in pure Go from hardcoded GitHub Release URLs into `/usr/local/lib/mixgate/engines/<engine>` (`0755`), configured using structured TOML/YAML files written directly by Go, and supervised via `exec.CommandContext` with automatic crash restarts.

You can pre-install or update engines across all online servers in **Tunnels -> Tunnel Engines**, or let MixGate auto-install the engine the first time you assign a tunnel to it.

---

## Complete Transport Comparison

### 1. Native Engine (`native` — 12 Transports)

| Mode | Carrier | Direction | Supports TCP | Supports UDP | Notes |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **`tcpmux`** *(Default)* | TCP + SMUX | Reverse | Yes | Yes (`carry_udp`) | Recommended default; passes strict datacenter UDP filters |
| **`tcp`** | Pre-warmed TCP pool + HMAC | Reverse | Yes | Yes (`carry_udp`) | Lowest CPU overhead for clean TCP links |
| **`stealth`** | AEAD/TLS-framed TCP | Reverse | Yes | Yes (`carry_udp`) | Silently drops unauthenticated active probes |
| **`ws`** | WebSocket (HTTP) | Reverse | Yes | Yes (`carry_udp`) | HTTP upgrade camouflage with custom path/host |
| **`wsmux`** | WebSocket + SMUX | Reverse | Yes | Yes (`carry_udp`) | Multiplexed WebSocket |
| **`wss`** | Secure WebSocket (TLS) | Reverse | Yes | Yes (`carry_udp`) | Auto self-signed or custom TLS cert + SNI |
| **`wssmux`** | Secure WebSocket + SMUX | Reverse | Yes | Yes (`carry_udp`) | Encrypted multiplexed WSS |
| **`udp`** | Raw UDP carrier | Reverse | No | Yes | Minimal framing for single UDP services |
| **`udp_kcp`** | KCP + FEC over UDP | Reverse | Yes | Yes (`carry_udp`) | Forward Error Correction for high-packet-loss routes |
| **`udp_quic`** | QUIC (`quic-go`) over UDP | Reverse | Yes | Yes (`carry_udp`) | Self-tuning encrypted UDP carrier with ephemeral TLS + PSK |
| **`icmp`** | ICMP Echo (`xDi`-style) | Reverse/Direct | Yes | Yes | Emergency fallback when TCP & UDP are blocked (Linux root required) |
| **`direct`** | Stateless Forward | Direct (Iran -> Foreign) | Yes | Yes | Direct packet/stream forwarding without reverse dialer |

**Native Engine Extras:**
- **Performance Presets:** `balanced`, `turbo`, `aggressive`, `throughput` (auto-tunes connection pool, SMUX streams, channel buffer, heartbeat, and `TCP_NODELAY`).
- **Automatic Fallback (`fallback_mode`):** If the primary carrier stays unreachable for more than 30 seconds, the tunnel automatically switches to your chosen fallback transport.
- **Per-Tunnel Traffic Limit (`traffic_limit_bytes`):** Enforces a hard byte cap per tunnel (`0` = unlimited).

### 2. Backhaul Engine (`backhaul`)
- Supported modes: `tcp`, `tcpmux`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`.
- Generates native `[server]` TOML on Iran (`mixel`) with loopback `web_port` sniffer stats and `[client]` TOML on Foreign (`node_mix`) with `connection_pool`, `aggressive_pool`, `mux_version = 2`, and auto-generated TLS PEMs for `wss`/`wssmux`.

### 3. Rathole Engine (`rathole`)
- Supported modes: `tcp`, `noise`, `tls`, `ws` (`websocket`).
- For `noise`, MixGate automatically generates a valid Curve25519 X25519 keypair (`local_private_key` on Iran, `remote_public_key` on Foreign).
- Automatically generates separate `_tcp` and `_udp` service blocks when both `carry_tcp` and `carry_udp` are enabled.

### 4. GOST v3 Engine (`gost`)
- Supported modes: `relay+tcp`, `relay+tls`, `relay+ws`, `relay+wss`, `relay+mwss`, `relay+kcp`, `relay+quic`, `relay+grpc`, `relay+h2`, plus `direct`.
- Configures mutual PSK-derived authentication, `metadata.bind: true` on Iran `mixel`, `rtcp`/`rudp` reverse listeners on Foreign `node_mix`, and a loopback Prometheus `/metrics` endpoint for live `rx_bytes`/`tx_bytes` reporting.

---

## Carry TCP & Carry UDP Rules

Always match `carry_tcp` and `carry_udp` to the forwarded inbound protocol:

| Inbound Protocol | `carry_tcp` | `carry_udp` | Recommended Carrier |
| :--- | :---: | :---: | :--- |
| **VLESS / VMess / Trojan / MTProto** | `true` | `false` | `tcpmux`, `tcp`, `wssmux`, `backhaul/tcpmux`, `rathole/noise` |
| **WireGuard / AmneziaWG / Hysteria2** | `false` | `true` | `tcpmux` (UDP-over-TCP), `udp_quic`, `udp_kcp`, `gost/relay+quic` |
| **Shadowsocks / SOCKS5 / Mixed** | `true` | `true` | `tcpmux`, `backhaul/tcpmux`, `rathole/noise`, `gost/relay+mwss` |

> **Why `tcpmux` with `carry_udp = true` is the default for WireGuard/AmneziaWG:** Many Iranian datacenters throttle or drop raw UDP between Iran and Europe. Carrying WireGuard UDP datagrams inside a `tcpmux` or `wssmux` carrier avoids UDP carrier drops while still exposing a normal UDP `listen_port` to end-user devices in Iran.

---

## Firewall Ports Checklist

For every reverse tunnel, **only the Iran (`mixel`) server needs open inbound ports** — the Foreign (`node_mix`) server initiates outbound connections to Iran:

| Server | Port | Protocol | Purpose |
| :--- | :--- | :--- | :--- |
| **Iran (`mixel`)** | `transport_port` | TCP (or UDP for `udp`/`udp_kcp`/`udp_quic`) | Control & carrier port dialed by Foreign `node_mix` |
| **Iran (`mixel`)** | `listen_port` | TCP and/or UDP (per `carry_tcp`/`carry_udp`) | Public entry port that end-user VPN clients connect to |
| **Foreign (`node_mix`)** | `target_port` | Localhost (`127.0.0.1`) | No public firewall rule required when traffic enters via reverse tunnel |

Each tunnel card in **Tunnels** displays the exact **Required Iran Ports** badge so you can verify your UFW/iptables rules at a glance.

---

## Troubleshooting

1. **Stuck on `Pending` / `Down`:** Expand the tunnel card to read both **Iran Listener** and **Kharej Dialer** live diagnostics:
   - `dial tcp <iran_ip>:<transport_port>: i/o timeout` — Iran firewall or datacenter is blocking `transport_port`. Open it on Iran or switch to `tcpmux` / `wssmux` on port `443`/`8443`.
   - `connection refused` — `mixel` is offline or another service already occupies `transport_port`.
   - `authentication token mismatch` — Click **Save** on the tunnel to force an immediate dual-side resync of the shared PSK.
2. **Use "Test Link":** Click **Test Link** on any tunnel card to verify end-to-end carrier reachability, measured RTT, and whether the target inbound port on `node_mix` is actively listening.
3. **ICMP Tunnel Capability Error:** `icmp` mode requires Linux root (`CAP_NET_RAW`). Run `mixel` and `node_mix` via their default systemd root services.
