# Tunnels & Engines

MixGate manages both ends of relay-to-exit tunnels from **Tunnels** (`/tunnels`). When a tunnel is created, edited, toggled, or deleted, `mixgate-master` sends `SYNC_TUNNELS` over mTLS to both the relay (`mixel`) and the exit node (`node_mix`) immediately.

## Engines

Each tunnel uses one of four engines:

| Engine | Binary | Source | Notes |
| :--- | :--- | :--- | :--- |
| `native` | Built-in Go | Embedded in `mixel` and `node_mix` | 12 transports, `carry_tcp` / `carry_udp`, presets, per-tunnel traffic limit, automatic fallback |
| `backhaul` | `backhaul` | `github.com/Musixal/Backhaul` | Generates `[server]` / `[client]` TOML, loopback stats endpoint, auto self-signed PEM for `wss`/`wssmux` |
| `rathole` | `rathole` | `github.com/rathole-org/rathole` | Rust binary; supports `tcp`, `noise` (auto Curve25519 keypair), `tls`, `ws`; separate TCP/UDP service blocks |
| `gost` | `gost` (v3) | `github.com/go-gost/gost` | Generates YAML relay config (`relay+*` + `rtcp`/`rudp`), PSK auth, loopback Prometheus `/metrics` scraping |

External binaries are downloaded in Go from official GitHub Releases into `/usr/local/lib/mixgate/engines/<engine>` (`0755`) and supervised directly via `exec.CommandContext` with crash restart backoff.

You can install or update engines across online servers in **Tunnels -> Tunnel Engines**, or let agents install an engine automatically when a tunnel is assigned to it.

## Transports

### Native Engine (`native`)

| Mode | Carrier | Direction | TCP | UDP | Notes |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `tcpmux` (default) | TCP + SMUX | Reverse | Yes | Yes | Recommended default; avoids datacenter UDP carrier drops |
| `tcp` | TCP pool + HMAC | Reverse | Yes | Yes | Low overhead on clean TCP links |
| `stealth` | AEAD/TLS-framed TCP | Reverse | Yes | Yes | Silently drops unauthenticated probes |
| `ws` | WebSocket (HTTP) | Reverse | Yes | Yes | Custom path and host header |
| `wsmux` | WebSocket + SMUX | Reverse | Yes | Yes | Multiplexed WebSocket |
| `wss` | WebSocket over TLS | Reverse | Yes | Yes | Auto self-signed or custom certificate + SNI |
| `wssmux` | WSS + SMUX | Reverse | Yes | Yes | Multiplexed WSS |
| `udp` | Raw UDP | Reverse | No | Yes | Minimal overhead for single UDP services |
| `udp_kcp` | KCP + FEC over UDP | Reverse | Yes | Yes | Useful on high-loss links where UDP is allowed |
| `udp_quic` | QUIC (`quic-go`) | Reverse | Yes | Yes | Encrypted UDP carrier with ephemeral TLS + PSK |
| `icmp` | ICMP Echo | Reverse / Direct | Yes | Yes | Fallback when TCP and UDP are blocked (Linux root required) |
| `direct` | Direct forward | Relay -> Exit | Yes | Yes | Forwards TCP/UDP directly without a reverse dialer |

Additional native engine options:

- **Presets:** `balanced`, `turbo`, `aggressive`, `throughput` (adjusts pool size, mux connections, channel buffer, heartbeat interval, and `TCP_NODELAY`).
- **Automatic fallback (`fallback_mode`):** Switches to a secondary transport if the primary carrier stays unreachable for more than 30 seconds.
- **Traffic limit (`traffic_limit_bytes`):** Hard byte cap per tunnel (`0` = unlimited).

### Backhaul (`backhaul`)

Supported modes: `tcp`, `tcpmux`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`.

MixGate writes a per-tunnel `config.toml` on both servers, binds an ephemeral loopback `web_port` on the relay to read connection status and traffic counters, and generates TLS certificates automatically when `wss` or `wssmux` is selected without custom certs.

### Rathole (`rathole`)

Supported modes: `tcp`, `noise`, `tls`, `ws`.

When `noise` is selected, MixGate generates a Curve25519 X25519 keypair and distributes `local_private_key` to the relay and `remote_public_key` to the exit node. When both `carry_tcp` and `carry_udp` are enabled, MixGate emits both `<service>_tcp` and `<service>_udp` service blocks automatically.

### GOST v3 (`gost`)

Supported modes: `relay+tcp`, `relay+tls`, `relay+ws`, `relay+wss`, `relay+mwss`, `relay+kcp`, `relay+quic`, `relay+grpc`, `relay+h2`, and `direct`.

The relay runs a `relay` service with `metadata.bind: true`, while the exit node runs `rtcp` and/or `rudp` listeners chained through that relay. A local loopback `metrics` listener exposes byte counters scraped by the agent.

## Carry TCP and Carry UDP

Match `carry_tcp` and `carry_udp` to the inbound protocol you are forwarding:

| Inbound Protocol | `carry_tcp` | `carry_udp` | Typical Carrier |
| :--- | :---: | :---: | :--- |
| VLESS, VMess, Trojan, MTProto | `true` | `false` | `tcpmux`, `tcp`, `wssmux`, `backhaul/tcpmux`, `rathole/noise` |
| WireGuard, AmneziaWG, Hysteria2 | `false` | `true` | `tcpmux` (UDP-over-TCP), `udp_quic`, `udp_kcp`, `gost/relay+quic` |
| Shadowsocks, SOCKS5, mixed | `true` | `true` | `tcpmux`, `backhaul/tcpmux`, `rathole/noise`, `gost/relay+mwss` |

Using `tcpmux` with `carry_udp = true` carries WireGuard or Hysteria2 UDP datagrams inside a TCP carrier between the relay and exit server, while still accepting normal UDP packets from end-user devices on the relay's `listen_port`.

## Required Firewall Ports

For reverse tunnels, only the relay (`mixel`) accepts inbound connections. The exit node (`node_mix`) connects outbound to the relay.

| Server | Port | Protocol | Purpose |
| :--- | :--- | :--- | :--- |
| Relay (`mixel`) | `transport_port` | TCP (or UDP for `udp`, `udp_kcp`, `udp_quic`) | Carrier port dialed by `node_mix` |
| Relay (`mixel`) | `listen_port` | TCP and/or UDP (per `carry_tcp` / `carry_udp`) | Public entry port for VPN clients |
| Exit (`node_mix`) | `target_port` | Localhost (`127.0.0.1`) | Target inbound port; does not need to be public |

Each tunnel card in the UI displays the exact required relay ports.

## Troubleshooting

- **`dial tcp <relay_ip>:<transport_port>: i/o timeout`:** The relay firewall or upstream provider is dropping `transport_port`. Open the port on the relay or switch to `tcpmux` / `wssmux` on port `443` or `8443`.
- **`connection refused`:** `mixel` is not running or another process is bound to `transport_port`. Check `mixel` status and port bindings (`ss -tulpn`).
- **`authentication token mismatch`:** Re-save the tunnel in the UI to trigger an immediate PSK resync to both sides.
- **Target port unreachable in Test Link:** The carrier between relay and exit is up, but nothing is listening on `127.0.0.1:<target_port>` on the exit node. Confirm the linked inbound is enabled and running on `node_mix`.
- **ICMP capability error:** `icmp` mode requires Linux with `CAP_NET_RAW` (root). Ensure `mixel` and `node_mix` run under their default systemd services.
