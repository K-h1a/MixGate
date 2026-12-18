# Architecture & Security

MixGate splits control-plane state from VPN and tunnel execution across three static Go binaries (`CGO_ENABLED=0`). Agents connect outbound to the master server over mutually authenticated TLS 1.3 (`mTLS`).

## Topology

```text
                       +-----------------------------------------+
                       |         mixgate-master (Panel)          |
                       |  - Embedded web UI behind secret path   |
                       |  - SQLite WAL or PostgreSQL             |
                       |  - Panel API (/api) & Bot API (/api/v1) |
                       |  - Telegram bot & scheduled backups     |
                       +-------+-------------------+------+------+
                               |                   |      |
            Dedicated Port     |  mTLS 1.3 Hub     |      |  HTTPS REST
       +-----------------------+  (Default :2083)  |      +--------------------+
       |                                           |                           |
       v                                           |                           v
+------------------+                  +------------+-----------+      +-------------------+
| Subscription     |                  |                        |      | Remote Panels     |
| Server           |                  v                        v      | - MixGate         |
| - Separate port  |       +--------------------+    +----------------+ - MHSanaei/3x-ui  |
| - Live configs   |       | node_mix (Exit)    |<-->| mixel (Relay)  +-------------------+
| - QR & app links |       | - Kernel WG / AWG  |Tun | - Native Go    |
+------------------+       | - Xray-core        |    | - Backhaul     |
                           | - MTProto (mtg/v2) |    | - Rathole      |
                           | - Classic VPNs     |    | - GOST v3      |
                           | - Tunnel dialer    |    | - Tunnel server|
                           +--------------------+    +----------------+
```

## Binaries

### `mixgate-master`

Runs the control plane, database, internal certificate authority, mTLS agent hub, subscription server, and web UI (embedded in the binary via `//go:embed`).

- Listens on three ports: the admin panel port, the subscription server port (`sub_port`), and the mTLS control hub port (`2083` by default).
- Pushes typed RPC frames (`SYNC_STATE`, `SYNC_TUNNELS`, `TEST_TUNNEL`, `INSTALL_ENGINE`, `RESTART_ENGINE`, `SELF_UPDATE`) to connected agents whenever configuration changes.
- Polls linked remote MixGate and `3x-ui` panels in the background.

### `node_mix`

Runs on exit (or direct-access) VPN servers.

- Configures Linux kernel WireGuard and AmneziaWG interfaces using `wgctrl-go` and `netlink`.
- Manages `xray-core` configuration and reads per-client traffic counters via Xray's local gRPC stats API.
- Runs embedded `mtg/v2` MTProto proxies and writes configs for OpenVPN, L2TP/IPsec, and IKEv2.
- Acts as the exit side of reverse tunnels, dialing the relay (`mixel`) and forwarding incoming streams or datagrams to `127.0.0.1:<target_port>`.
- Sends periodic heartbeats with CPU, RAM, disk, network rates, client traffic deltas, online IPs, installed engine versions, and per-tunnel dialer status.

### `mixel`

Runs on relay servers (for example, domestic Iran servers forwarding traffic to exit nodes).

- Runs the listener side of reverse tunnels (and forwarders for direct tunnels) using the configured engine (`native`, `backhaul`, `rathole`, or `gost`).
- Binds both the carrier port (`transport_port`) and the public client entry port (`listen_port`).
- Reports tunnel status, RTT, packet loss, byte counters, listener errors, and installed engine versions to `mixgate-master`.

## Security Model

### No Remote Shell Execution

Neither `node_mix` nor `mixel` executes shell commands (`sh -c`, `bash -c`) or accepts arbitrary command strings from the master.

External binaries (`xray`, `backhaul`, `rathole`, `gost`) are downloaded in Go from hardcoded official GitHub Release URLs, configured via structured JSON, TOML, or YAML files written by Go, and started with `exec.CommandContext(ctx, binPath, fixedArgs...)`.

### Agent Enrollment & mTLS

1. Adding a node or relay in the panel creates a single-use enrollment token valid for 10 minutes. Only the `SHA-256` hash of the token is stored in the database.
2. The agent generates a local private key and CSR, exchanges the token for a certificate signed by the Master CA, and writes credentials to disk.
3. All subsequent hub connections require TLS 1.3 mutual authentication. The master pins each agent's certificate fingerprint in the database; revoking a node removes its access immediately.

### Panel Authentication & Storage Encryption

- Admin passwords are hashed with `Argon2id`.
- Optional TOTP 2FA (RFC 6238) is supported per admin.
- Panel sessions use `HttpOnly` + `SameSite` cookies. State-changing routes (`POST`, `PUT`, `PATCH`, `DELETE`) verify a double-submit `X-CSRF-Token` header.
- Login endpoints enforce IP-based rate limiting and lockouts. Each admin account is scoped to its own secret login path.
- Sensitive database fields (WireGuard private keys, Reality private keys, tunnel PSKs, Telegram bot tokens, remote panel credentials) are encrypted at rest with `AES-256-GCM` using a local master key.

## Storage: SQLite vs PostgreSQL

MixGate runs the same schema migrations on both SQLite and PostgreSQL.

| Aspect | SQLite (default) | PostgreSQL |
| :--- | :--- | :--- |
| Setup | Single local file in WAL mode (`busy_timeout=10000`) | External or local PostgreSQL 14+ via `MIXGATE_DB_DSN` |
| Typical scale | Up to ~10,000 clients / 20 nodes | Higher write concurrency or multi-reseller setups |
| Switching engines | Use `mixgate-master migrate-db` to move data between SQLite and PostgreSQL | Supported as source or destination |
| Backups | Included in `.mgbak` exports and Telegram backups | Included in `.mgbak` exports and Telegram backups |
