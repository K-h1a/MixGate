# MixGate Architecture & Security Model

MixGate separates the **control plane** from **data-plane execution** using three static, pure-Go (`CGO_ENABLED=0`) binaries communicating over a mutually authenticated TLS 1.3 (`mTLS`) hub.

---

## System Topology

```text
                       +-------------------------------------------+
                       |           mixgate-master (Panel)          |
                       |  - Embedded Apple Liquid Glass Web UI     |
                       |  - Secret Admin Base Path + CSRF + 2FA    |
                       |  - SQLite WAL or PostgreSQL (AES-256-GCM) |
                       |  - Public Bot API (/api/v1) & Webhooks    |
                       |  - Scheduled Nightly Telegram Backups     |
                       +-------+-------------------+--------+------+
                               |                   |        |
            Dedicated Port     |  mTLS 1.3 Hub     |        |  HTTPS REST
       +-----------------------+  (Default :2083)  |        +---------------------+
       |                                           |                              |
       v                                           |                              v
+------------------+                  +------------+------------+       +--------------------+
| Subscription     |                  |                         |       | Federated Panels   |
| Server           |                  v                         v       | - Remote MixGate   |
| - Live Derivation|       +--------------------+     +-----------------+ - MHSanaei/3x-ui   |
| - QR & App Links |       | node_mix (Foreign) |<--->| mixel (Iran)    +--------------------+
| - Userinfo Header|       | - Kernel WG / AWG  | Tun | - Native (12)   |
+------------------+       | - Xray-core        |     | - Backhaul      |
                           | - MTProto v2 (mtg) |     | - Rathole       |
                           | - OpenVPN / Classic|     | - GOST v3       |
                           | - Tunnel Dialer    |     | - Tunnel Server |
                           +--------------------+     +-----------------+
```

---

## Components

### 1. Control Plane (`mixgate-master`)
- Hosts the React/TypeScript SPA embedded via `//go:embed` behind an admin-configured secret URL prefix.
- Manages the internal Certificate Authority (Master CA) used to sign client certificates for `node_mix` and `mixel` agents.
- Runs the **Agent Hub** (`mTLS` bidirectional JSON frame stream) that pushes `SYNC_STATE`, `SYNC_TUNNELS`, `TEST_TUNNEL`, `INSTALL_ENGINE`, `RESTART_ENGINE`, and `SELF_UPDATE` commands in real time.
- Runs the isolated **Subscription Server** on its own listener/port so end-user subscription traffic never exposes the admin panel port.

### 2. VPN Exit Node (`node_mix`)
- Executes VPN protocols directly on the foreign or direct-access server:
  - **Engine A:** Linux kernel WireGuard and AmneziaWG (`wgctrl-go` + `netlink`).
  - **Engine B:** Managed `xray-core` process with live traffic stats API and Reality Anti-Abuse shield.
  - **Engine C:** Embedded `mtg/v2` MTProto Fake-TLS proxy with Sponsor `ad_tag`.
  - **Engine D:** Classic VPN configuration (`OpenVPN`, `L2TP/IPsec`, `IKEv2`).
- Runs the **Foreign/Client side** of all configured tunnels (dialing the Iran `mixel` relay and forwarding streams/datagrams to `127.0.0.1:<target_port>`).
- Reports CPU, RAM, disk, network throughput, active client traffic deltas, online IPs, installed tunnel engine versions, and per-tunnel dialer telemetry back to Master.

### 3. Iran Relay Agent (`mixel`)
- Lightweight agent deployed on domestic Iran servers.
- Runs the **Iran/Server side** of tunnels across all 4 engines (`native`, `backhaul`, `rathole`, `gost`), binding both the carrier `transport_port` and the client-facing `listen_port`.
- Reports active tunnel counts, RTT, packet loss, atomic `rx_bytes`/`tx_bytes`, listener diagnostics, and installed engine versions to Master.

---

## Zero-Shell mTLS Security Model

MixGate enforces defense-in-depth across every layer:

1. **Zero Shell Execution on Agents:** Neither `node_mix` nor `mixel` ever invokes `sh -c`, `bash -c`, or user-controlled shell arguments. Managed binaries (`xray`, `backhaul`, `rathole`, `gost`) are downloaded in pure Go from hardcoded official GitHub Release URLs, configured via Go-generated structured JSON/TOML/YAML files, and executed directly with `exec.CommandContext(ctx, binPath, fixedArgs...)`.
2. **Single-Use Enrollment Tokens:** Enrolling a node or relay generates a 10-minute, single-use `SHA-256`-hashed enrollment token. Upon enrollment, the agent submits a CSR and receives a unique Master-CA-signed certificate whose fingerprint is pinned in the database.
3. **Authentication & Session Hardening:**
   - Admin passwords hashed with `Argon2id`.
   - Optional RFC-6238 TOTP 2FA.
   - `HttpOnly` + `SameSite` session cookies paired with double-submit `X-CSRF-Token` verification on all state-changing panel routes.
   - Brute-force IP rate limiting and secret base path isolation.
4. **Encryption at Rest:** Sensitive credentials (WireGuard private keys, Reality private keys, tunnel PSKs, Telegram tokens, federation credentials) are encrypted with `AES-256-GCM` before storage.

---

## Database Engines: SQLite vs PostgreSQL

MixGate supports both **SQLite** and **PostgreSQL** with identical schema migrations and automated dialect translation:

| Feature | SQLite (Default) | PostgreSQL |
| :--- | :--- | :--- |
| **Deployment** | Zero-config single file (`WAL` mode, `busy_timeout=10000`) | External or local PostgreSQL 14+ via `MIXGATE_DB_DSN` |
| **Recommended Scale** | Up to ~10,000 clients / 20 nodes | High-concurrency clusters, multi-reseller deployments |
| **Migration** | Built-in `mixgate-master migrate-db` transfers all tables from SQLite to PostgreSQL without data loss | Supported as source or destination |
| **Backups** | Included in encrypted `.mgbak` and nightly Telegram backups | Included in logical encrypted `.mgbak` and nightly Telegram backups |
