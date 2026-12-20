# Migrating from Other Panels

The **Migration** page (`/migration`) imports inbounds, users, credentials, traffic counters, and expiry timestamps from existing VPN panels. Every import supports a dry-run preview before writing to the database.

Live 3x-ui, Marzban, and PasarGuard API imports require HTTPS with a trusted certificate. TLS verification cannot be disabled, redirects are rejected for Marzban and PasarGuard, and remote hosts resolving to loopback, private, link-local, or multicast addresses are blocked to prevent credential disclosure and SSRF.

## Supported Sources

| Source Panel | Input File | Imported Data |
| :--- | :--- | :--- |
| `3x-ui` / `x-ui` | SQLite database (`x-ui.db`) | VLESS, VMess, Trojan, Shadowsocks, Dokodemo-door, SOCKS, HTTP inbounds; Reality/TLS/WS/gRPC/XHTTP settings; clients (UUIDs, passwords, traffic, expiry, enabled state) |
| `PasarGuard` | SQLite (`db.sqlite3`) or JSON export | Inbounds, users, proxy credentials, subscription tokens, traffic counters, expiry and on-hold states |
| `Marzban` | SQLite (`db.sqlite3`) or JSON export | Inbounds, users, UUIDs/passwords, subscription tokens, traffic counters, expiry and on-hold states |
| `Hiddify` | JSON backup export | Users, UUIDs, traffic limits/usage, expiry days, notes, enabled state |

## Migration Steps

### 1. Export the source database

- **3x-ui:** Take a consistent copy of `/etc/x-ui/x-ui.db`:
  ```bash
  sqlite3 /etc/x-ui/x-ui.db ".backup /tmp/x-ui-copy.db"
  ```
- **Marzban / PasarGuard:** Copy `/var/lib/marzban/db.sqlite3` (or `/var/lib/pasarguard/db.sqlite3`), or export a JSON backup.
- **Hiddify:** Download a JSON backup from Hiddify under **Settings -> Backup**.

### 2. Run a preview

1. Open **Migration** (`/migration`) in MixGate.
2. Select the source panel type (`3x-ui`, `PasarGuard`, `Marzban`, or `Hiddify`).
3. Choose the target `node_mix` server.
4. Upload the backup file and click **Preview Migration**.
5. Review the dry-run report: detected inbounds, clients, unsupported protocols (warnings), and any port or username conflicts with existing MixGate records.

### 3. Pick import mode and conflict policy

- **Import mode:**
  - `Inbounds + Clients`: creates imported inbounds on the target node and attaches imported clients to them.
  - `Clients Only`: attaches imported clients to existing MixGate inbounds that you select.
- **Conflict policy:**
  - `Skip`: leaves existing MixGate records unchanged.
  - `Overwrite`: updates matching existing records with imported data.
  - `Rename`: keeps both by appending a suffix to conflicting imported names.

### 4. Execute

Click **Execute Migration**. MixGate writes all records in a database transaction and immediately sends `SYNC_STATE` to the target `node_mix` server.

Once synced, point your DNS records or relay tunnels (`target_port`) to the migrated node. Existing client UUIDs, Reality keys, and subscription tokens remain valid.
