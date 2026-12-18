# CLI & Operations

MixGate installs interactive terminal menus and systemd services for all three binaries: `mix` (master), `node_mix` (exit node), and `mixel` (relay).

## Master CLI (`mix` / `mixgate`)

Run `mix` (or `mixgate`) on the master server to open the interactive menu:

1. Install / Update
2. Change Installed Version
3. Change Panel Port
4. Change Sub Link Port
5. Obtain SSL Certificate for Panel Domain
6. Set Panel Domain
7. Set Sub Link Domain
8. Start / Stop Panel
9. Debugger
10. Uninstall Panel

### Direct `mixgate-master` Subcommands

These subcommands can be run directly without the interactive menu:

```bash
# Print installed version
mixgate-master version

# Print panel URL, secret path, ports, database engine, and super-admin status
mixgate-master show-info

# Run local health and port diagnostics
mixgate-master debug-check

# Reset super-admin username, password, 2FA, or login lockout bans
mixgate-master reset-admin \
  --username admin \
  --password "NewStrongPassword123" \
  --reset-2fa \
  --clear-bans

# Migrate data between SQLite and PostgreSQL (creates a safety .mgbak backup first)
mixgate-master migrate-db \
  --from-type sqlite \
  --from-dsn /var/lib/mixgate/mixgate.db \
  --to-type postgres \
  --to-dsn "postgres://mixgate:secret@127.0.0.1:5432/mixgate?sslmode=disable"

# Enroll the local host as a node_mix exit server
mixgate-master enroll-local-node \
  --name "Local Server" \
  --output-dir /etc/mixgate/node_mix
```

Other available subcommands: `init-config`, `set-panel-port`, `set-sub-port`, `set-panel-domain`, `set-sub-domain`, and `issue-ssl`.

## Node CLI (`node_mix`)

Run `node_mix` with no arguments on an exit server:

1. Update & Sync with Master Panel Version
2. Start / Stop Node Agent
3. Troubleshoot / Diagnostics (mTLS cert, Master Hub reachability, kernel WireGuard/AmneziaWG, Xray, installed tunnel engines)
4. Uninstall Node Agent

## Relay CLI (`mixel`)

Run `mixel` with no arguments on a relay server:

1. Update & Sync with Master Panel Version
2. View Active Tunnels & Latency
3. Troubleshoot / Diagnostics (network sysctls, open ports, binaries under `/usr/local/lib/mixgate/engines/`, logs)
4. Uninstall Tunnel Agent

## Backups

### Manual Encrypted Backups (`.mgbak`)

- Export from **Settings -> Backups** or `GET /api/backups/export`.
- Restore from **Settings -> Backups** or `POST /api/backups/restore`.
- Archive contents are encrypted with `AES-256-GCM`.

### Scheduled Nightly Telegram Backups

1. Open **Settings -> Telegram Bot**.
2. Set the Bot Token and one or more Admin Chat IDs. If Telegram is unreachable directly, set a custom Telegram API Base URL.
3. Enable **Auto Backup**, choose a daily time (for example `03:00`), and select a timezone (for example `Asia/Tehran` or `UTC`).
4. Click **Send Backup Now** (`POST /api/settings/telegram/backup-now`) to verify delivery.

## Upgrades & Downgrades

- **Master and Xray versions:** Open **Info** (`/info`) and click the version badge to list official GitHub Releases for MixGate and Xray-core. Selecting a tag upgrades or downgrades the binary after verifying its `SHA-256` checksum.
- **Agents:** Online `node_mix` and `mixel` servers running a different version from the master show an update badge in **Nodes** and **Tunnels**, with single-node and **Update All** actions that dispatch `SELF_UPDATE` over mTLS.
