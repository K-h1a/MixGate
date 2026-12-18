# CLI & Operations Reference

MixGate installs interactive CLI management tools alongside systemd services for all three binaries: `mix` (Master), `node_mix` (VPN Node), and `mixel` (Iran Relay).

---

## Master Panel CLI (`mix` / `mixgate`)

Run `mix` (or `mixgate`) on the Master server to open the interactive menu:

1. **Install / Update** — Download latest release binary from GitHub and restart service.
2. **Change Installed Version** — Upgrade or downgrade to any tagged MixGate release.
3. **Change Panel Port** — Rebind admin UI port and restart cleanly.
4. **Change Sub Link Port** — Rebind isolated Subscription Server port.
5. **Obtain SSL Certificate** — Issue/renew ACME TLS certificate for your panel or subscription domain.
6. **Set Panel Domain** — Configure public panel hostname (synced with web settings).
7. **Set Sub Link Domain** — Configure public subscription hostname.
8. **Start / Stop Panel** — Control `mixgate-master.service`.
9. **Debugger** — Inspect DB health, listening ports, systemd status, and recent logs.
10. **Uninstall Panel** — Remove service and binaries cleanly.

### Non-Interactive Master Subcommands

```bash
# Reset Super-Admin password or unlock 2FA directly from the server console
mixgate-master reset-admin --username admin --password "NewStrongPassword!"

# Migrate an existing SQLite database to PostgreSQL (preserves all tables & encrypted secrets)
mixgate-master migrate-db \
  --source "sqlite:///var/lib/mixgate/mixgate.db" \
  --target "postgres://mixgate:secret@127.0.0.1:5432/mixgate?sslmode=disable"

# Enroll a local node_mix directly on the same host as Master (single-server setup)
mixgate-master enroll-local-node --name "local-node"
```

---

## VPN Node CLI (`node_mix`)

Run `node_mix` with no arguments on a VPN Node:

1. **Update & Sync with Master Panel Version** — Pulls the matching release tag from GitHub and restarts `node_mix.service`.
2. **Start / Stop Node Agent** — Control the agent systemd service.
3. **Troubleshoot / Diagnostics** — Checks mTLS certificate validity, Master Hub reachability, Linux kernel WireGuard/AmneziaWG support, `xray-core` version, and installed tunnel engines (`backhaul`, `rathole`, `gost`).
4. **Uninstall Node Agent** — Stops service and cleans up agent state.

---

## Iran Relay CLI (`mixel`)

Run `mixel` with no arguments on an Iran Relay server:

1. **Update & Sync with Master Panel Version** — Syncs `mixel` binary to Master's release version.
2. **View Active Tunnels & Latency** — Displays bound ports, tunnel engine (`native`/`backhaul`/`rathole`/`gost`), RTT, packet loss, and live counters.
3. **Troubleshoot / Diagnostics** — Inspects kernel network sysctls, open ports, installed tunnel engine binaries under `/usr/local/lib/mixgate/engines/`, and service logs.
4. **Uninstall Tunnel Agent** — Stops service and cleans up relay files.

---

## Backups & Nightly Telegram Backups

### Manual Encrypted Backups (`.mgbak`)
- Export via **Settings -> Backups** or `GET /api/backups/export`.
- Backups are encrypted using `AES-256-GCM` so database snapshots can be stored safely off-server.
- Restore via **Settings -> Backups** or `POST /api/backups/restore`.

### Scheduled Nightly Telegram Backups
1. Open **Settings -> Telegram Bot**.
2. Enter your Bot Token and one or more Admin Chat IDs (optional custom Telegram API Base URL supported for restricted networks).
3. Enable **Auto Backup**, choose your schedule time (e.g. `03:00`) and timezone (e.g. `Asia/Tehran` or `UTC`).
4. Click **Send Backup Now** (`POST /api/settings/telegram/backup-now`) to verify instant delivery of an encrypted `.mgbak` archive to your Telegram chat.

---

## Upgrading & Downgrading Versions

- **From the Web UI:** Open **Info** (`/info`) -> click the current version badge to browse official GitHub Releases for both **MixGate** and **Xray-core**. Select any release to upgrade or downgrade with automatic SHA-256 checksum verification.
- **Updating Nodes & Relays:** Outdated online `node_mix` and `mixel` agents show an **Update Available** badge in **Nodes** and **Tunnels** with a one-click **Update All** button that dispatches `SELF_UPDATE` over mTLS.
