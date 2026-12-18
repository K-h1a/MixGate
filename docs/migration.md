# Migration Center Guide

MixGate includes a built-in **Migration Center** (`/migration`) to import inbounds, clients, credentials, traffic counters, and expiry timestamps from existing VPN panels with a full dry-run preview before writing anything to the database.

---

## Supported Source Panels

| Source Panel | Accepted Input | What Is Imported |
| :--- | :--- | :--- |
| **`3x-ui` / `x-ui`** | SQLite database file (`x-ui.db`) | VLESS, VMess, Trojan, Shadowsocks, Dokodemo-door, SOCKS, HTTP inbounds + Reality/TLS/WS/gRPC/XHTTP settings + clients (UUIDs, passwords, traffic used/limit, expiry, enabled state) |
| **`PasarGuard`** | SQLite (`db.sqlite3`) or JSON export | Inbounds, users, proxy credentials, subscription tokens, traffic limits/usage, on-hold & expiry states |
| **`Marzban`** | SQLite (`db.sqlite3`) or JSON export | Inbounds, users, UUIDs/passwords, subscription tokens, traffic counters, expiry/on-hold states |
| **`Hiddify`** | Hiddify JSON backup export | Users, UUIDs, traffic limits/usage, expiry days, notes, enabled states |

---

## Step-by-Step Migration Workflow

### Step 1: Export Source Database
- **From `3x-ui`:** Copy `/etc/x-ui/x-ui.db` from your existing server (stop `x-ui` briefly or use `sqlite3 /etc/x-ui/x-ui.db ".backup /tmp/x-ui-copy.db"` for a clean snapshot).
- **From `Marzban` / `PasarGuard`:** Export the JSON backup or copy `/var/lib/marzban/db.sqlite3` (or `/var/lib/pasarguard/db.sqlite3`).
- **From `Hiddify`:** Download a JSON backup from the Hiddify admin panel (**Settings -> Backup**).

### Step 2: Preview Import (Dry Run)
1. Open **Migration** (`/migration`) in MixGate.
2. Select the **Source Panel** (`3x-ui`, `PasarGuard`, `Marzban`, or `Hiddify`).
3. Choose the **Target VPN Node** (`node_mix`) where imported inbounds should run.
4. Upload the backup file and click **Preview Migration**.
5. Inspect the dry-run summary:
   - Parsed inbounds count & protocols (plus any unsupported protocols flagged as warnings).
   - Parsed clients count & attached credentials.
   - Conflicting names/ports detected against existing MixGate records.

### Step 3: Choose Import Mode & Conflict Policy
- **Import Mode:**
  - `Inbounds + Clients` — recreates both inbounds and all attached clients on the target node.
  - `Clients Only` — attaches imported clients onto existing MixGate inbounds you select.
- **Conflict Policy:**
  - `Skip` *(Recommended for incremental merges)* — keeps existing MixGate records untouched.
  - `Overwrite` — updates matching existing records with imported values.
  - `Rename` — appends a suffix to imported conflicting names so both coexist.

### Step 4: Execute & Sync
1. Click **Execute Migration**.
2. MixGate writes the imported records inside a database transaction and immediately dispatches `SYNC_STATE` to the target `node_mix` server.
3. Verify the execution report (imported, skipped, overwritten, and warning counts).
4. Optional: Update your DNS or Iran `mixel` tunnel `target_port` to point at the newly migrated node — existing user UUIDs, Reality keys, and subscription tokens continue working seamlessly without regenerating client configs.
