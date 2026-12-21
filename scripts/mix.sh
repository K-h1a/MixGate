#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="${REPO_SLUG:-Mrzinex/MixGate}"
BIN_PATH="/usr/local/bin/mixgate-master"
CLI_PATH="/usr/local/bin/mix"
CLI_ALIAS="/usr/local/bin/mixgate"
DATA_DIR="${MIXGATE_DATA_DIR:-/var/lib/mixgate}"
ENV_FILE="/etc/mixgate/master.env"
CONFIG_ENV_FILE="/etc/mixgate/config.env"
SERVICE_NAME="mixgate.service"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

log_info() { printf "${CYAN}[MixGate]${RESET} %s\n" "$1"; }
log_ok() { printf "${GREEN}[OK]${RESET} %s\n" "$1"; }
log_warn() { printf "${YELLOW}[WARN]${RESET} %s\n" "$1"; }
log_err() { printf "${RED}[ERROR]${RESET} %s\n" "$1" >&2; }

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    log_err "mix must be run as root."
    exit 1
  fi
}

detect_arch() {
  local m
  m="$(uname -m)"
  case "${m}" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    armv7l|armv7) echo "armv7" ;;
    *)
      log_err "Unsupported architecture: ${m}"
      exit 1
      ;;
  esac
}

is_port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tln 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]${port}$"
    return $?
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tln 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]${port}$"
    return $?
  fi
  return 1
}

pick_random_port() {
  local attempt port
  for attempt in $(seq 1 120); do
    port="$(( (RANDOM * 32768 + RANDOM) % 50001 + 10000 ))"
    if ! is_port_in_use "${port}"; then
      echo "${port}"
      return 0
    fi
  done
  echo "0"
}

get_current_db_type() {
  if [[ -f "${CONFIG_ENV_FILE}" ]]; then
    local val
    val="$(grep -E '^DB_TYPE=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    if [[ -n "${val}" ]]; then
      echo "${val}"
      return 0
    fi
  fi
  echo "sqlite"
}

get_current_db_dsn() {
  if [[ -f "${CONFIG_ENV_FILE}" ]]; then
    local val
    val="$(grep -E '^DB_DSN=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    if [[ -n "${val}" ]]; then
      echo "${val}"
      return 0
    fi
  fi
  echo "${DATA_DIR}/mixgate.db"
}

run_master_cli() {
  local cur_type cur_dsn
  cur_type="$(get_current_db_type)"
  cur_dsn="$(get_current_db_dsn)"
  DB_TYPE="${cur_type}" DB_DSN="${cur_dsn}" MIXGATE_DATA_DIR="${DATA_DIR}" MIXGATE_CONFIG_ENV="${CONFIG_ENV_FILE}" "${BIN_PATH}" "$@"
}

generate_random_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 12
  else
    tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24
  fi
}

install_local_postgres_for_migration() {
  log_info "Installing and configuring local PostgreSQL..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql postgresql-contrib
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q postgresql-server postgresql-contrib
    postgresql-setup --initdb || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q postgresql-server postgresql-contrib
    postgresql-setup initdb || true
  else
    log_err "Automatic PostgreSQL install unsupported on this OS."
    return 1
  fi
  systemctl enable --now postgresql
  local pg_pass
  pg_pass="$(generate_random_password)"
  su - postgres -c "psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='mixgate'\"" | grep -q 1 || \
    su - postgres -c "psql -c \"CREATE USER mixgate WITH PASSWORD '${pg_pass}';\""
  su - postgres -c "psql -c \"ALTER USER mixgate WITH PASSWORD '${pg_pass}';\"" >/dev/null
  su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='mixgate'\"" | grep -q 1 || \
    su - postgres -c "psql -c \"CREATE DATABASE mixgate OWNER mixgate;\""
  su - postgres -c "psql -c \"GRANT ALL PRIVILEGES ON DATABASE mixgate TO mixgate;\"" >/dev/null
  TARGET_DB_DSN="postgres://mixgate:${pg_pass}@127.0.0.1:5432/mixgate?sslmode=disable"
  log_ok "Local PostgreSQL ready."
}

atomic_upgrade_tag() {
  local tag="$1"
  local arch tmp_dir base_url asset backup_bin
  arch="$(detect_arch)"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  if [[ "${tag}" == "latest" ]]; then
    base_url="https://github.com/${REPO_SLUG}/releases/latest/download"
  else
    base_url="https://github.com/${REPO_SLUG}/releases/download/${tag}"
  fi

  asset="mixgate-master-linux-${arch}"
  log_info "Downloading ${asset} (${tag})..."
  curl -fsSL "${base_url}/${asset}" -o "${tmp_dir}/${asset}"
  curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"

  log_info "Verifying SHA-256 checksum..."
  (cd "${tmp_dir}" && grep " ${asset}$" checksums.txt | sha256sum -c -)

  backup_bin="${BIN_PATH}.bak"
  if [[ -f "${BIN_PATH}" ]]; then
    cp -f "${BIN_PATH}" "${backup_bin}"
  fi

  install -m 0755 "${tmp_dir}/${asset}" "${BIN_PATH}.new"
  mv -f "${BIN_PATH}.new" "${BIN_PATH}"

  if curl -fsSL "${base_url}/mix.sh" -o "${tmp_dir}/mix.sh"; then
    install -m 0755 "${tmp_dir}/mix.sh" "${CLI_PATH}"
    ln -sf "${CLI_PATH}" "${CLI_ALIAS}"
  fi

  if systemctl list-unit-files | grep -q "^${SERVICE_NAME}"; then
    log_info "Restarting ${SERVICE_NAME}..."
    if ! systemctl restart "${SERVICE_NAME}"; then
      log_err "Service restart failed! Rolling back binary..."
      if [[ -f "${backup_bin}" ]]; then
        mv -f "${backup_bin}" "${BIN_PATH}"
        systemctl restart "${SERVICE_NAME}" || true
      fi
      return 1
    fi
    sleep 1
    if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
      log_err "Service failed health check after restart! Rolling back..."
      if [[ -f "${backup_bin}" ]]; then
        mv -f "${backup_bin}" "${BIN_PATH}"
        systemctl restart "${SERVICE_NAME}" || true
      fi
      return 1
    fi
  fi

  rm -f "${backup_bin}"
  log_ok "Updated successfully: $("${BIN_PATH}" version)"
  log_info "Connected node_mix and mixel agents will automatically sync to the new version when Auto-Update is enabled."
}

option_show_info() {
  printf "\n${BOLD}${CYAN}--- MixGate Panel URL & Access Info ---${RESET}\n"
  if [[ -x "${BIN_PATH}" ]] && run_master_cli show-info; then
    printf "\n"
    return 0
  fi

  log_warn "mixgate-master show-info unavailable; reading fallback config from ${CONFIG_ENV_FILE}"
  local panel_domain="" panel_port="2053" sub_port="2096" panel_path="" db_type="sqlite" host="" scheme="http" svc_state="stopped"
  if [[ -f "${CONFIG_ENV_FILE}" ]]; then
    panel_domain="$(grep -E '^MIXGATE_PANEL_DOMAIN=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    panel_port="$(grep -E '^MIXGATE_PANEL_PORT=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    sub_port="$(grep -E '^MIXGATE_SUB_PORT=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    panel_path="$(grep -E '^MIXGATE_PANEL_PATH=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    db_type="$(grep -E '^DB_TYPE=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
  fi
  if [[ -f "${ENV_FILE}" ]]; then
    [[ -z "${panel_port}" ]] && panel_port="$(grep -E '^MIXGATE_PANEL_PORT=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    [[ -z "${sub_port}" ]] && sub_port="$(grep -E '^MIXGATE_SUB_PORT=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    [[ -z "${panel_domain}" ]] && panel_domain="$(grep -E '^MIXGATE_PANEL_DOMAIN=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
  fi
  panel_port="${panel_port:-2053}"
  sub_port="${sub_port:-2096}"
  db_type="${db_type:-sqlite}"
  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    svc_state="running"
  fi
  if [[ -n "${panel_domain}" ]]; then
    host="${panel_domain}"
    if [[ -f /etc/nginx/sites-enabled/mixgate.conf ]] && grep -q "listen 443 ssl" /etc/nginx/sites-enabled/mixgate.conf 2>/dev/null; then
      scheme="https"
      panel_port="443"
    fi
  else
    host="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"
  fi
  local panel_url="${scheme}://${host}:${panel_port}${panel_path}"
  if [[ ( "${scheme}" == "https" && "${panel_port}" == "443" ) || ( "${scheme}" == "http" && "${panel_port}" == "80" ) ]]; then
    panel_url="${scheme}://${host}${panel_path}"
  fi
  printf "Panel URL     : %s\n" "${panel_url}"
  printf "Secret Path   : %s\n" "${panel_path:-unknown}"
  printf "Panel Port    : %s\n" "${panel_port}"
  printf "Sub Port      : %s\n" "${sub_port}"
  printf "DB Engine     : %s\n" "${db_type}"
  printf "Service Status: %s\n\n" "${svc_state}"
}

option_install_update() {
  if [[ ! -x "${BIN_PATH}" ]]; then
    bash <(curl -fsSL "https://raw.githubusercontent.com/${REPO_SLUG}/main/scripts/install.sh")
  else
    atomic_upgrade_tag "latest"
  fi
}

option_change_version() {
  log_info "Fetching available release tags from ${REPO_SLUG}..."
  local tags
  tags="$(curl -fsSL "https://api.github.com/repos/${REPO_SLUG}/releases?per_page=10" 2>/dev/null | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' | cut -d'"' -f4 || true)"
  if [[ -n "${tags}" ]]; then
    printf "${BOLD}Recent Releases:${RESET}\n%s\n\n" "${tags}"
  else
    log_warn "Could not list GitHub releases automatically."
  fi
  read -r -p "Enter target release tag (e.g. v0.3.0): " target_tag
  if [[ -z "${target_tag}" ]]; then
    log_warn "Cancelled."
    return
  fi
  atomic_upgrade_tag "${target_tag}"
}

option_change_database() {
  local cur_type cur_dsn target_type
  cur_type="$(get_current_db_type)"
  cur_dsn="$(get_current_db_dsn)"

  printf "\n${BOLD}${CYAN}--- Database Engine Migration (SQLite <-> PostgreSQL) ---${RESET}\n"
  printf " Active DB Engine : ${BOLD}%s${RESET}\n" "${cur_type}"

  if [[ "${cur_type}" == "postgres" ]]; then
    target_type="sqlite"
    printf " Target DB Engine : ${BOLD}sqlite${RESET}\n"
    read -r -p "Target SQLite file path [${DATA_DIR}/mixgate.db]: " input_sqlite
    TARGET_DB_DSN="${input_sqlite:-${DATA_DIR}/mixgate.db}"
  else
    target_type="postgres"
    printf " Target DB Engine : ${BOLD}postgres${RESET}\n"
    printf "  a) Auto-install & configure local PostgreSQL\n"
    printf "  b) Enter existing PostgreSQL DSN\n"
    read -r -p "Choose option [a/b]: " pg_opt
    if [[ "${pg_opt}" == "a" || "${pg_opt}" == "A" ]]; then
      install_local_postgres_for_migration
    else
      read -r -p "Enter PostgreSQL DSN (postgres://...): " input_dsn
      if [[ -z "${input_dsn}" || "${input_dsn}" != postgres*://* ]]; then
        log_warn "Invalid PostgreSQL DSN. Cancelled."
        return
      fi
      TARGET_DB_DSN="${input_dsn}"
    fi
  fi

  read -r -p "Proceed with automatic backup & migration (${cur_type} -> ${target_type})? [y/N]: " confirm
  if [[ "${confirm}" != "y" && "${confirm}" != "Y" ]]; then
    log_info "Migration cancelled."
    return
  fi

  log_info "Stopping ${SERVICE_NAME} during migration..."
  systemctl stop "${SERVICE_NAME}" || true

  if ! MIXGATE_DATA_DIR="${DATA_DIR}" MIXGATE_CONFIG_ENV="${CONFIG_ENV_FILE}" "${BIN_PATH}" migrate-db \
    --from-type "${cur_type}" --from-dsn "${cur_dsn}" \
    --to-type "${target_type}" --to-dsn "${TARGET_DB_DSN}" \
    --config-env "${CONFIG_ENV_FILE}"; then
    log_err "Database migration failed! Restarting ${SERVICE_NAME} with original database..."
    systemctl start "${SERVICE_NAME}" || true
    return 1
  fi

  if ! grep -q "EnvironmentFile=-${CONFIG_ENV_FILE}" "/etc/systemd/system/${SERVICE_NAME}" 2>/dev/null; then
    sed -i "/^ExecStart=/i EnvironmentFile=-${CONFIG_ENV_FILE}" "/etc/systemd/system/${SERVICE_NAME}" || true
    systemctl daemon-reload
  fi

  log_info "Starting ${SERVICE_NAME} on ${target_type}..."
  systemctl start "${SERVICE_NAME}"
  sleep 1
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    log_ok "MixGate is now running on ${target_type}!"
  else
    log_err "MixGate failed to start after migration. Check: journalctl -u ${SERVICE_NAME} -n 50"
  fi
}

option_change_panel_port() {
  read -r -p "Enter Panel Port (press Enter to assign a random available port): " new_port
  if [[ -z "${new_port}" ]]; then
    new_port="$(pick_random_port)"
  fi
  out="$(run_master_cli set-panel-port "${new_port}")"
  log_ok "${out}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "Restarted ${SERVICE_NAME}."
}

option_change_sub_port() {
  read -r -p "Enter Sub Link Port (press Enter to assign a random available port): " new_port
  if [[ -z "${new_port}" ]]; then
    new_port="$(pick_random_port)"
  fi
  out="$(run_master_cli set-sub-port "${new_port}")"
  log_ok "${out}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "Restarted ${SERVICE_NAME}."
}

option_obtain_ssl() {
  read -r -p "Panel Domain (leave empty to use saved Panel Domain): " ssl_domain
  read -r -p "ACME Email for Let's Encrypt: " ssl_email
  read -r -p "Optional Sub Domain (press Enter to skip): " ssl_sub
  local args=(issue-ssl --email "${ssl_email}")
  if [[ -n "${ssl_domain}" ]]; then
    args+=(--domain "${ssl_domain}")
  fi
  if [[ -n "${ssl_sub}" ]]; then
    args+=(--sub-domain "${ssl_sub}")
  fi
  run_master_cli "${args[@]}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "SSL certificate configured and ${SERVICE_NAME} restarted."
}

option_set_panel_domain() {
  read -r -p "Enter Panel Domain (e.g. panel.example.com): " domain
  run_master_cli set-panel-domain "${domain}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "Panel Domain synced with DB & GUI Settings."
}

option_set_sub_domain() {
  read -r -p "Enter Sub Link Domain (leave empty to fall back to Main Panel Domain): " domain
  run_master_cli set-sub-domain "${domain}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "Sub Link Domain synced with DB & GUI Settings."
}

option_reset_admin() {
  printf "\n${BOLD}${CYAN}--- Current Panel Access Info ---${RESET}\n"
  run_master_cli show-info || true
  printf "\n"
  read -r -p "New Super-Admin Username (press Enter to keep current): " new_user
  read -r -s -p "New Super-Admin Password (min 8 chars, Enter to keep current): " new_pass
  printf "\n"
  read -r -p "Reset / Disable TOTP 2FA on Super-Admin? [y/N]: " reset_2fa
  read -r -p "Clear Login Rate-Limit Bans? [y/N]: " clear_bans

  local args=(reset-admin)
  if [[ -n "${new_user}" ]]; then
    args+=(--username "${new_user}")
  fi
  if [[ -n "${new_pass}" ]]; then
    args+=(--password "${new_pass}")
  fi
  if [[ "${reset_2fa}" == "y" || "${reset_2fa}" == "Y" ]]; then
    args+=(--reset-2fa)
  fi
  if [[ "${clear_bans}" == "y" || "${clear_bans}" == "Y" ]]; then
    args+=(--clear-bans)
  fi
  if [[ "${#args[@]}" -eq 1 ]]; then
    log_warn "No changes requested."
    return
  fi

  run_master_cli "${args[@]}"
  if [[ "${clear_bans}" == "y" || "${clear_bans}" == "Y" ]]; then
    systemctl restart "${SERVICE_NAME}" || true
    log_ok "Restarted ${SERVICE_NAME} to flush active login rate limits."
  fi
}

option_toggle_service() {
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    systemctl stop "${SERVICE_NAME}"
    log_warn "MixGate Panel stopped."
  else
    systemctl start "${SERVICE_NAME}"
    log_ok "MixGate Panel started."
  fi
  systemctl --no-pager -l status "${SERVICE_NAME}" || true
}

option_restart_service() {
  log_info "Restarting ${SERVICE_NAME}..."
  systemctl restart "${SERVICE_NAME}"
  sleep 1
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    log_ok "MixGate Panel restarted and is active."
  else
    log_err "MixGate Panel failed to start after restart."
  fi
  systemctl --no-pager -l status "${SERVICE_NAME}" || true
}

option_debugger() {
  printf "\n${BOLD}${CYAN}--- Panel Access Info ---${RESET}\n"
  run_master_cli show-info || true
  printf "\n${BOLD}${CYAN}--- MixGate Master Diagnostics ---${RESET}\n"
  run_master_cli debug-check || true
  printf "\n${BOLD}${CYAN}--- Systemd Status ---${RESET}\n"
  systemctl --no-pager -l status "${SERVICE_NAME}" || true
  printf "\n${BOLD}${CYAN}--- Listening TCP Ports ---${RESET}\n"
  if command -v ss >/dev/null 2>&1; then
    ss -tlnp | grep -E 'mixgate|State' || true
  fi
  printf "\n${BOLD}${CYAN}--- Firewall Status ---${RESET}\n"
  if command -v ufw >/dev/null 2>&1; then
    ufw status || true
  elif command -v firewall-cmd >/dev/null 2>&1; then
    firewall-cmd --list-ports || true
  else
    log_info "No ufw/firewalld detected."
  fi
  printf "\n${BOLD}${CYAN}--- Recent Logs (last 50 lines) ---${RESET}\n"
  journalctl -u "${SERVICE_NAME}" -n 50 --no-pager || true
}

option_disable_domain_lock() {
  log_info "Disabling strict domain lock and removing MixGate Nginx site..."
  rm -f /etc/nginx/sites-enabled/mixgate.conf
  if command -v nginx >/dev/null 2>&1; then
    nginx -t >/dev/null 2>&1 && (systemctl reload nginx 2>/dev/null || nginx -s reload 2>/dev/null || true)
  fi
  if [[ -f "${DATA_DIR}/mixgate.db" ]] && command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "${DATA_DIR}/mixgate.db" "INSERT OR REPLACE INTO settings (key, value, is_secret) VALUES ('strict_domain_lock', 'false', 0);" 2>/dev/null || true
  fi
  if [[ -x "${BIN_PATH}" ]]; then
    "${BIN_PATH}" set-setting strict_domain_lock false >/dev/null 2>&1 || true
  fi
  systemctl restart "${SERVICE_NAME}" 2>/dev/null || true
  log_ok "Strict domain lock disabled. Direct IP:port panel access restored."
}

option_uninstall() {
  read -r -p "Are you sure you want to uninstall MixGate Master Panel? [y/N]: " confirm
  if [[ "${confirm}" != "y" && "${confirm}" != "Y" ]]; then
    log_info "Uninstall cancelled."
    return
  fi
  read -r -p "Optional path to copy database backup before deletion (press Enter to skip): " backup_dest
  if [[ -n "${backup_dest}" && -f "${DATA_DIR}/mixgate.db" ]]; then
    cp -f "${DATA_DIR}/mixgate.db" "${backup_dest}"
    log_ok "Database copied to ${backup_dest}"
  fi
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
  rm -f "/etc/systemd/system/${SERVICE_NAME}"
  systemctl daemon-reload
  rm -f "${BIN_PATH}" "${CLI_PATH}" "${CLI_ALIAS}" "${ENV_FILE}" "${CONFIG_ENV_FILE}"
  rm -rf "${DATA_DIR}" /etc/mixgate
  log_ok "MixGate Master Panel completely uninstalled."
  exit 0
}

show_menu() {
  local svc_state ver_str db_eng
  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    svc_state="${GREEN}RUNNING${RESET}"
  else
    svc_state="${RED}STOPPED${RESET}"
  fi
  if [[ -x "${BIN_PATH}" ]]; then
    ver_str="$("${BIN_PATH}" version 2>/dev/null || echo unknown)"
  else
    ver_str="not installed"
  fi
  db_eng="$(get_current_db_type)"

  printf "\n${BOLD}${CYAN}==========================================${RESET}\n"
  printf "${BOLD} MixGate Master Panel CLI (mix)${RESET}\n"
  printf " Status    : ${svc_state}\n"
  printf " Version   : %s\n" "${ver_str}"
  printf " DB Engine : %s\n" "${db_eng}"
  printf "${BOLD}${CYAN}==========================================${RESET}\n"
  printf "  1) Show Panel URL & Access Info\n"
  printf "  2) Install / Update\n"
  printf "  3) Change Installed Version\n"
  printf "  4) Change Panel Port\n"
  printf "  5) Change Sub Link Port\n"
  printf "  6) Obtain SSL Certificate for Panel Domain\n"
  printf "  7) Set Panel Domain\n"
  printf "  8) Set Sub Link Domain\n"
  printf "  9) Change Admin Username & Password\n"
  printf " 10) Change Database Engine (SQLite <-> PostgreSQL)\n"
  printf " 11) Start / Stop Panel\n"
  printf " 12) Restart Panel\n"
  printf " 13) Debugger\n"
  printf " 14) Uninstall Panel\n"
  printf " 15) Disable Domain Lock / Reset to IP Access\n"
  printf "  0) Exit\n"
  printf "${BOLD}${CYAN}==========================================${RESET}\n"
}

main() {
  require_root
  while true; do
    show_menu
    read -r -p "Select an option [0-15]: " choice || exit 0
    case "${choice}" in
      1) option_show_info ;;
      2) option_install_update ;;
      3) option_change_version ;;
      4) option_change_panel_port ;;
      5) option_change_sub_port ;;
      6) option_obtain_ssl ;;
      7) option_set_panel_domain ;;
      8) option_set_sub_domain ;;
      9) option_reset_admin ;;
      10) option_change_database ;;
      11) option_toggle_service ;;
      12) option_restart_service ;;
      13) option_debugger ;;
      14) option_uninstall ;;
      15) option_disable_domain_lock ;;
      0) exit 0 ;;
      *) log_warn "Invalid choice." ;;
    esac
  done
}

main "$@"
