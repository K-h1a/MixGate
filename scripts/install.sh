#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="${REPO_SLUG:-Mrzinex/MixGate}"
INSTALL_VERSION="${INSTALL_VERSION:-latest}"
BIN_PATH="/usr/local/bin/mixgate-master"
NODE_BIN_PATH="/usr/local/bin/node_mix-agent"
NODE_MENU_PATH="/usr/local/bin/node_mix"
CLI_PATH="/usr/local/bin/mix"
CLI_ALIAS="/usr/local/bin/mixgate"
DATA_DIR="/var/lib/mixgate"
ENV_FILE="/etc/mixgate/master.env"
CONFIG_ENV_FILE="/etc/mixgate/config.env"
NODE_CRED_DIR="/etc/mixgate/node_mix"
SERVICE_FILE="/etc/systemd/system/mixgate.service"
NODE_SERVICE_FILE="/etc/systemd/system/node_mix.service"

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
    log_err "Please run this installer as root (sudo)."
    exit 1
  fi
}

detect_os_arch() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  if [[ "${os}" != "linux" ]]; then
    log_err "Unsupported OS: ${os}. Linux is required."
    exit 1
  fi
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    armv7l|armv7) echo "armv7" ;;
    *)
      log_err "Unsupported architecture: ${arch}"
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
  local exclude="${1:-0}"
  local attempt port
  for attempt in $(seq 1 120); do
    port="$(( (RANDOM * 32768 + RANDOM) % 50001 + 10000 ))"
    if [[ "${port}" -eq "${exclude}" ]]; then
      continue
    fi
    if ! is_port_in_use "${port}"; then
      echo "${port}"
      return 0
    fi
  done
  log_err "Could not locate a free TCP port in range 10000-60000."
  exit 1
}

validate_port_input() {
  local val="$1"
  if [[ ! "${val}" =~ ^[0-9]+$ ]] || (( val < 1 || val > 65535 )); then
    return 1
  fi
  return 0
}

generate_random_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 12
  else
    tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24
  fi
}

install_local_postgres() {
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
    log_err "Automatic PostgreSQL installation is not supported on this distro. Please provide an existing PostgreSQL DSN."
    exit 1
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

  DB_DSN="postgres://mixgate:${pg_pass}@127.0.0.1:5432/mixgate?sslmode=disable"
  log_ok "Local PostgreSQL configured (database: mixgate, user: mixgate)."
}

prompt_database_engine() {
  printf "\n${BOLD}Select Database Engine:${RESET}\n"
  printf "  1) SQLite (Standard — recommended for up to ~1,000 users, zero setup) [Default]\n"
  printf "  2) PostgreSQL (High-Scale — recommended for high user counts & large clusters)\n"
  read -r -p "Choose database engine [1-2] (default 1): " db_choice || true

  DB_TYPE="sqlite"
  DB_DSN="${DATA_DIR}/mixgate.db"

  if [[ "${db_choice}" == "2" ]]; then
    DB_TYPE="postgres"
    printf "\n${BOLD}PostgreSQL Setup:${RESET}\n"
    printf "  a) Auto-install & configure local PostgreSQL [Default]\n"
    printf "  b) Enter existing PostgreSQL DSN\n"
    read -r -p "Choose option [a/b] (default a): " pg_mode || true
    if [[ "${pg_mode}" == "b" || "${pg_mode}" == "B" ]]; then
      while true; do
        read -r -p "Enter PostgreSQL DSN (e.g. postgres://user:pass@127.0.0.1:5432/mixgate?sslmode=disable): " input_dsn || true
        if [[ -n "${input_dsn}" && "${input_dsn}" == postgres*://* ]]; then
          DB_DSN="${input_dsn}"
          break
        fi
        log_warn "DSN must start with postgres:// or postgresql://"
      done
    else
      install_local_postgres
    fi
  fi
}

resolve_base_url() {
  local tag="$1"
  if [[ "${tag}" == "latest" ]]; then
    echo "https://github.com/${REPO_SLUG}/releases/latest/download"
  else
    echo "https://github.com/${REPO_SLUG}/releases/download/${tag}"
  fi
}

download_and_verify() {
  local arch="$1"
  local tag="$2"
  local tmp_dir="$3"
  local base_url asset

  base_url="$(resolve_base_url "${tag}")"
  asset="mixgate-master-linux-${arch}"
  log_info "Downloading ${asset} (${tag}) from ${REPO_SLUG}..."
  curl -fsSL "${base_url}/${asset}" -o "${tmp_dir}/${asset}"
  curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"

  log_info "Verifying SHA-256 checksum..."
  (cd "${tmp_dir}" && grep " ${asset}$" checksums.txt | sha256sum -c -)
  log_ok "Checksum verified for ${asset}."

  install -m 0755 "${tmp_dir}/${asset}" "${BIN_PATH}.new"
  mv -f "${BIN_PATH}.new" "${BIN_PATH}"

  if curl -fsSL "${base_url}/mix.sh" -o "${tmp_dir}/mix.sh"; then
    if grep -q " mix.sh$" "${tmp_dir}/checksums.txt"; then
      (cd "${tmp_dir}" && grep " mix.sh$" checksums.txt | sha256sum -c -)
    fi
    install -m 0755 "${tmp_dir}/mix.sh" "${CLI_PATH}"
    ln -sf "${CLI_PATH}" "${CLI_ALIAS}"
  fi
}

install_and_enroll_local_node() {
  local arch="$1"
  local tmp_dir="$2"
  local pub_ip="$3"
  local installed_ver base_url node_asset

  installed_ver="$("${BIN_PATH}" version 2>/dev/null | awk '{print $2}' || true)"
  if [[ -z "${installed_ver}" || "${installed_ver}" != v* ]]; then
    installed_ver="${INSTALL_VERSION}"
  fi
  base_url="$(resolve_base_url "${installed_ver}")"
  node_asset="node_mix-linux-${arch}"

  log_info "Downloading ${node_asset} (${installed_ver})..."
  curl -fsSL "${base_url}/${node_asset}" -o "${tmp_dir}/${node_asset}"
  if [[ ! -f "${tmp_dir}/checksums.txt" ]]; then
    curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"
  fi
  if grep -q " ${node_asset}$" "${tmp_dir}/checksums.txt"; then
    (cd "${tmp_dir}" && grep " ${node_asset}$" checksums.txt | sha256sum -c -)
    log_ok "Checksum verified for ${node_asset}."
  fi

  install -m 0755 "${tmp_dir}/${node_asset}" "${NODE_BIN_PATH}.new"
  mv -f "${NODE_BIN_PATH}.new" "${NODE_BIN_PATH}"

  if curl -fsSL "${base_url}/node_mix_menu.sh" -o "${tmp_dir}/node_mix_menu.sh"; then
    install -m 0755 "${tmp_dir}/node_mix_menu.sh" "${NODE_MENU_PATH}"
  fi

  log_info "Pre-authorizing Local Server mTLS credentials..."
  local enroll_args=(enroll-local-node --name "Local Server" --output-dir "${NODE_CRED_DIR}")
  if [[ -n "${pub_ip}" ]]; then
    enroll_args+=(--public-ip "${pub_ip}")
  fi
  DB_TYPE="${DB_TYPE}" DB_DSN="${DB_DSN}" MIXGATE_DATA_DIR="${DATA_DIR}" MIXGATE_CONFIG_ENV="${CONFIG_ENV_FILE}" "${BIN_PATH}" "${enroll_args[@]}"

  cat > "${NODE_SERVICE_FILE}" <<EOF
[Unit]
Description=MixGate Local VPN Node Agent (node_mix)
After=network-online.target mixgate.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=${NODE_BIN_PATH} -data-dir ${NODE_CRED_DIR}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now node_mix.service
  sleep 1
  if systemctl is-active --quiet node_mix.service; then
    log_ok "Local VPN Node (Local Server) is online and ready for Inbounds!"
  else
    log_warn "node_mix.service started with warnings. Check: journalctl -u node_mix -n 30"
  fi
}

write_systemd_unit() {
  mkdir -p /etc/mixgate "${DATA_DIR}"
  chmod 0700 "${DATA_DIR}"

  local public_ip
  public_ip="$(curl -4 -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"
  DETECTED_PUBLIC_IP="${public_ip}"

  cat > "${CONFIG_ENV_FILE}" <<EOF
DB_TYPE=${DB_TYPE}
DB_DSN=${DB_DSN}
EOF
  chmod 0600 "${CONFIG_ENV_FILE}"

  cat > "${ENV_FILE}" <<EOF
MIXGATE_DATA_DIR=${DATA_DIR}
MIXGATE_CONFIG_ENV=${CONFIG_ENV_FILE}
MIXGATE_PANEL_PORT=${PANEL_PORT}
MIXGATE_SUB_PORT=${SUB_PORT}
MIXGATE_CONTROL_PORT=2083
MIXGATE_PUBLIC_IP=${public_ip}
EOF
  chmod 0600 "${ENV_FILE}"

  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=MixGate Master VPN Panel
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
EnvironmentFile=-${CONFIG_ENV_FILE}
ExecStart=${BIN_PATH}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable mixgate.service
}

main() {
  require_root
  local arch tmp_dir
  arch="$(detect_os_arch)"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' EXIT

  printf "${BOLD}${CYAN}=== MixGate Master Panel Installer ===${RESET}\n"
  download_and_verify "${arch}" "${INSTALL_VERSION}" "${tmp_dir}"

  prompt_database_engine

  PANEL_PORT=""
  while true; do
    read -r -p "Enter Panel Port (press Enter to assign a random available port): " input_panel || true
    if [[ -z "${input_panel}" ]]; then
      PANEL_PORT="$(pick_random_port 0)"
      log_ok "Assigned random Panel Port: ${PANEL_PORT}"
      break
    elif validate_port_input "${input_panel}"; then
      PANEL_PORT="${input_panel}"
      break
    else
      log_warn "Invalid port. Enter a number between 1 and 65535, or press Enter."
    fi
  done

  SUB_PORT=""
  while true; do
    read -r -p "Enter Sub Link Port (press Enter to assign a random available port): " input_sub || true
    if [[ -z "${input_sub}" ]]; then
      SUB_PORT="$(pick_random_port "${PANEL_PORT}")"
      log_ok "Assigned random Sub Link Port: ${SUB_PORT}"
      break
    elif validate_port_input "${input_sub}" && [[ "${input_sub}" -ne "${PANEL_PORT}" ]]; then
      SUB_PORT="${input_sub}"
      break
    else
      log_warn "Invalid port or conflicts with Panel Port (${PANEL_PORT}). Try again."
    fi
  done

  DETECTED_PUBLIC_IP=""
  write_systemd_unit

  log_info "Initializing encrypted MixGate database (${DB_TYPE}) and configuration..."
  INIT_OUTPUT="$(DB_TYPE="${DB_TYPE}" DB_DSN="${DB_DSN}" MIXGATE_DATA_DIR="${DATA_DIR}" MIXGATE_CONFIG_ENV="${CONFIG_ENV_FILE}" "${BIN_PATH}" init-config --panel-port "${PANEL_PORT}" --sub-port "${SUB_PORT}")"
  printf "%s\n" "${INIT_OUTPUT}"

  log_info "Starting mixgate.service..."
  systemctl restart mixgate.service
  sleep 1
  if systemctl is-active --quiet mixgate.service; then
    log_ok "MixGate Master Panel is running!"
  else
    log_err "mixgate.service failed to start. Check: journalctl -u mixgate -n 50"
    exit 1
  fi

  printf "\n"
  read -r -p "Also configure this server as a ready-to-use VPN Node (node_mix)? [Y/n]: " enroll_local || true
  if [[ -z "${enroll_local}" || "${enroll_local}" == "y" || "${enroll_local}" == "Y" ]]; then
    install_and_enroll_local_node "${arch}" "${tmp_dir}" "${DETECTED_PUBLIC_IP}"
  fi

  local pub_ip
  pub_ip="$(grep '^MIXGATE_PUBLIC_IP=' "${ENV_FILE}" | cut -d= -f2 || true)"
  printf "\n${BOLD}${GREEN}Installation Complete${RESET}\n"
  printf "  DB Engine    : %s\n" "${DB_TYPE}"
  printf "  Panel Port   : %s\n" "${PANEL_PORT}"
  printf "  Sub Port     : %s\n" "${SUB_PORT}"
  printf "  Control Port : 2083 (mTLS)\n"
  if [[ -n "${pub_ip}" ]]; then
    printf "  Server IP    : %s\n" "${pub_ip}"
  fi
  printf "  CLI Command  : ${BOLD}mix${RESET} (or ${BOLD}mixgate${RESET})\n\n"
}

main "$@"
