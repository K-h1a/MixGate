#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="${REPO_SLUG:-Mrzinex/MixGate}"
INSTALL_VERSION="${INSTALL_VERSION:-latest}"
BIN_PATH="/usr/local/bin/mixgate-master"
CLI_PATH="/usr/local/bin/mix"
CLI_ALIAS="/usr/local/bin/mixgate"
DATA_DIR="/var/lib/mixgate"
ENV_FILE="/etc/mixgate/master.env"
SERVICE_FILE="/etc/systemd/system/mixgate.service"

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

download_and_verify() {
  local arch="$1"
  local tag="$2"
  local tmp_dir="$3"
  local base_url asset

  if [[ "${tag}" == "latest" ]]; then
    base_url="https://github.com/${REPO_SLUG}/releases/latest/download"
  else
    base_url="https://github.com/${REPO_SLUG}/releases/download/${tag}"
  fi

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

write_systemd_unit() {
  mkdir -p /etc/mixgate "${DATA_DIR}"
  chmod 0700 "${DATA_DIR}"

  local public_ip
  public_ip="$(curl -4 -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"

  cat > "${ENV_FILE}" <<EOF
MIXGATE_DATA_DIR=${DATA_DIR}
MIXGATE_PANEL_PORT=${PANEL_PORT}
MIXGATE_SUB_PORT=${SUB_PORT}
MIXGATE_CONTROL_PORT=2083
MIXGATE_PUBLIC_IP=${public_ip}
EOF
  chmod 0600 "${ENV_FILE}"

  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=MixGate Master VPN Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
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

  write_systemd_unit

  log_info "Initializing encrypted MixGate database and configuration..."
  INIT_OUTPUT="$(MIXGATE_DATA_DIR="${DATA_DIR}" "${BIN_PATH}" init-config --panel-port "${PANEL_PORT}" --sub-port "${SUB_PORT}")"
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

  local pub_ip
  pub_ip="$(grep '^MIXGATE_PUBLIC_IP=' "${ENV_FILE}" | cut -d= -f2 || true)"
  printf "\n${BOLD}${GREEN}Installation Complete${RESET}\n"
  printf "  Panel Port   : %s\n" "${PANEL_PORT}"
  printf "  Sub Port     : %s\n" "${SUB_PORT}"
  printf "  Control Port : 2083 (mTLS)\n"
  if [[ -n "${pub_ip}" ]]; then
    printf "  Server IP    : %s\n" "${pub_ip}"
  fi
  printf "  CLI Command  : ${BOLD}mix${RESET} (or ${BOLD}mixgate${RESET})\n\n"
}

main "$@"
