#!/usr/bin/env bash
set -euo pipefail

BIN_PATH="/usr/local/bin/mixel-bin"
CLI_PATH="/usr/local/bin/mixel"
DATA_DIR="${MIXEL_DATA_DIR:-/var/lib/mixgate/mixel}"
SERVICE_NAME="mixel.service"
REPO_SLUG="${REPO_SLUG:-Mrzinex/MixGate}"

if [[ "$#" -gt 0 ]]; then
  exec "${BIN_PATH}" "$@"
fi

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

log_info() { printf "${CYAN}[mixel]${RESET} %s\n" "$1"; }
log_ok() { printf "${GREEN}[OK]${RESET} %s\n" "$1"; }
log_warn() { printf "${YELLOW}[WARN]${RESET} %s\n" "$1"; }
log_err() { printf "${RED}[ERROR]${RESET} %s\n" "$1" >&2; }

if [[ "$(id -u)" -ne 0 ]]; then
  log_err "mixel management menu must be run as root."
  exit 1
fi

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

detect_master_version() {
  local master_url ver
  if [[ -f "${DATA_DIR}/master_url" ]]; then
    master_url="$(tr -d '\r\n' < "${DATA_DIR}/master_url")"
    if [[ -n "${master_url}" ]]; then
      ver="$(curl -fsSL --max-time 5 "${master_url}/api/version" 2>/dev/null | grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' | cut -d'"' -f4 || true)"
      if [[ -n "${ver}" ]]; then
        echo "${ver}"
        return 0
      fi
    fi
  fi
  if [[ -f "${DATA_DIR}/master_version" ]]; then
    ver="$(tr -d '\r\n' < "${DATA_DIR}/master_version")"
    if [[ -n "${ver}" ]]; then
      echo "${ver}"
      return 0
    fi
  fi
  echo "latest"
}

option_update_sync() {
  local arch target_ver base_url asset tmp_dir backup_bin
  arch="$(detect_arch)"
  target_ver="$(detect_master_version)"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  if [[ "${target_ver}" == "latest" || "${target_ver}" == *"-dev"* ]]; then
    base_url="https://github.com/${REPO_SLUG}/releases/latest/download"
  else
    base_url="https://github.com/${REPO_SLUG}/releases/download/${target_ver}"
  fi

  asset="mixel-linux-${arch}"
  log_info "Syncing mixel with Master version (${target_ver})..."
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

  if curl -fsSL "${base_url}/mixel_menu.sh" -o "${tmp_dir}/mixel_menu.sh"; then
    install -m 0755 "${tmp_dir}/mixel_menu.sh" "${CLI_PATH}"
  fi

  if ! systemctl restart "${SERVICE_NAME}"; then
    log_err "Failed to restart ${SERVICE_NAME}; rolling back..."
    if [[ -f "${backup_bin}" ]]; then
      mv -f "${backup_bin}" "${BIN_PATH}"
      systemctl restart "${SERVICE_NAME}" || true
    fi
    return 1
  fi
  rm -f "${backup_bin}"
  log_ok "mixel updated and synced: $("${BIN_PATH}" version)"
}

option_toggle_service() {
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    systemctl stop "${SERVICE_NAME}"
    log_warn "mixel agent stopped."
  else
    systemctl start "${SERVICE_NAME}"
    log_ok "mixel agent started."
  fi
  systemctl --no-pager -l status "${SERVICE_NAME}" || true
}

option_restart_service() {
  log_info "Restarting ${SERVICE_NAME}..."
  systemctl restart "${SERVICE_NAME}"
  sleep 1
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    log_ok "mixel agent restarted and is active."
  else
    log_err "mixel agent failed to start after restart."
  fi
  systemctl --no-pager -l status "${SERVICE_NAME}" || true
}

option_view_tunnels() {
  printf "\n${BOLD}${CYAN}--- Active Tunnels & Latency ---${RESET}\n"
  "${BIN_PATH}" status --data-dir "${DATA_DIR}" || true
}

option_troubleshoot() {
  printf "\n${BOLD}${CYAN}--- mixel Doctor Diagnostics ---${RESET}\n"
  "${BIN_PATH}" doctor --data-dir "${DATA_DIR}" || true
  printf "\n${BOLD}${CYAN}--- Systemd Status ---${RESET}\n"
  systemctl --no-pager -l status "${SERVICE_NAME}" || true
  printf "\n${BOLD}${CYAN}--- Listening Ports & Socket Buffers ---${RESET}\n"
  if command -v ss >/dev/null 2>&1; then
    ss -tulnp | head -n 30 || true
  fi
  if command -v sysctl >/dev/null 2>&1; then
    sysctl net.core.rmem_max net.core.wmem_max net.ipv4.tcp_congestion_control 2>/dev/null || true
  fi
  printf "\n${BOLD}${CYAN}--- Recent Logs (last 50 lines) ---${RESET}\n"
  journalctl -u "${SERVICE_NAME}" -n 50 --no-pager || true
}

option_uninstall() {
  read -r -p "Are you sure you want to uninstall mixel tunnel agent? [y/N]: " confirm
  if [[ "${confirm}" != "y" && "${confirm}" != "Y" ]]; then
    log_info "Uninstall cancelled."
    return
  fi
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
  rm -f "/etc/systemd/system/${SERVICE_NAME}"
  systemctl daemon-reload
  rm -f "${BIN_PATH}" "${CLI_PATH}"
  rm -rf "${DATA_DIR}"
  log_ok "mixel tunnel agent uninstalled cleanly."
  exit 0
}

show_menu() {
  local svc_state ver_str
  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    svc_state="${GREEN}RUNNING${RESET}"
  else
    svc_state="${RED}STOPPED${RESET}"
  fi
  ver_str="$("${BIN_PATH}" version 2>/dev/null || echo unknown)"

  printf "\n${BOLD}${CYAN}==========================================${RESET}\n"
  printf "${BOLD} MixGate Iran Tunnel CLI (mixel)${RESET}\n"
  printf " Status  : ${svc_state}\n"
  printf " Version : %s\n" "${ver_str}"
  printf "${BOLD}${CYAN}==========================================${RESET}\n"
  printf "  1) Update & Sync with Master Panel Version\n"
  printf "  2) Start / Stop Tunnel Agent\n"
  printf "  3) Restart Tunnel Agent\n"
  printf "  4) View Active Tunnels & Latency\n"
  printf "  5) Troubleshoot / Diagnostics\n"
  printf "  6) Uninstall Tunnel Agent\n"
  printf "  0) Exit\n"
  printf "${BOLD}${CYAN}==========================================${RESET}\n"
}

while true; do
  show_menu
  read -r -p "Select an option [0-6]: " choice || exit 0
  case "${choice}" in
    1) option_update_sync ;;
    2) option_toggle_service ;;
    3) option_restart_service ;;
    4) option_view_tunnels ;;
    5) option_troubleshoot ;;
    6) option_uninstall ;;
    0) exit 0 ;;
    *) log_warn "Invalid choice." ;;
  esac
done
