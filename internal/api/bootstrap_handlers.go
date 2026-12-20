package api

import (
	"fmt"
	"net/http"
	"strings"

	"mixgate/internal/models"
	"mixgate/internal/pki"
	"mixgate/internal/version"
)

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version": version.Version,
	})
}

func (s *Server) handleBootstrapNode(w http.ResponseWriter, r *http.Request) {
	s.serveBootstrapScript(w, r, models.NodeRoleMix)
}

func (s *Server) handleBootstrapMixel(w http.ResponseWriter, r *http.Request) {
	s.serveBootstrapScript(w, r, models.NodeRoleMixel)
}

func (s *Server) serveBootstrapScript(w http.ResponseWriter, r *http.Request, expectedRole string) {
	rawToken := strings.TrimSpace(r.PathValue("token"))
	if rawToken == "" || len(rawToken) > 128 {
		writeError(w, http.StatusNotFound, "invalid enrollment token")
		return
	}

	tok, err := s.store.GetValidEnrollmentToken(r.Context(), pki.HashToken(rawToken))
	if err != nil {
		writeError(w, http.StatusNotFound, "enrollment token invalid or expired")
		return
	}
	if tok.TargetType != expectedRole {
		writeError(w, http.StatusNotFound, "enrollment token role mismatch")
		return
	}

	masterURL := s.resolveMasterEnrollURL(r)
	caPEM := ""
	if s.ca != nil && len(s.ca.CertPEM) > 0 {
		caPEM = strings.TrimSpace(string(s.ca.CertPEM))
	}
	script := renderAgentBootstrapScript(expectedRole, masterURL, rawToken, version.Version, caPEM)

	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func renderAgentBootstrapScript(role, masterURL, token, ver, caPEM string) string {
	binName := "node_mix"
	serviceName := "node_mix"
	dataDir := "/var/lib/mixgate/node_mix"
	menuScript := "node_mix_menu.sh"
	if role == models.NodeRoleMixel {
		binName = "mixel"
		serviceName = "mixel"
		dataDir = "/var/lib/mixgate/mixel"
		menuScript = "mixel_menu.sh"
	}

	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -euo pipefail\n\n")
	b.WriteString("MASTER_URL=" + shellSingleQuote(masterURL) + "\n")
	b.WriteString("ENROLL_TOKEN=" + shellSingleQuote(token) + "\n")
	b.WriteString("TARGET_VERSION=" + shellSingleQuote(ver) + "\n")
	b.WriteString("REPO_SLUG=\"${REPO_SLUG:-Mrzinex/MixGate}\"\n")
	b.WriteString("BIN_NAME=" + shellSingleQuote(binName) + "\n")
	b.WriteString("SERVICE_NAME=" + shellSingleQuote(serviceName) + "\n")
	b.WriteString("DATA_DIR=" + shellSingleQuote(dataDir) + "\n")
	b.WriteString("MENU_SCRIPT=" + shellSingleQuote(menuScript) + "\n")
	b.WriteString("INSTALL_DIR=\"/usr/local/bin\"\n\n")
	b.WriteString("if [[ \"$(id -u)\" -ne 0 ]]; then\n")
	b.WriteString("  echo \"Error: this installer must be run as root.\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n\n")
	b.WriteString("detect_arch() {\n")
	b.WriteString("  local m\n")
	b.WriteString("  m=\"$(uname -m)\"\n")
	b.WriteString("  case \"${m}\" in\n")
	b.WriteString("    x86_64|amd64) echo \"amd64\" ;;\n")
	b.WriteString("    aarch64|arm64) echo \"arm64\" ;;\n")
	b.WriteString("    armv7l|armv7) echo \"armv7\" ;;\n")
	b.WriteString("    *) echo \"Unsupported architecture: ${m}\" >&2; exit 1 ;;\n")
	b.WriteString("  esac\n")
	b.WriteString("}\n\n")
	b.WriteString("ARCH=\"$(detect_arch)\"\n")
	b.WriteString("TMP_DIR=\"$(mktemp -d)\"\n")
	b.WriteString("trap 'rm -rf \"${TMP_DIR}\"' EXIT\n\n")
	if role != models.NodeRoleMixel {
		b.WriteString("install_node_deps() {\n")
		b.WriteString("  local missing=0\n")
		b.WriteString("  for bin in curl unzip iptables wg; do\n")
		b.WriteString("    if ! command -v \"${bin}\" >/dev/null 2>&1; then\n")
		b.WriteString("      missing=1\n")
		b.WriteString("      break\n")
		b.WriteString("    fi\n")
		b.WriteString("  done\n")
		b.WriteString("  if [[ \"${missing}\" -eq 1 ]]; then\n")
		b.WriteString("    if command -v apt-get >/dev/null 2>&1; then\n")
		b.WriteString("      export DEBIAN_FRONTEND=noninteractive\n")
		b.WriteString("      apt-get update -qq && apt-get install -y -qq wireguard-tools iptables curl unzip ca-certificates >/dev/null\n")
		b.WriteString("    elif command -v dnf >/dev/null 2>&1; then\n")
		b.WriteString("      dnf install -y -q wireguard-tools iptables curl unzip ca-certificates >/dev/null\n")
		b.WriteString("    elif command -v yum >/dev/null 2>&1; then\n")
		b.WriteString("      yum install -y -q wireguard-tools iptables curl unzip ca-certificates >/dev/null\n")
		b.WriteString("    fi\n")
		b.WriteString("  fi\n")
		b.WriteString("}\n\n")
		b.WriteString("install_xray_core() {\n")
		b.WriteString("  if [[ -x \"/usr/local/lib/mixgate/mg-engine\" && -f \"/usr/local/lib/mixgate/geoip.dat\" ]]; then\n")
		b.WriteString("    return 0\n")
		b.WriteString("  fi\n")
		b.WriteString("  local xasset\n")
		b.WriteString("  case \"${ARCH}\" in\n")
		b.WriteString("    amd64) xasset=\"Xray-linux-64.zip\" ;;\n")
		b.WriteString("    arm64) xasset=\"Xray-linux-arm64-v8a.zip\" ;;\n")
		b.WriteString("    armv7) xasset=\"Xray-linux-arm32-v7a.zip\" ;;\n")
		b.WriteString("    *) return 0 ;;\n")
		b.WriteString("  esac\n")
		b.WriteString("  echo \"Installing MixGate engine (${xasset})...\"\n")
		b.WriteString("  if curl -fsSL \"https://github.com/XTLS/Xray-core/releases/latest/download/${xasset}\" -o \"${TMP_DIR}/${xasset}\"; then\n")
		b.WriteString("    mkdir -p \"${TMP_DIR}/xray\" /usr/local/lib/mixgate\n")
		b.WriteString("    unzip -qo \"${TMP_DIR}/${xasset}\" -d \"${TMP_DIR}/xray\"\n")
		b.WriteString("    if [[ -f \"${TMP_DIR}/xray/xray\" ]]; then\n")
		b.WriteString("      install -m 0755 \"${TMP_DIR}/xray/xray\" /usr/local/lib/mixgate/mg-engine\n")
		b.WriteString("    fi\n")
		b.WriteString("    for dat in geoip.dat geosite.dat; do\n")
		b.WriteString("      if [[ -f \"${TMP_DIR}/xray/${dat}\" ]]; then\n")
		b.WriteString("        install -m 0644 \"${TMP_DIR}/xray/${dat}\" \"/usr/local/lib/mixgate/${dat}\"\n")
		b.WriteString("      fi\n")
		b.WriteString("    done\n")
		b.WriteString("  fi\n")
		b.WriteString("}\n\n")
		b.WriteString("install_node_deps\n")
		b.WriteString("install_xray_core\n\n")
	}
	b.WriteString("if [[ \"${TARGET_VERSION}\" == *\"-dev\"* || -z \"${TARGET_VERSION}\" ]]; then\n")
	b.WriteString("  RELEASE_BASE=\"https://github.com/${REPO_SLUG}/releases/latest/download\"\n")
	b.WriteString("else\n")
	b.WriteString("  RELEASE_BASE=\"https://github.com/${REPO_SLUG}/releases/download/${TARGET_VERSION}\"\n")
	b.WriteString("fi\n\n")
	b.WriteString("ASSET_NAME=\"${BIN_NAME}-linux-${ARCH}\"\n")
	b.WriteString("echo \"Downloading ${ASSET_NAME} from ${RELEASE_BASE}...\"\n")
	b.WriteString("curl -fsSL \"${RELEASE_BASE}/${ASSET_NAME}\" -o \"${TMP_DIR}/${ASSET_NAME}\"\n")
	b.WriteString("curl -fsSL \"${RELEASE_BASE}/checksums.txt\" -o \"${TMP_DIR}/checksums.txt\"\n\n")
	b.WriteString("(cd \"${TMP_DIR}\" && grep \" ${ASSET_NAME}$\" checksums.txt | sha256sum -c -)\n")
	b.WriteString("install -m 0755 \"${TMP_DIR}/${ASSET_NAME}\" \"${INSTALL_DIR}/${BIN_NAME}-bin\"\n")
	b.WriteString("if curl -fsSL \"${RELEASE_BASE}/${MENU_SCRIPT}\" -o \"${TMP_DIR}/${MENU_SCRIPT}\"; then\n")
	b.WriteString("  if ! grep -q \" ${MENU_SCRIPT}$\" \"${TMP_DIR}/checksums.txt\"; then\n")
	b.WriteString("    echo \"Error: checksum missing for ${MENU_SCRIPT} in checksums.txt\" >&2\n")
	b.WriteString("    exit 1\n")
	b.WriteString("  fi\n")
	b.WriteString("  (cd \"${TMP_DIR}\" && grep \" ${MENU_SCRIPT}$\" checksums.txt | sha256sum -c -)\n")
	b.WriteString("  install -m 0755 \"${TMP_DIR}/${MENU_SCRIPT}\" \"${INSTALL_DIR}/${BIN_NAME}\"\n")
	b.WriteString("else\n")
	b.WriteString("  ln -sf \"${INSTALL_DIR}/${BIN_NAME}-bin\" \"${INSTALL_DIR}/${BIN_NAME}\"\n")
	b.WriteString("fi\n\n")
	b.WriteString("mkdir -p \"${DATA_DIR}\"\n")
	b.WriteString("chmod 0700 \"${DATA_DIR}\"\n")
	b.WriteString("printf '%s\\n' \"${MASTER_URL}\" > \"${DATA_DIR}/master_url\"\n")
	b.WriteString("printf '%s\\n' \"${TARGET_VERSION}\" > \"${DATA_DIR}/master_version\"\n\n")
	b.WriteString("PUBLIC_HOST=\"$(curl -4 -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')\"\n")
	b.WriteString("ENROLL_ARGS=()\n")
	if caPEM != "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(masterURL)), "https://") {
		b.WriteString("cat > \"${TMP_DIR}/master-ca.crt\" <<'MIXGATE_CA_EOF'\n")
		b.WriteString(strings.TrimSpace(caPEM) + "\n")
		b.WriteString("MIXGATE_CA_EOF\n")
		b.WriteString("chmod 0600 \"${TMP_DIR}/master-ca.crt\"\n")
		b.WriteString("curl -fsSL --cacert \"${TMP_DIR}/master-ca.crt\" --max-time 5 \"${MASTER_URL}/api/version\" >/dev/null\n")
		b.WriteString("ENROLL_ARGS+=(--ca-cert \"${TMP_DIR}/master-ca.crt\")\n\n")
	}
	b.WriteString("\"${INSTALL_DIR}/${BIN_NAME}-bin\" enroll --master \"${MASTER_URL}\" --token \"${ENROLL_TOKEN}\" --data-dir \"${DATA_DIR}\" --host \"${PUBLIC_HOST}\" \"${ENROLL_ARGS[@]}\"\n\n")
	b.WriteString("cat > \"/etc/systemd/system/${SERVICE_NAME}.service\" <<EOF\n")
	b.WriteString("[Unit]\n")
	b.WriteString(fmt.Sprintf("Description=MixGate %s Agent\n", serviceName))
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("ExecStart=${INSTALL_DIR}/${BIN_NAME}-bin run --data-dir ${DATA_DIR}\n")
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=3\n")
	b.WriteString("LimitNOFILE=1048576\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	b.WriteString("EOF\n\n")
	b.WriteString("systemctl daemon-reload\n")
	b.WriteString("systemctl enable --now \"${SERVICE_NAME}.service\"\n")
	b.WriteString("echo \"${BIN_NAME} enrolled and started successfully. Run '${BIN_NAME}' for the management menu.\"\n")
	return b.String()
}
