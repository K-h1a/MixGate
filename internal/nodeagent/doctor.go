package nodeagent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"mixgate/internal/pki"
)

type DoctorCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func RunDoctor(dataDir string) []DoctorCheck {
	checks := make([]DoctorCheck, 0, 6)

	cfgRaw, err := os.ReadFile(filepath.Join(dataDir, "agent.json"))
	var cfg Config
	if err != nil {
		checks = append(checks, DoctorCheck{Name: "agent.json", OK: false, Detail: err.Error()})
	} else if uerr := json.Unmarshal(cfgRaw, &cfg); uerr != nil {
		checks = append(checks, DoctorCheck{Name: "agent.json", OK: false, Detail: uerr.Error()})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "agent.json",
			OK:     true,
			Detail: fmt.Sprintf("node_id=%d master=%s:%d", cfg.NodeID, cfg.MasterHost, cfg.ControlPort),
		})
	}

	certPEM, cerr := os.ReadFile(filepath.Join(dataDir, "agent.crt"))
	if cerr != nil {
		checks = append(checks, DoctorCheck{Name: "client_certificate", OK: false, Detail: cerr.Error()})
	} else {
		block, _ := pem.Decode(certPEM)
		if block == nil {
			checks = append(checks, DoctorCheck{Name: "client_certificate", OK: false, Detail: "invalid PEM"})
		} else if cert, perr := x509.ParseCertificate(block.Bytes); perr != nil {
			checks = append(checks, DoctorCheck{Name: "client_certificate", OK: false, Detail: perr.Error()})
		} else {
			now := time.Now().UTC()
			valid := now.After(cert.NotBefore) && now.Before(cert.NotAfter)
			role := pki.ExtractAgentRole(cert)
			daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
			checks = append(checks, DoctorCheck{
				Name:   "client_certificate",
				OK:     valid && (role == "node_mix" || role == ""),
				Detail: fmt.Sprintf("role=%s days_left=%d expires=%s", role, daysLeft, cert.NotAfter.Format(time.RFC3339)),
			})
		}
	}

	if cfg.MasterHost != "" && cfg.ControlPort > 0 {
		caPEM, caErr := os.ReadFile(filepath.Join(dataDir, "ca.crt"))
		keyPEM, keyErr := os.ReadFile(filepath.Join(dataDir, "agent.key"))
		if caErr == nil && cerr == nil && keyErr == nil {
			tlsCfg, tErr := pki.ClientTLSConfig(caPEM, certPEM, keyPEM, cfg.ServerName)
			if tErr != nil {
				checks = append(checks, DoctorCheck{Name: "master_mtls", OK: false, Detail: tErr.Error()})
			} else {
				addr := net.JoinHostPort(cfg.MasterHost, fmt.Sprintf("%d", cfg.ControlPort))
				dialer := &net.Dialer{Timeout: 4 * time.Second}
				conn, dErr := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
				if dErr != nil {
					checks = append(checks, DoctorCheck{Name: "master_mtls", OK: false, Detail: dErr.Error()})
				} else {
					_ = conn.Close()
					checks = append(checks, DoctorCheck{Name: "master_mtls", OK: true, Detail: "TLS 1.3 mTLS handshake OK -> " + addr})
				}
			}
		} else {
			checks = append(checks, DoctorCheck{Name: "master_mtls", OK: false, Detail: "missing key/cert files"})
		}
	}

	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/sys/module/wireguard"); err == nil {
			checks = append(checks, DoctorCheck{Name: "wireguard_kernel", OK: true, Detail: "kernel wireguard module loaded"})
		} else if mods, mErr := os.ReadFile("/proc/modules"); mErr == nil && strings.Contains(string(mods), "wireguard") {
			checks = append(checks, DoctorCheck{Name: "wireguard_kernel", OK: true, Detail: "wireguard present in /proc/modules"})
		} else {
			checks = append(checks, DoctorCheck{Name: "wireguard_kernel", OK: false, Detail: "wireguard kernel module not detected"})
		}
	} else {
		checks = append(checks, DoctorCheck{Name: "wireguard_kernel", OK: true, Detail: "non-linux host (" + runtime.GOOS + ")"})
	}

	if xrayPath, xErr := exec.LookPath("xray"); xErr != nil {
		checks = append(checks, DoctorCheck{Name: "xray_core", OK: false, Detail: "xray binary not found in PATH"})
	} else {
		out, vErr := exec.Command(xrayPath, "version").CombinedOutput()
		if vErr != nil {
			checks = append(checks, DoctorCheck{Name: "xray_core", OK: false, Detail: vErr.Error()})
		} else {
			firstLine := strings.Split(strings.TrimSpace(string(out)), "\n")[0]
			checks = append(checks, DoctorCheck{Name: "xray_core", OK: true, Detail: firstLine})
		}
	}

	if info, sErr := os.Stat(filepath.Join(dataDir, "state.json")); sErr == nil {
		checks = append(checks, DoctorCheck{
			Name:   "persisted_state",
			OK:     true,
			Detail: fmt.Sprintf("state.json present (%d bytes)", info.Size()),
		})
	} else {
		checks = append(checks, DoctorCheck{Name: "persisted_state", OK: true, Detail: "no cached state.json yet"})
	}

	return checks
}
