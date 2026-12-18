//go:build linux

package classicvpn

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

type LinuxDriver struct{}

func NewDefaultDriver() Driver {
	return &LinuxDriver{}
}

func (d *LinuxDriver) ApplyFiles(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create classicvpn dir: %w", err)
	}
	for name, content := range files {
		cleanName := filepath.Base(name)
		target := filepath.Join(dir, cleanName)
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, content, 0o600); err != nil {
			return fmt.Errorf("write temp %s: %w", cleanName, err)
		}
		if err := os.Rename(tmp, target); err != nil {
			return fmt.Errorf("rename %s: %w", cleanName, err)
		}
	}
	return nil
}

func (d *LinuxDriver) ReloadService(service string) error {
	var args []string
	switch service {
	case "strongswan":
		args = []string{"reload-or-restart", "strongswan-starter"}
	case "xl2tpd":
		args = []string{"reload-or-restart", "xl2tpd"}
	case "openvpn":
		args = []string{"reload-or-restart", "openvpn"}
	default:
		return nil
	}
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return nil
	}
	return exec.Command(systemctl, args...).Run()
}
