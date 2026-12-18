package xray

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	defaultXrayBinaryPath = "/usr/local/bin/xray"
	defaultXrayAssetDir   = "/usr/local/share/xray"
)

func EnsureBinary(ctx context.Context, preferred string) (string, error) {
	candidates := []string{}
	if strings.TrimSpace(preferred) != "" {
		candidates = append(candidates, strings.TrimSpace(preferred))
	}
	candidates = append(candidates, defaultXrayBinaryPath, "/usr/bin/xray", "xray")

	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil && p != "" {
			return p, nil
		}
		if strings.HasPrefix(c, "/") {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				return c, nil
			}
		}
	}

	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("xray binary not found")
	}
	return installXrayLinux(ctx)
}

func xrayReleaseAssetName(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "Xray-linux-64.zip", nil
	case "arm64":
		return "Xray-linux-arm64-v8a.zip", nil
	case "arm":
		return "Xray-linux-arm32-v7a.zip", nil
	default:
		return "", fmt.Errorf("unsupported linux architecture for xray: %s", goarch)
	}
}

func installXrayLinux(ctx context.Context) (string, error) {
	asset, err := xrayReleaseAssetName(runtime.GOARCH)
	if err != nil {
		return "", err
	}
	dlURL := "https://github.com/XTLS/Xray-core/releases/latest/download/" + asset

	dlCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", fmt.Errorf("build xray download request: %w", err)
	}
	req.Header.Set("User-Agent", "MixGate-node_mix/0.1.1")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download xray from %s: %w", dlURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download xray failed with status %d", resp.StatusCode)
	}

	tmpZip, err := os.CreateTemp("", "xray-core-*.zip")
	if err != nil {
		return "", fmt.Errorf("create temp xray zip: %w", err)
	}
	tmpZipPath := tmpZip.Name()
	defer os.Remove(tmpZipPath)

	if _, err := io.Copy(tmpZip, io.LimitReader(resp.Body, 128<<20)); err != nil {
		_ = tmpZip.Close()
		return "", fmt.Errorf("save xray zip: %w", err)
	}
	if err := tmpZip.Close(); err != nil {
		return "", fmt.Errorf("close xray zip: %w", err)
	}

	zr, err := zip.OpenReader(tmpZipPath)
	if err != nil {
		return "", fmt.Errorf("open xray zip: %w", err)
	}
	defer zr.Close()

	if err := os.MkdirAll(filepath.Dir(defaultXrayBinaryPath), 0o755); err != nil {
		return "", fmt.Errorf("mkdir xray bin dir: %w", err)
	}
	if err := os.MkdirAll(defaultXrayAssetDir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir xray asset dir: %w", err)
	}

	installedBin := false
	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		switch base {
		case "xray":
			if err := extractZipFileAtomic(f, defaultXrayBinaryPath, 0o755); err != nil {
				return "", fmt.Errorf("extract xray binary: %w", err)
			}
			installedBin = true
		case "geoip.dat", "geosite.dat":
			_ = extractZipFileAtomic(f, filepath.Join(defaultXrayAssetDir, base), 0o644)
		}
	}
	if !installedBin {
		return "", fmt.Errorf("xray binary missing inside %s", asset)
	}
	return defaultXrayBinaryPath, nil
}

func extractZipFileAtomic(f *zip.File, dstPath string, mode os.FileMode) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	tmpPath := dstPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(rc, 128<<20)); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, dstPath)
}
