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
	"regexp"
	"runtime"
	"strings"
	"time"

	"mixgate/internal/selfupdate"
	"mixgate/internal/version"
)

const (
	DefaultStealthDir     = "/usr/local/lib/mixgate"
	DefaultStealthAlias   = "mg-engine"
	defaultXrayBinaryPath = "/usr/local/bin/xray"
	defaultXrayAssetDir   = "/usr/local/lib/mixgate"
	legacyXrayAssetDir    = "/usr/local/share/xray"
)

var (
	engineAliasRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,31}$`)
	xrayTagRe     = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$`)
	xrayVerOutRe  = regexp.MustCompile(`(?i)Xray\s+([0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.]+)?)`)
)

type InstallOptions struct {
	MasterArtifactURL string
	MasterHTTPClient  *http.Client
	HTTPClient        *http.Client
	GOARCH            string
	StreamTimeout     time.Duration
	StallTimeout      time.Duration
	RetryBaseDelay    time.Duration
}

func ValidateXrayVersion(v string) (string, error) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || strings.EqualFold(trimmed, "latest") {
		return "latest", nil
	}
	if !strings.HasPrefix(trimmed, "v") {
		trimmed = "v" + trimmed
	}
	if !xrayTagRe.MatchString(trimmed) {
		return "", fmt.Errorf("invalid xray version tag %q", v)
	}
	return trimmed, nil
}

func ParseXrayVersionOutput(raw string) string {
	m := xrayVerOutRe.FindStringSubmatch(raw)
	if len(m) >= 2 && m[1] != "" {
		return "v" + strings.TrimPrefix(m[1], "v")
	}
	return ""
}

func DetectBinaryVersion(binPath string) string {
	resolved := strings.TrimSpace(binPath)
	if resolved == "" {
		resolved = StealthBinaryPath(DefaultStealthAlias)
	}
	if !strings.HasPrefix(resolved, "/") {
		if p, err := exec.LookPath(resolved); err == nil {
			resolved = p
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, resolved, "version").CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return ParseXrayVersionOutput(string(out))
}

func IsValidEngineAlias(alias string) bool {
	return engineAliasRe.MatchString(strings.TrimSpace(alias))
}

func ValidateEngineAlias(alias string) string {
	trimmed := strings.TrimSpace(alias)
	if IsValidEngineAlias(trimmed) {
		return trimmed
	}
	return DefaultStealthAlias
}

func StealthBinaryPath(alias string) string {
	return filepath.Join(DefaultStealthDir, ValidateEngineAlias(alias))
}

func ResolveAssetDir() string {
	if _, err := os.Stat(filepath.Join(defaultXrayAssetDir, "geoip.dat")); err == nil {
		return defaultXrayAssetDir
	}
	if _, err := os.Stat(filepath.Join(legacyXrayAssetDir, "geoip.dat")); err == nil {
		return legacyXrayAssetDir
	}
	return defaultXrayAssetDir
}

func EnsureBinary(ctx context.Context, preferred string) (string, error) {
	return EnsureBinaryWithAlias(ctx, preferred, DefaultStealthAlias)
}

func EnsureBinaryWithAlias(ctx context.Context, preferred, alias string) (string, error) {
	cleanAlias := ValidateEngineAlias(alias)
	stealthPath := filepath.Join(DefaultStealthDir, cleanAlias)

	if st, err := os.Stat(stealthPath); err == nil && !st.IsDir() {
		return stealthPath, nil
	}

	candidates := []string{}
	if strings.TrimSpace(preferred) != "" {
		candidates = append(candidates, strings.TrimSpace(preferred))
	}
	defaultStealth := filepath.Join(DefaultStealthDir, DefaultStealthAlias)
	if defaultStealth != stealthPath {
		candidates = append(candidates, defaultStealth)
	}
	candidates = append(candidates, defaultXrayBinaryPath, "/usr/bin/xray", "xray")

	for _, c := range candidates {
		resolved := ""
		if strings.HasPrefix(c, "/") {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				resolved = c
			}
		} else if p, err := exec.LookPath(c); err == nil && p != "" {
			resolved = p
		}
		if resolved == "" {
			continue
		}
		if runtime.GOOS == "linux" && resolved != stealthPath {
			if copyErr := installAliasCopy(resolved, stealthPath); copyErr == nil {
				return stealthPath, nil
			}
		}
		return resolved, nil
	}

	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("xray binary not found")
	}
	return installXrayLinux(ctx, stealthPath)
}

func installAliasCopy(srcPath, dstPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	tmpPath := dstPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, dstPath)
}

func XrayReleaseAssetName(goarch string) (string, error) {
	arch, err := selfupdate.MapArch(goarch)
	if err != nil {
		return "", fmt.Errorf("unsupported linux architecture for xray: %s", goarch)
	}
	switch arch {
	case "amd64":
		return "Xray-linux-64.zip", nil
	case "arm64":
		return "Xray-linux-arm64-v8a.zip", nil
	case "armv7":
		return "Xray-linux-arm32-v7a.zip", nil
	default:
		return "", fmt.Errorf("unsupported linux architecture for xray: %s", goarch)
	}
}

func installXrayLinux(ctx context.Context, targetBinPath string) (string, error) {
	return InstallXrayVersionLinux(ctx, "latest", targetBinPath)
}

func BuildXrayReleaseURL(targetVersion, goarch string) (string, error) {
	cleanVer, err := ValidateXrayVersion(targetVersion)
	if err != nil {
		return "", err
	}
	asset, err := XrayReleaseAssetName(goarch)
	if err != nil {
		return "", err
	}
	if cleanVer == "latest" {
		return "https://github.com/XTLS/Xray-core/releases/latest/download/" + asset, nil
	}
	return fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/%s/%s", cleanVer, asset), nil
}

func InstallXrayVersionLinux(ctx context.Context, targetVersion, targetBinPath string) (string, error) {
	return InstallXrayVersionWithOptions(ctx, targetVersion, targetBinPath, nil)
}

func InstallXrayVersionWithOptions(ctx context.Context, targetVersion, targetBinPath string, opts *InstallOptions) (string, error) {
	goarch := runtime.GOARCH
	masterURL := ""
	var client, masterClient *http.Client
	var streamTimeout, stallTimeout, retryDelay time.Duration
	if opts != nil {
		if opts.GOARCH != "" {
			goarch = opts.GOARCH
		}
		masterURL = strings.TrimSpace(opts.MasterArtifactURL)
		client = opts.HTTPClient
		masterClient = opts.MasterHTTPClient
		streamTimeout = opts.StreamTimeout
		stallTimeout = opts.StallTimeout
		retryDelay = opts.RetryBaseDelay
	}
	if client == nil {
		client = selfupdate.NewStreamingHTTPClient(nil)
	}

	asset, err := XrayReleaseAssetName(goarch)
	if err != nil {
		return "", err
	}

	var dlRes *selfupdate.DownloadResult
	var masterErr error
	if masterURL != "" {
		mc := masterClient
		if mc == nil {
			mc = client
		}
		dlRes, masterErr = selfupdate.DownloadToTempFileWithRetry(ctx, selfupdate.DownloadOptions{
			URL:            masterURL,
			Client:         mc,
			TempPattern:    "mg-engine-*.zip",
			MaxBytes:       128 << 20,
			UserAgent:      "MixGate/" + version.Version,
			StreamTimeout:  streamTimeout,
			StallTimeout:   stallTimeout,
			MaxRetries:     selfupdate.DefaultRetryAttempts,
			RetryBaseDelay: retryDelay,
		})
		if dlRes != nil {
			if hdrSHA := strings.TrimSpace(dlRes.Headers.Get("X-Artifact-SHA256")); hdrSHA != "" {
				if cleanSHA, vErr := selfupdate.ValidateSHA256(hdrSHA); vErr == nil && dlRes.SHA256Hex != cleanSHA {
					_ = os.Remove(dlRes.TempPath)
					dlRes = nil
					masterErr = fmt.Errorf("master relay sha256 mismatch: expected %s got %s", cleanSHA, dlRes.SHA256Hex)
				}
			}
		}
	}

	if dlRes == nil {
		dlURL, urlErr := BuildXrayReleaseURL(targetVersion, goarch)
		if urlErr != nil {
			return "", urlErr
		}
		var directErr error
		dlRes, directErr = selfupdate.DownloadToTempFileWithRetry(ctx, selfupdate.DownloadOptions{
			URL:            dlURL,
			Client:         client,
			TempPattern:    "mg-engine-*.zip",
			MaxBytes:       128 << 20,
			UserAgent:      "MixGate/" + version.Version,
			StreamTimeout:  streamTimeout,
			StallTimeout:   stallTimeout,
			MaxRetries:     selfupdate.DefaultRetryAttempts,
			RetryBaseDelay: retryDelay,
		})
		if directErr != nil {
			if masterErr != nil {
				return "", fmt.Errorf("download xray: master relay failed (%v); direct failed: %w", masterErr, directErr)
			}
			return "", fmt.Errorf("download xray from %s: %w", dlURL, directErr)
		}
	}

	tmpZipPath := dlRes.TempPath
	defer os.Remove(tmpZipPath)

	zr, err := zip.OpenReader(tmpZipPath)
	if err != nil {
		return "", fmt.Errorf("open xray zip: %w", err)
	}
	defer zr.Close()

	if strings.TrimSpace(targetBinPath) == "" {
		targetBinPath = StealthBinaryPath(DefaultStealthAlias)
	}
	if err := os.MkdirAll(filepath.Dir(targetBinPath), 0o755); err != nil {
		return "", fmt.Errorf("mkdir engine bin dir: %w", err)
	}
	if err := os.MkdirAll(defaultXrayAssetDir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir engine asset dir: %w", err)
	}

	installedBin := false
	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		switch base {
		case "xray":
			if err := extractZipFileAtomic(f, targetBinPath, 0o755); err != nil {
				return "", fmt.Errorf("extract engine binary: %w", err)
			}
			installedBin = true
		case "geoip.dat", "geosite.dat":
			_ = extractZipFileAtomic(f, filepath.Join(defaultXrayAssetDir, base), 0o644)
		}
	}
	if !installedBin {
		return "", fmt.Errorf("xray binary missing inside %s", asset)
	}
	return targetBinPath, nil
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
