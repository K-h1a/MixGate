package selfupdate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	DefaultReleaseBaseURL = "https://github.com/Mrzinex/MixGate/releases/download"

	StatusIdle        = "idle"
	StatusDownloading = "downloading"
	StatusVerifying   = "verifying"
	StatusRestarting  = "restarting"
	StatusFailed      = "failed"

	maxBinarySizeBytes = 256 << 20
	maxMenuSizeBytes   = 2 << 20
)

var (
	semverRe     = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$`)
	sha256HexRe  = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
	allowedBins  = map[string]bool{"mixgate-master": true, "node_mix": true, "mixel": true}
	menuByBinary = map[string]string{
		"mixgate-master": "mix.sh",
		"node_mix":       "node_mix_menu.sh",
		"mixel":          "mixel_menu.sh",
	}
)

func IsReleaseVersion(v string) bool {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || strings.Contains(strings.ToLower(trimmed), "-dev") {
		return false
	}
	return semverRe.MatchString(trimmed)
}

func ValidateTargetVersion(v string) error {
	trimmed := strings.TrimSpace(v)
	if !IsReleaseVersion(trimmed) {
		return fmt.Errorf("invalid target release version %q", v)
	}
	return nil
}

func ValidateSHA256(sum string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(sum))
	if !sha256HexRe.MatchString(clean) {
		return "", errors.New("invalid expected_sha256 format")
	}
	return clean, nil
}

func MapArch(goarch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64", "x86_64":
		return "amd64", nil
	case "arm64", "aarch64":
		return "arm64", nil
	case "arm", "armv7", "armv7l":
		return "armv7", nil
	default:
		return "", fmt.Errorf("unsupported architecture %q", goarch)
	}
}

func BinaryAssetName(binaryName, goarch string) (string, error) {
	bin := strings.TrimSpace(binaryName)
	if !allowedBins[bin] {
		return "", fmt.Errorf("unsupported agent binary %q", binaryName)
	}
	arch, err := MapArch(goarch)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-linux-%s", bin, arch), nil
}

func BuildDownloadURL(baseURL, targetVersion, binaryName, goarch string) (string, error) {
	if err := ValidateTargetVersion(targetVersion); err != nil {
		return "", err
	}
	asset, err := BinaryAssetName(binaryName, goarch)
	if err != nil {
		return "", err
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultReleaseBaseURL
	}
	return fmt.Sprintf("%s/%s/%s", base, strings.TrimSpace(targetVersion), asset), nil
}

func BuildChecksumsURL(baseURL, targetVersion string) (string, error) {
	if err := ValidateTargetVersion(targetVersion); err != nil {
		return "", err
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultReleaseBaseURL
	}
	return fmt.Sprintf("%s/%s/checksums.txt", base, strings.TrimSpace(targetVersion)), nil
}

func ParseChecksums(raw string) map[string]string {
	out := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if sha256HexRe.MatchString(sum) && name != "" {
			out[filepath.Base(name)] = sum
		}
	}
	return out
}

func FetchChecksums(ctx context.Context, client *http.Client, baseURL, targetVersion string) (map[string]string, error) {
	dlURL, err := BuildChecksumsURL(baseURL, targetVersion)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "MixGate-Updater/0.3.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch checksums: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch checksums status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read checksums: %w", err)
	}
	parsed := ParseChecksums(string(body))
	if len(parsed) == 0 {
		return nil, errors.New("checksums.txt contained no valid entries")
	}
	return parsed, nil
}

type UpdateOptions struct {
	BinaryName     string
	TargetVersion  string
	ExpectedSHA256 string
	ExecutablePath string
	MenuScriptPath string
	ReleaseBaseURL string
	GOARCH         string
	HTTPClient     *http.Client
	OnStatus       func(status string, msg string)
}

func ApplyUpdate(ctx context.Context, opts UpdateOptions) error {
	report := func(status, msg string) {
		if opts.OnStatus != nil {
			opts.OnStatus(status, msg)
		}
	}

	if err := ValidateTargetVersion(opts.TargetVersion); err != nil {
		report(StatusFailed, err.Error())
		return err
	}
	expectedSum, err := ValidateSHA256(opts.ExpectedSHA256)
	if err != nil {
		report(StatusFailed, err.Error())
		return err
	}

	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	baseURL := strings.TrimRight(strings.TrimSpace(opts.ReleaseBaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultReleaseBaseURL
	}
	dlURL, err := BuildDownloadURL(baseURL, opts.TargetVersion, opts.BinaryName, goarch)
	if err != nil {
		report(StatusFailed, err.Error())
		return err
	}

	exePath := strings.TrimSpace(opts.ExecutablePath)
	if exePath == "" {
		resolved, exeErr := os.Executable()
		if exeErr != nil {
			report(StatusFailed, "resolve executable: "+exeErr.Error())
			return fmt.Errorf("resolve executable: %w", exeErr)
		}
		if realPath, symErr := filepath.EvalSymlinks(resolved); symErr == nil && realPath != "" {
			resolved = realPath
		}
		exePath = resolved
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 180 * time.Second}
	}

	report(StatusDownloading, fmt.Sprintf("downloading %s %s", opts.BinaryName, opts.TargetVersion))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		report(StatusFailed, err.Error())
		return err
	}
	req.Header.Set("User-Agent", "MixGate-Updater/0.3.0")

	resp, err := client.Do(req)
	if err != nil {
		report(StatusFailed, "download failed: "+err.Error())
		return fmt.Errorf("download binary: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("download binary returned HTTP %d", resp.StatusCode)
		report(StatusFailed, err.Error())
		return err
	}

	exeDir := filepath.Dir(exePath)
	tmpFile, err := os.CreateTemp(exeDir, "."+opts.BinaryName+"-update-*.tmp")
	if err != nil {
		report(StatusFailed, "create temp binary: "+err.Error())
		return fmt.Errorf("create temp binary: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxBinarySizeBytes+1)
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	if closeErr := tmpFile.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		report(StatusFailed, "write binary: "+err.Error())
		return fmt.Errorf("write downloaded binary: %w", err)
	}
	if written == 0 || written > maxBinarySizeBytes {
		err = fmt.Errorf("downloaded binary size invalid (%d bytes)", written)
		report(StatusFailed, err.Error())
		return err
	}

	report(StatusVerifying, "verifying SHA-256 checksum")
	actualSum := hex.EncodeToString(hasher.Sum(nil))
	if actualSum != expectedSum {
		err = fmt.Errorf("sha256 mismatch: expected %s got %s", expectedSum, actualSum)
		report(StatusFailed, err.Error())
		return err
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		report(StatusFailed, "chmod binary: "+err.Error())
		return fmt.Errorf("chmod temp binary: %w", err)
	}

	backupPath := exePath + ".bak"
	if _, statErr := os.Stat(exePath); statErr == nil {
		if copyErr := copyFile(exePath, backupPath, 0o755); copyErr != nil {
			report(StatusFailed, "backup current binary: "+copyErr.Error())
			return fmt.Errorf("backup current binary: %w", copyErr)
		}
	}

	if err := os.Rename(tmpPath, exePath); err != nil {
		report(StatusFailed, "atomic swap failed: "+err.Error())
		return fmt.Errorf("atomic binary swap: %w", err)
	}
	cleanupTmp = false

	if menuPath := strings.TrimSpace(opts.MenuScriptPath); menuPath != "" {
		if st, err := os.Stat(menuPath); err == nil && !st.IsDir() {
			if menuName, ok := menuByBinary[opts.BinaryName]; ok {
				menuURL := fmt.Sprintf("%s/%s/%s", baseURL, strings.TrimSpace(opts.TargetVersion), menuName)
				_ = updateMenuScript(ctx, client, menuURL, menuPath)
			}
		}
	}

	report(StatusRestarting, fmt.Sprintf("updated to %s; restarting agent", opts.TargetVersion))
	return nil
}

func updateMenuScript(ctx context.Context, client *http.Client, menuURL, menuPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, menuURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "MixGate-Updater/0.3.0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("menu script HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMenuSizeBytes))
	if err != nil || len(data) == 0 {
		return errors.New("empty menu script")
	}
	if !strings.HasPrefix(string(data), "#!/") {
		return errors.New("invalid menu script header")
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(menuPath), ".mixgate-menu-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, menuPath)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
