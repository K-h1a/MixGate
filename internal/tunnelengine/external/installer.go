package external

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"mixgate/internal/models"
	"mixgate/internal/selfupdate"
	"mixgate/internal/version"
)

const (
	DefaultEnginesDir     = "/usr/local/lib/mixgate/engines"
	DefaultGOSTVersion    = "3.2.6"
	DefaultRatholeVersion = "0.5.0"
)

var (
	versionTokenRe = regexp.MustCompile(`(?i)v?([0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.]+)?)`)
	trustedHosts   = map[string]bool{
		"github.com":                           true,
		"api.github.com":                       true,
		"objects.githubusercontent.com":        true,
		"release-assets.githubusercontent.com": true,
	}
)

type InstallOptions struct {
	EnginesDir        string
	HTTPClient        *http.Client
	MasterArtifactURL string
	MasterHTTPClient  *http.Client
	GOARCH            string
	AllowTestBaseURL  string
	GitHubAPIBaseURL  string
	StreamTimeout     time.Duration
	StallTimeout      time.Duration
	RetryBaseDelay    time.Duration
	Force             bool
}

func ResolveEnginesDir(preferred string) string {
	if strings.TrimSpace(preferred) != "" {
		return strings.TrimSpace(preferred)
	}
	return DefaultEnginesDir
}

func EngineBinaryPath(enginesDir, engine string) string {
	dir := ResolveEnginesDir(enginesDir)
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "backhaul":
		return filepath.Join(dir, "backhaul")
	case "rathole":
		return filepath.Join(dir, "rathole")
	case "gost":
		return filepath.Join(dir, "gost")
	default:
		return ""
	}
}

func EngineArchiveType(engine string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "backhaul", "gost":
		return "tar.gz", nil
	case "rathole":
		return "zip", nil
	default:
		return "", fmt.Errorf("unsupported external tunnel engine: %s", engine)
	}
}

func ValidateTrustedURL(rawURL string, allowTestBase string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid download url: %w", err)
	}
	if allowTestBase != "" && strings.HasPrefix(rawURL, allowTestBase) {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("untrusted url scheme %q (must be https)", u.Scheme)
	}
	if !trustedHosts[strings.ToLower(u.Hostname())] {
		return fmt.Errorf("untrusted download host %q", u.Hostname())
	}
	return nil
}

func BackhaulAssetName(goarch string) (string, error) {
	arch, err := selfupdate.MapArch(goarch)
	if err != nil {
		return "", fmt.Errorf("unsupported architecture for backhaul: %s", goarch)
	}
	return fmt.Sprintf("backhaul_linux_%s.tar.gz", arch), nil
}

func RatholeAssetName(goarch string) (string, error) {
	arch, err := selfupdate.MapArch(goarch)
	if err != nil {
		return "", fmt.Errorf("unsupported architecture for rathole: %s", goarch)
	}
	switch arch {
	case "amd64":
		return "rathole-x86_64-unknown-linux-gnu.zip", nil
	case "arm64":
		return "rathole-aarch64-unknown-linux-musl.zip", nil
	case "armv7":
		return "rathole-armv7-unknown-linux-musleabihf.zip", nil
	default:
		return "", fmt.Errorf("unsupported architecture for rathole: %s", goarch)
	}
}

func GOSTAssetName(ver, goarch string) (string, error) {
	cleanVer := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if cleanVer == "" || strings.EqualFold(cleanVer, "latest") {
		cleanVer = DefaultGOSTVersion
	}
	archTag, err := selfupdate.MapArch(goarch)
	if err != nil {
		return "", fmt.Errorf("unsupported architecture for gost: %s", goarch)
	}
	return fmt.Sprintf("gost_%s_linux_%s.tar.gz", cleanVer, archTag), nil
}

func BuildEngineDownloadURL(ctx context.Context, engine, targetVer, goarch string, opts *InstallOptions) (string, string, error) {
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	eng := strings.ToLower(strings.TrimSpace(engine))
	baseTest := ""
	apiBase := "https://api.github.com"
	var client *http.Client
	if opts != nil {
		baseTest = strings.TrimRight(strings.TrimSpace(opts.AllowTestBaseURL), "/")
		if strings.TrimSpace(opts.GitHubAPIBaseURL) != "" {
			apiBase = strings.TrimRight(strings.TrimSpace(opts.GitHubAPIBaseURL), "/")
		}
		client = opts.HTTPClient
	}
	if client == nil {
		client = selfupdate.NewStreamingHTTPClient(nil)
	}
	mappedArch, archErr := selfupdate.MapArch(goarch)
	if archErr != nil {
		return "", "", fmt.Errorf("unsupported architecture for %s: %s", eng, goarch)
	}

	switch eng {
	case "backhaul":
		asset, err := BackhaulAssetName(goarch)
		if err != nil {
			return "", "", err
		}
		if baseTest != "" {
			return baseTest + "/" + asset, "tar.gz", nil
		}
		if resolvedURL, resolvedArchType, rErr := ResolveGitHubReleaseAsset(ctx, client, apiBase, "Musixal/Backhaul", targetVer, "backhaul", mappedArch); rErr == nil && resolvedURL != "" {
			return resolvedURL, resolvedArchType, nil
		}
		if targetVer != "" && !strings.EqualFold(targetVer, "latest") {
			tag := ensureVPrefix(targetVer)
			return fmt.Sprintf("https://github.com/Musixal/Backhaul/releases/download/%s/%s", tag, asset), "tar.gz", nil
		}
		return "https://github.com/Musixal/Backhaul/releases/latest/download/" + asset, "tar.gz", nil

	case "rathole":
		asset, err := RatholeAssetName(goarch)
		if err != nil {
			return "", "", err
		}
		if baseTest != "" {
			return baseTest + "/" + asset, "zip", nil
		}
		if resolvedURL, resolvedArchType, rErr := ResolveGitHubReleaseAsset(ctx, client, apiBase, "rathole-org/rathole", targetVer, "rathole", mappedArch); rErr == nil && resolvedURL != "" {
			return resolvedURL, resolvedArchType, nil
		}
		tag := ensureVPrefix(targetVer)
		if tag == "" || strings.EqualFold(targetVer, "latest") {
			tag = "v" + DefaultRatholeVersion
		}
		return fmt.Sprintf("https://github.com/rathole-org/rathole/releases/download/%s/%s", tag, asset), "zip", nil

	case "gost":
		if baseTest == "" {
			if resolvedURL, resolvedArchType, rErr := ResolveGitHubReleaseAsset(ctx, client, apiBase, "go-gost/gost", targetVer, "gost", mappedArch); rErr == nil && resolvedURL != "" {
				return resolvedURL, resolvedArchType, nil
			}
		}
		ver := strings.TrimSpace(targetVer)
		if ver == "" || strings.EqualFold(ver, "latest") {
			if baseTest == "" {
				if resolved, rErr := resolveLatestGitHubTag(ctx, client, apiBase, "go-gost/gost"); rErr == nil && resolved != "" {
					ver = resolved
				}
			}
			if ver == "" || strings.EqualFold(ver, "latest") {
				ver = "v" + DefaultGOSTVersion
			}
		}
		tag := ensureVPrefix(ver)
		asset, err := GOSTAssetName(tag, goarch)
		if err != nil {
			return "", "", err
		}
		if baseTest != "" {
			return baseTest + "/" + asset, "tar.gz", nil
		}
		return fmt.Sprintf("https://github.com/go-gost/gost/releases/download/%s/%s", tag, asset), "tar.gz", nil

	default:
		return "", "", fmt.Errorf("unsupported external tunnel engine: %s", engine)
	}
}

type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

func ResolveGitHubReleaseAsset(ctx context.Context, client *http.Client, apiBase, repo, targetVer, engine, mappedArch string) (string, string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	endpoint := strings.TrimRight(apiBase, "/") + "/repos/" + repo + "/releases/latest"
	if v := strings.TrimSpace(targetVer); v != "" && !strings.EqualFold(v, "latest") {
		endpoint = strings.TrimRight(apiBase, "/") + "/repos/" + repo + "/releases/tags/" + ensureVPrefix(v)
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "MixGate/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("github api status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || len(raw) == 0 {
		return "", "", errors.New("empty github release response")
	}
	var payload struct {
		TagName string               `json:"tag_name"`
		Assets  []githubReleaseAsset `json:"assets"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", "", err
	}
	return MatchReleaseAsset(payload.Assets, engine, mappedArch)
}

func MatchReleaseAsset(assets []githubReleaseAsset, engine, mappedArch string) (string, string, error) {
	var archTokens []string
	switch mappedArch {
	case "amd64":
		archTokens = []string{"amd64", "x86_64"}
	case "arm64":
		archTokens = []string{"arm64", "aarch64"}
	case "armv7":
		archTokens = []string{"armv7", "arm32"}
	default:
		return "", "", fmt.Errorf("unsupported arch %s", mappedArch)
	}

	bestURL := ""
	bestType := ""
	bestScore := -1

	for _, a := range assets {
		name := strings.ToLower(strings.TrimSpace(a.Name))
		dlURL := strings.TrimSpace(a.BrowserDownloadURL)
		if name == "" || dlURL == "" {
			continue
		}
		if !strings.Contains(name, "linux") {
			continue
		}
		if strings.Contains(name, "windows") || strings.Contains(name, "darwin") || strings.Contains(name, "freebsd") ||
			strings.HasSuffix(name, ".sha256") || strings.HasSuffix(name, ".sig") || strings.HasSuffix(name, ".asc") ||
			strings.HasSuffix(name, ".deb") || strings.HasSuffix(name, ".rpm") || strings.Contains(name, "android") {
			continue
		}

		archType := ""
		if strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz") {
			archType = "tar.gz"
		} else if strings.HasSuffix(name, ".zip") {
			archType = "zip"
		} else {
			continue
		}

		matchedArch := false
		for _, tok := range archTokens {
			if strings.Contains(name, tok) {
				matchedArch = true
				break
			}
		}
		if !matchedArch {
			continue
		}

		score := 10
		if strings.Contains(name, strings.ToLower(engine)) {
			score += 5
		}
		if engine == "rathole" {
			if mappedArch == "amd64" && strings.Contains(name, "gnu") {
				score += 4
			} else if strings.Contains(name, "musl") {
				score += 3
			}
		} else {
			if strings.Contains(name, "musl") {
				score += 2
			}
		}
		if score > bestScore {
			bestScore = score
			bestURL = dlURL
			bestType = archType
		}
	}
	if bestURL == "" {
		return "", "", fmt.Errorf("no matching linux %s release asset found for %s", mappedArch, engine)
	}
	return bestURL, bestType, nil
}

func resolveLatestGitHubTag(ctx context.Context, client *http.Client, apiBase, repo string) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, strings.TrimRight(apiBase, "/")+"/repos/"+repo+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "MixGate/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github api status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil || len(raw) == 0 {
		return "", errors.New("empty github response")
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", err
	}
	return strings.TrimSpace(payload.TagName), nil
}

func ensureVPrefix(v string) string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "v") {
		return "v" + trimmed
	}
	return trimmed
}

func DetectInstalledEngines(enginesDir string) map[string]models.TunnelEngineInfo {
	out := map[string]models.TunnelEngineInfo{
		"native": {
			Installed: true,
			Version:   version.Version,
			Path:      "built-in",
		},
	}
	for _, eng := range []string{"backhaul", "rathole", "gost"} {
		p := EngineBinaryPath(enginesDir, eng)
		info := models.TunnelEngineInfo{
			Installed: false,
			Path:      p,
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			info.Installed = true
			info.Version = detectBinaryVersion(p, eng)
		}
		out[eng] = info
	}
	return out
}

func detectBinaryVersion(binPath, engine string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var args []string
	switch engine {
	case "backhaul":
		args = []string{"-v"}
	case "rathole":
		args = []string{"--version"}
	case "gost":
		args = []string{"-V"}
	default:
		args = []string{"--version"}
	}
	out, err := exec.CommandContext(ctx, binPath, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return "installed"
	}
	if m := versionTokenRe.FindStringSubmatch(string(out)); len(m) >= 2 {
		return "v" + m[1]
	}
	return "installed"
}

func EnsureEngineBinary(ctx context.Context, enginesDir, engine string, opts *InstallOptions) (string, error) {
	eng := strings.ToLower(strings.TrimSpace(engine))
	if eng == "" || eng == "native" {
		return "", nil
	}
	targetPath := EngineBinaryPath(enginesDir, eng)
	if targetPath == "" {
		return "", fmt.Errorf("unknown tunnel engine %q", engine)
	}
	force := opts != nil && opts.Force
	if !force {
		if st, err := os.Stat(targetPath); err == nil && !st.IsDir() {
			return targetPath, nil
		}
	}
	info, err := InstallEngine(ctx, enginesDir, eng, "latest", opts)
	if err != nil {
		return "", err
	}
	return info.Path, nil
}

func InstallEngine(ctx context.Context, enginesDir, engine, targetVer string, opts *InstallOptions) (models.TunnelEngineInfo, error) {
	eng := strings.ToLower(strings.TrimSpace(engine))
	if eng == "native" {
		return models.TunnelEngineInfo{Installed: true, Version: version.Version, Path: "built-in"}, nil
	}
	dir := ResolveEnginesDir(enginesDir)
	targetPath := EngineBinaryPath(dir, eng)
	if targetPath == "" {
		return models.TunnelEngineInfo{}, fmt.Errorf("unsupported engine %q", engine)
	}
	archiveType, err := EngineArchiveType(eng)
	if err != nil {
		return models.TunnelEngineInfo{Path: targetPath, Error: err.Error()}, err
	}

	goarch := runtime.GOARCH
	allowTest := ""
	masterURL := ""
	var client *http.Client
	var masterClient *http.Client
	var streamTimeout, stallTimeout, retryDelay time.Duration
	if opts != nil {
		if opts.GOARCH != "" {
			goarch = opts.GOARCH
		}
		allowTest = strings.TrimRight(strings.TrimSpace(opts.AllowTestBaseURL), "/")
		masterURL = strings.TrimSpace(opts.MasterArtifactURL)
		client = opts.HTTPClient
		masterClient = opts.MasterHTTPClient
		streamTimeout = opts.StreamTimeout
		stallTimeout = opts.StallTimeout
		retryDelay = opts.RetryBaseDelay
	}
	if client == nil {
		client = selfupdate.NewStreamingHTTPClient(nil)
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return ValidateTrustedURL(req.URL.String(), allowTest)
		}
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
			TempPattern:    "mixgate-eng-*." + archiveType,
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
		dlURL, resolvedType, urlErr := BuildEngineDownloadURL(ctx, eng, targetVer, goarch, opts)
		if urlErr != nil {
			return models.TunnelEngineInfo{Path: targetPath, Error: urlErr.Error()}, urlErr
		}
		archiveType = resolvedType
		if err := ValidateTrustedURL(dlURL, allowTest); err != nil {
			return models.TunnelEngineInfo{Path: targetPath, Error: err.Error()}, err
		}
		var directErr error
		dlRes, directErr = selfupdate.DownloadToTempFileWithRetry(ctx, selfupdate.DownloadOptions{
			URL:            dlURL,
			Client:         client,
			TempPattern:    "mixgate-eng-*." + archiveType,
			MaxBytes:       128 << 20,
			UserAgent:      "MixGate/" + version.Version,
			StreamTimeout:  streamTimeout,
			StallTimeout:   stallTimeout,
			MaxRetries:     selfupdate.DefaultRetryAttempts,
			RetryBaseDelay: retryDelay,
		})
		if directErr != nil {
			if masterErr != nil {
				combined := fmt.Errorf("download %s: master relay failed (%v); direct failed: %w", eng, masterErr, directErr)
				return models.TunnelEngineInfo{Path: targetPath, Error: combined.Error()}, combined
			}
			wrapped := fmt.Errorf("download %s: %w", eng, directErr)
			return models.TunnelEngineInfo{Path: targetPath, Error: wrapped.Error()}, wrapped
		}
	}

	tmpArchivePath := dlRes.TempPath
	defer os.Remove(tmpArchivePath)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return models.TunnelEngineInfo{Path: targetPath, Error: err.Error()}, err
	}

	switch archiveType {
	case "tar.gz":
		err = extractBinaryFromTarGz(tmpArchivePath, eng, targetPath)
	case "zip":
		err = extractBinaryFromZip(tmpArchivePath, eng, targetPath)
	default:
		err = fmt.Errorf("unsupported archive type: %s", archiveType)
	}
	if err != nil {
		return models.TunnelEngineInfo{Path: targetPath, Error: err.Error()}, err
	}

	ver := detectBinaryVersion(targetPath, eng)
	return models.TunnelEngineInfo{
		Installed: true,
		Version:   ver,
		Path:      targetPath,
	}, nil
}

func extractBinaryFromTarGz(archivePath, binaryName, dstPath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		if base == binaryName || base == binaryName+".exe" {
			return writeAtomicExecutable(tr, dstPath)
		}
	}
	return fmt.Errorf("binary %q not found inside tar.gz archive", binaryName)
}

func extractBinaryFromZip(archivePath, binaryName, dstPath string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(f.Name)
		if base == binaryName || base == binaryName+".exe" {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			wErr := writeAtomicExecutable(rc, dstPath)
			_ = rc.Close()
			return wErr
		}
	}
	return fmt.Errorf("binary %q not found inside zip archive", binaryName)
}

func writeAtomicExecutable(r io.Reader, dstPath string) error {
	tmpPath := dstPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(r, 128<<20)); err != nil {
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
