package selfupdate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

const (
	DefaultReleaseBaseURL = "https://github.com/Mrzinex/MixGate/releases/download"

	StatusIdle        = "idle"
	StatusDownloading = "downloading"
	StatusVerifying   = "verifying"
	StatusRestarting  = "restarting"
	StatusFailed      = "failed"

	DefaultStreamTimeout   = 10 * time.Minute
	DefaultStallTimeout    = 45 * time.Second
	DefaultRetryAttempts   = 3
	DefaultRetryBaseDelay  = 2 * time.Second
	DefaultDialTimeout     = 20 * time.Second
	DefaultHeaderTimeout   = 30 * time.Second
	maxBinarySizeBytes     = 256 << 20
	maxMenuSizeBytes       = 2 << 20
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

func NewStreamingHTTPClient(tlsCfg *tls.Config) *http.Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   DefaultDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: DefaultHeaderTimeout,
		ExpectContinueTimeout: 2 * time.Second,
	}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg.Clone()
	}
	return &http.Client{
		Transport: tr,
		Timeout:   0,
	}
}

type stallDetectReader struct {
	rc       io.ReadCloser
	timeout  time.Duration
	stalled  atomic.Bool
	cancelFn context.CancelFunc
}

func (s *stallDetectReader) Read(p []byte) (int, error) {
	if s.timeout <= 0 {
		return s.rc.Read(p)
	}
	timer := time.AfterFunc(s.timeout, func() {
		s.stalled.Store(true)
		if s.cancelFn != nil {
			s.cancelFn()
		}
		_ = s.rc.Close()
	})
	n, err := s.rc.Read(p)
	timer.Stop()
	if s.stalled.Load() {
		return n, fmt.Errorf("download stalled with no data for %s", s.timeout)
	}
	return n, err
}

type DownloadOptions struct {
	URL            string
	Client         *http.Client
	DestDir        string
	TempPattern    string
	MaxBytes       int64
	ExpectedSHA256 string
	UserAgent      string
	StreamTimeout  time.Duration
	StallTimeout   time.Duration
	MaxRetries     int
	RetryBaseDelay time.Duration
	CheckResponse  func(*http.Response) error
}

type DownloadResult struct {
	TempPath  string
	Written   int64
	SHA256Hex string
	Headers   http.Header
}

func DownloadToTempFileWithRetry(ctx context.Context, opts DownloadOptions) (*DownloadResult, error) {
	if strings.TrimSpace(opts.URL) == "" {
		return nil, errors.New("download url is required")
	}
	client := opts.Client
	if client == nil {
		client = NewStreamingHTTPClient(nil)
	}
	streamTimeout := opts.StreamTimeout
	if streamTimeout <= 0 {
		streamTimeout = DefaultStreamTimeout
	}
	stallTimeout := opts.StallTimeout
	if stallTimeout <= 0 {
		stallTimeout = DefaultStallTimeout
	}
	maxRetries := opts.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultRetryAttempts
	}
	retryBase := opts.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = DefaultRetryBaseDelay
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = maxBinarySizeBytes
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = "MixGate-Updater/0.4.1"
	}
	tempPattern := strings.TrimSpace(opts.TempPattern)
	if tempPattern == "" {
		tempPattern = ".mixgate-dl-*.tmp"
	}

	var expectedSHA string
	if strings.TrimSpace(opts.ExpectedSHA256) != "" {
		var err error
		expectedSHA, err = ValidateSHA256(opts.ExpectedSHA256)
		if err != nil {
			return nil, err
		}
	}

	var lastErr error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		res, retryable, err := downloadAttempt(ctx, client, opts.URL, opts.DestDir, tempPattern, maxBytes, expectedSHA, ua, streamTimeout, stallTimeout, opts.CheckResponse)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !retryable || attempt == maxRetries {
			break
		}

		backoff := retryBase * time.Duration(1<<(attempt-1))
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, lastErr
}

func downloadAttempt(
	parent context.Context,
	client *http.Client,
	dlURL string,
	destDir string,
	tempPattern string,
	maxBytes int64,
	expectedSHA string,
	userAgent string,
	streamTimeout time.Duration,
	stallTimeout time.Duration,
	checkResp func(*http.Response) error,
) (*DownloadResult, bool, error) {
	reqCtx, cancel := context.WithTimeout(parent, streamTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, dlURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("download request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode >= 500
		return nil, retryable, fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}
	if checkResp != nil {
		if err := checkResp(resp); err != nil {
			return nil, false, err
		}
	}

	tmpFile, err := os.CreateTemp(destDir, tempPattern)
	if err != nil {
		return nil, false, fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	reader := &stallDetectReader{
		rc:       resp.Body,
		timeout:  stallTimeout,
		cancelFn: cancel,
	}
	hasher := sha256.New()
	limited := io.LimitReader(reader, maxBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return nil, true, fmt.Errorf("stream download body: %w", copyErr)
	}
	if closeErr != nil {
		return nil, false, fmt.Errorf("close temp file: %w", closeErr)
	}
	if written == 0 || written > maxBytes {
		return nil, true, fmt.Errorf("downloaded payload size invalid (%d bytes)", written)
	}
	if resp.ContentLength > 0 && written != resp.ContentLength {
		return nil, true, fmt.Errorf("incomplete download: got %d of %d bytes", written, resp.ContentLength)
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && actualSHA != expectedSHA {
		return nil, false, fmt.Errorf("sha256 mismatch: expected %s got %s", expectedSHA, actualSHA)
	}

	cleanup = false
	return &DownloadResult{
		TempPath:  tmpPath,
		Written:   written,
		SHA256Hex: actualSHA,
		Headers:   resp.Header.Clone(),
	}, false, nil
}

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
		client = NewStreamingHTTPClient(nil)
	}
	var lastErr error
	for attempt := 1; attempt <= DefaultRetryAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		reqCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, dlURL, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		req.Header.Set("User-Agent", "MixGate-Updater/0.4.1")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = fmt.Errorf("fetch checksums: %w", err)
			if attempt < DefaultRetryAttempts {
				time.Sleep(time.Duration(attempt) * time.Second)
			}
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("fetch checksums status %d", resp.StatusCode)
			if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
				if attempt < DefaultRetryAttempts {
					time.Sleep(time.Duration(attempt) * time.Second)
				}
				continue
			}
			return nil, lastErr
		}
		if readErr != nil {
			lastErr = fmt.Errorf("read checksums: %w", readErr)
			if attempt < DefaultRetryAttempts {
				time.Sleep(time.Duration(attempt) * time.Second)
			}
			continue
		}
		parsed := ParseChecksums(string(body))
		if len(parsed) == 0 {
			return nil, errors.New("checksums.txt contained no valid entries")
		}
		return parsed, nil
	}
	return nil, lastErr
}

type UpdateOptions struct {
	BinaryName        string
	TargetVersion     string
	ExpectedSHA256    string
	ExecutablePath    string
	MenuScriptPath    string
	ReleaseBaseURL    string
	MasterArtifactURL string
	MasterHTTPClient  *http.Client
	GOARCH            string
	HTTPClient        *http.Client
	StreamTimeout     time.Duration
	StallTimeout      time.Duration
	RetryBaseDelay    time.Duration
	OnStatus          func(status string, msg string)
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
	directURL, err := BuildDownloadURL(baseURL, opts.TargetVersion, opts.BinaryName, goarch)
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
		client = NewStreamingHTTPClient(nil)
	}

	exeDir := filepath.Dir(exePath)
	report(StatusDownloading, fmt.Sprintf("downloading %s %s", opts.BinaryName, opts.TargetVersion))

	var dlRes *DownloadResult
	var masterErr error
	masterURL := strings.TrimSpace(opts.MasterArtifactURL)
	if masterURL != "" {
		masterClient := opts.MasterHTTPClient
		if masterClient == nil {
			masterClient = client
		}
		dlRes, masterErr = DownloadToTempFileWithRetry(ctx, DownloadOptions{
			URL:            masterURL,
			Client:         masterClient,
			DestDir:        exeDir,
			TempPattern:    "." + opts.BinaryName + "-update-*.tmp",
			MaxBytes:       maxBinarySizeBytes,
			ExpectedSHA256: expectedSum,
			UserAgent:      "MixGate-Updater/0.4.1",
			StreamTimeout:  opts.StreamTimeout,
			StallTimeout:   opts.StallTimeout,
			MaxRetries:     DefaultRetryAttempts,
			RetryBaseDelay: opts.RetryBaseDelay,
		})
	}

	if dlRes == nil {
		var directErr error
		dlRes, directErr = DownloadToTempFileWithRetry(ctx, DownloadOptions{
			URL:            directURL,
			Client:         client,
			DestDir:        exeDir,
			TempPattern:    "." + opts.BinaryName + "-update-*.tmp",
			MaxBytes:       maxBinarySizeBytes,
			ExpectedSHA256: expectedSum,
			UserAgent:      "MixGate-Updater/0.4.1",
			StreamTimeout:  opts.StreamTimeout,
			StallTimeout:   opts.StallTimeout,
			MaxRetries:     DefaultRetryAttempts,
			RetryBaseDelay: opts.RetryBaseDelay,
		})
		if directErr != nil {
			if masterErr != nil {
				combined := fmt.Errorf("master relay failed (%v); direct download failed: %w", masterErr, directErr)
				report(StatusFailed, "download failed: "+combined.Error())
				return combined
			}
			report(StatusFailed, "download failed: "+directErr.Error())
			return fmt.Errorf("download binary: %w", directErr)
		}
	}

	tmpPath := dlRes.TempPath
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	report(StatusVerifying, "verifying SHA-256 checksum")
	if dlRes.SHA256Hex != expectedSum {
		err = fmt.Errorf("sha256 mismatch: expected %s got %s", expectedSum, dlRes.SHA256Hex)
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
				if sums, cErr := FetchChecksums(ctx, client, baseURL, opts.TargetVersion); cErr == nil {
					if menuSHA := strings.TrimSpace(sums[menuName]); menuSHA != "" {
						menuURL := fmt.Sprintf("%s/%s/%s", baseURL, strings.TrimSpace(opts.TargetVersion), menuName)
						_ = UpdateMenuScriptVerified(ctx, client, menuURL, menuPath, menuSHA)
					}
				}
			}
		}
	}

	report(StatusRestarting, fmt.Sprintf("updated to %s; restarting agent", opts.TargetVersion))
	return nil
}

func UpdateMenuScriptVerified(ctx context.Context, client *http.Client, menuURL, menuPath, expectedSHA256 string) error {
	cleanExpected, err := ValidateSHA256(expectedSHA256)
	if err != nil {
		return fmt.Errorf("menu script checksum required: %w", err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, menuURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "MixGate-Updater/0.6.0")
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
	sum := sha256.Sum256(data)
	actualHex := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(cleanExpected)) != 1 {
		return fmt.Errorf("menu script sha256 mismatch: expected %s got %s", cleanExpected, actualHex)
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
