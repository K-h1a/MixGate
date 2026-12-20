package agenthub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"mixgate/internal/pki"
	"mixgate/internal/selfupdate"
	"mixgate/internal/version"
)

const (
	DefaultArtifactCacheDir = "/var/lib/mixgate/artifact-cache"
	DefaultGOSTVersion      = "3.2.6"
	DefaultRatholeVersion   = "0.5.0"
)

var artifactVersionRe = regexp.MustCompile(`^(latest|v?[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?)$`)

type CachedArtifactInfo struct {
	Key       string    `json:"key"`
	Filename  string    `json:"filename"`
	SizeBytes int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ArtifactCache struct {
	mu               sync.Mutex
	cacheDir         string
	httpClient       *http.Client
	upstreamBases    map[string]string
	inFlight         map[string]*sync.Mutex
	streamTimeout    time.Duration
	stallTimeout     time.Duration
	retryBaseDelay   time.Duration
	githubAPIBaseURL string
}

func NewArtifactCache(cacheDir string) *ArtifactCache {
	dir := strings.TrimSpace(cacheDir)
	if dir == "" {
		dir = DefaultArtifactCacheDir
	}
	return &ArtifactCache{
		cacheDir:         dir,
		httpClient:       selfupdate.NewStreamingHTTPClient(nil),
		upstreamBases:    make(map[string]string),
		inFlight:         make(map[string]*sync.Mutex),
		streamTimeout:    10 * time.Minute,
		stallTimeout:     selfupdate.DefaultStallTimeout,
		retryBaseDelay:   selfupdate.DefaultRetryBaseDelay,
		githubAPIBaseURL: "https://api.github.com",
	}
}

func (c *ArtifactCache) SetCacheDir(dir string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.TrimSpace(dir) != "" {
		c.cacheDir = strings.TrimSpace(dir)
	}
}

func (c *ArtifactCache) CacheDir() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cacheDir
}

func (c *ArtifactCache) SetUpstreamBaseURL(kind, baseURL string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := strings.ToLower(strings.TrimSpace(kind))
	if strings.TrimSpace(baseURL) == "" {
		delete(c.upstreamBases, k)
		return
	}
	c.upstreamBases[k] = strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

func (c *ArtifactCache) SetHTTPClient(client *http.Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if client != nil {
		c.httpClient = client
	}
}

func (c *ArtifactCache) SetGitHubAPIBaseURL(baseURL string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.TrimSpace(baseURL) != "" {
		c.githubAPIBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
}

func (c *ArtifactCache) SetTimeouts(streamTimeout, stallTimeout, retryBaseDelay time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if streamTimeout > 0 {
		c.streamTimeout = streamTimeout
	}
	if stallTimeout > 0 {
		c.stallTimeout = stallTimeout
	}
	if retryBaseDelay > 0 {
		c.retryBaseDelay = retryBaseDelay
	}
}

func (c *ArtifactCache) keyMutex(key string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.inFlight[key]
	if !ok {
		m = &sync.Mutex{}
		c.inFlight[key] = m
	}
	return m
}

func normalizeArtifactKind(rawKind, binaryQuery string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(rawKind))
	switch k {
	case "mixgate":
		q := strings.ToLower(strings.TrimSpace(binaryQuery))
		switch q {
		case "node_mix":
			return "node_mix", nil
		case "mixel":
			return "mixel", nil
		case "", "mixgate-master":
			return "mixgate-master", nil
		default:
			return "", fmt.Errorf("unsupported mixgate binary %q", binaryQuery)
		}
	case "mixgate-master", "node_mix", "mixel", "backhaul", "rathole", "gost", "xray":
		return k, nil
	default:
		return "", fmt.Errorf("unsupported artifact kind %q", rawKind)
	}
}

func normalizeArtifactVersion(kind, rawVer string) (string, error) {
	v := strings.TrimSpace(rawVer)
	if v == "" {
		v = "latest"
	}
	if !artifactVersionRe.MatchString(v) {
		return "", fmt.Errorf("invalid artifact version %q", rawVer)
	}
	switch kind {
	case "mixgate-master", "node_mix", "mixel":
		if strings.EqualFold(v, "latest") {
			return "", errors.New("mixgate artifacts require an explicit semver tag")
		}
		if err := selfupdate.ValidateTargetVersion(v); err != nil {
			return "", err
		}
		return v, nil
	default:
		if strings.EqualFold(v, "latest") {
			return "latest", nil
		}
		if !strings.HasPrefix(v, "v") {
			return "v" + v, nil
		}
		return v, nil
	}
}

type resolvedArtifactSpec struct {
	kind           string
	version        string
	arch           string
	assetName      string
	downloadURL    string
	checksumsURL   string
	cacheFileName  string
	contentType    string
}

func (c *ArtifactCache) resolveSpec(ctx context.Context, kind, ver, arch, hubReleaseBase string) (*resolvedArtifactSpec, error) {
	mappedArch, err := selfupdate.MapArch(arch)
	if err != nil {
		return nil, err
	}
	cleanVer, err := normalizeArtifactVersion(kind, ver)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	customBase := c.upstreamBases[kind]
	if customBase == "" && (kind == "mixgate-master" || kind == "node_mix" || kind == "mixel") {
		customBase = c.upstreamBases["mixgate"]
	}
	client := c.httpClient
	apiBase := c.githubAPIBaseURL
	c.mu.Unlock()

	spec := &resolvedArtifactSpec{
		kind:        kind,
		version:     cleanVer,
		arch:        mappedArch,
		contentType: "application/octet-stream",
	}

	switch kind {
	case "mixgate-master", "node_mix", "mixel":
		asset, err := selfupdate.BinaryAssetName(kind, mappedArch)
		if err != nil {
			return nil, err
		}
		base := customBase
		if base == "" {
			base = strings.TrimRight(strings.TrimSpace(hubReleaseBase), "/")
		}
		if base == "" {
			base = selfupdate.DefaultReleaseBaseURL
		}
		spec.assetName = asset
		spec.downloadURL = fmt.Sprintf("%s/%s/%s", base, cleanVer, asset)
		spec.checksumsURL = fmt.Sprintf("%s/%s/checksums.txt", base, cleanVer)
		spec.cacheFileName = fmt.Sprintf("%s__%s__%s__%s", kind, cleanVer, mappedArch, asset)
		return spec, nil

	case "backhaul":
		asset := fmt.Sprintf("backhaul_linux_%s.tar.gz", mappedArch)
		spec.assetName = asset
		spec.contentType = "application/gzip"
		spec.cacheFileName = fmt.Sprintf("backhaul__%s__%s__%s", cleanVer, mappedArch, asset)
		if customBase != "" {
			spec.downloadURL = fmt.Sprintf("%s/%s/%s", customBase, cleanVer, asset)
		} else {
			if resolvedURL, resolvedName, rErr := fetchGitHubReleaseAsset(ctx, client, apiBase, "Musixal/Backhaul", cleanVer, "backhaul", mappedArch); rErr == nil && resolvedURL != "" {
				spec.downloadURL = resolvedURL
				if resolvedName != "" {
					spec.assetName = resolvedName
					spec.cacheFileName = fmt.Sprintf("backhaul__%s__%s__%s", cleanVer, mappedArch, resolvedName)
				}
				return spec, nil
			}
			if cleanVer == "latest" {
				spec.downloadURL = "https://github.com/Musixal/Backhaul/releases/latest/download/" + asset
			} else {
				spec.downloadURL = fmt.Sprintf("https://github.com/Musixal/Backhaul/releases/download/%s/%s", cleanVer, asset)
			}
		}
		return spec, nil

	case "rathole":
		var asset string
		switch mappedArch {
		case "amd64":
			asset = "rathole-x86_64-unknown-linux-gnu.zip"
		case "arm64":
			asset = "rathole-aarch64-unknown-linux-musl.zip"
		case "armv7":
			asset = "rathole-armv7-unknown-linux-musleabihf.zip"
		}
		spec.assetName = asset
		spec.contentType = "application/zip"
		spec.cacheFileName = fmt.Sprintf("rathole__%s__%s__%s", cleanVer, mappedArch, asset)
		if customBase != "" {
			spec.downloadURL = fmt.Sprintf("%s/%s/%s", customBase, cleanVer, asset)
		} else {
			if resolvedURL, resolvedName, rErr := fetchGitHubReleaseAsset(ctx, client, apiBase, "rathole-org/rathole", cleanVer, "rathole", mappedArch); rErr == nil && resolvedURL != "" {
				spec.downloadURL = resolvedURL
				if resolvedName != "" {
					spec.assetName = resolvedName
					spec.cacheFileName = fmt.Sprintf("rathole__%s__%s__%s", cleanVer, mappedArch, resolvedName)
				}
				return spec, nil
			}
			tag := cleanVer
			if tag == "latest" {
				tag = "v" + DefaultRatholeVersion
			}
			spec.downloadURL = fmt.Sprintf("https://github.com/rathole-org/rathole/releases/download/%s/%s", tag, asset)
		}
		return spec, nil

	case "gost":
		if customBase == "" {
			if resolvedURL, resolvedName, rErr := fetchGitHubReleaseAsset(ctx, client, apiBase, "go-gost/gost", cleanVer, "gost", mappedArch); rErr == nil && resolvedURL != "" {
				spec.assetName = resolvedName
				spec.downloadURL = resolvedURL
				spec.contentType = "application/gzip"
				spec.cacheFileName = fmt.Sprintf("gost__%s__%s__%s", cleanVer, mappedArch, resolvedName)
				return spec, nil
			}
		}
		gostTag := cleanVer
		if gostTag == "latest" {
			if customBase == "" {
				if resolved, rErr := fetchLatestGitHubTag(ctx, client, apiBase, "go-gost/gost"); rErr == nil && resolved != "" {
					gostTag = resolved
				}
			}
			if gostTag == "latest" || gostTag == "" {
				gostTag = "v" + DefaultGOSTVersion
			}
		}
		if !strings.HasPrefix(gostTag, "v") {
			gostTag = "v" + gostTag
		}
		cleanNum := strings.TrimPrefix(gostTag, "v")
		asset := fmt.Sprintf("gost_%s_linux_%s.tar.gz", cleanNum, mappedArch)
		spec.version = gostTag
		spec.assetName = asset
		spec.contentType = "application/gzip"
		spec.cacheFileName = fmt.Sprintf("gost__%s__%s__%s", gostTag, mappedArch, asset)
		if customBase != "" {
			spec.downloadURL = fmt.Sprintf("%s/%s/%s", customBase, gostTag, asset)
		} else {
			spec.downloadURL = fmt.Sprintf("https://github.com/go-gost/gost/releases/download/%s/%s", gostTag, asset)
		}
		return spec, nil

	case "xray":
		var asset string
		switch mappedArch {
		case "amd64":
			asset = "Xray-linux-64.zip"
		case "arm64":
			asset = "Xray-linux-arm64-v8a.zip"
		case "armv7":
			asset = "Xray-linux-arm32-v7a.zip"
		}
		spec.assetName = asset
		spec.contentType = "application/zip"
		spec.cacheFileName = fmt.Sprintf("xray__%s__%s__%s", cleanVer, mappedArch, asset)
		if customBase != "" {
			spec.downloadURL = fmt.Sprintf("%s/%s/%s", customBase, cleanVer, asset)
		} else if cleanVer == "latest" {
			spec.downloadURL = "https://github.com/XTLS/Xray-core/releases/latest/download/" + asset
		} else {
			spec.downloadURL = fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/%s/%s", cleanVer, asset)
		}
		return spec, nil

	default:
		return nil, fmt.Errorf("unsupported artifact kind %q", kind)
	}
}

func fetchGitHubReleaseAsset(ctx context.Context, client *http.Client, apiBase, repo, targetVer, engine, mappedArch string) (string, string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	endpoint := strings.TrimRight(apiBase, "/") + "/repos/" + repo + "/releases/latest"
	if v := strings.TrimSpace(targetVer); v != "" && !strings.EqualFold(v, "latest") {
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		endpoint = strings.TrimRight(apiBase, "/") + "/repos/" + repo + "/releases/tags/" + v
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
		return "", "", fmt.Errorf("github api status %d for %s", resp.StatusCode, endpoint)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || len(raw) == 0 {
		return "", "", errors.New("empty response")
	}
	var payload struct {
		Assets []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", "", err
	}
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
	bestURL, bestName, bestScore := "", "", -1
	for _, a := range payload.Assets {
		name := strings.ToLower(strings.TrimSpace(a.Name))
		dl := strings.TrimSpace(a.BrowserDownloadURL)
		if name == "" || dl == "" || !strings.Contains(name, "linux") {
			continue
		}
		if strings.Contains(name, "windows") || strings.Contains(name, "darwin") || strings.Contains(name, "freebsd") ||
			strings.HasSuffix(name, ".sha256") || strings.HasSuffix(name, ".sig") || strings.HasSuffix(name, ".asc") ||
			strings.HasSuffix(name, ".deb") || strings.HasSuffix(name, ".rpm") || strings.Contains(name, "android") {
			continue
		}
		if !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tgz") && !strings.HasSuffix(name, ".zip") {
			continue
		}
		matched := false
		for _, tok := range archTokens {
			if strings.Contains(name, tok) {
				matched = true
				break
			}
		}
		if !matched {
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
		} else if strings.Contains(name, "musl") {
			score += 2
		}
		if score > bestScore {
			bestScore = score
			bestURL = dl
			bestName = a.Name
		}
	}
	if bestURL == "" {
		return "", "", fmt.Errorf("no matching release asset for %s/%s", engine, mappedArch)
	}
	return bestURL, bestName, nil
}

func fetchLatestGitHubTag(ctx context.Context, client *http.Client, apiBase, repo string) (string, error) {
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
		return "", errors.New("empty response")
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", err
	}
	return strings.TrimSpace(payload.TagName), nil
}

func readCachedFileSHA(filePath string) (string, bool) {
	st, err := os.Stat(filePath)
	if err != nil || st.IsDir() || st.Size() == 0 {
		return "", false
	}
	sidecarBytes, err := os.ReadFile(filePath + ".sha256")
	if err == nil {
		if clean, vErr := selfupdate.ValidateSHA256(string(sidecarBytes)); vErr == nil {
			return clean, true
		}
	}
	f, err := os.Open(filePath)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false
	}
	sum := hex.EncodeToString(h.Sum(nil))
	_ = os.WriteFile(filePath+".sha256", []byte(sum+"\n"), 0o644)
	return sum, true
}

func (c *ArtifactCache) EnsureCached(ctx context.Context, kind, ver, arch, hubReleaseBase string) (filePath string, shaHex string, cacheHit bool, contentType string, err error) {
	spec, err := c.resolveSpec(ctx, kind, ver, arch, hubReleaseBase)
	if err != nil {
		return "", "", false, "", err
	}

	c.mu.Lock()
	dir := c.cacheDir
	client := c.httpClient
	streamTimeout := c.streamTimeout
	stallTimeout := c.stallTimeout
	retryDelay := c.retryBaseDelay
	c.mu.Unlock()

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", false, "", fmt.Errorf("create artifact cache dir: %w", err)
	}

	targetPath := filepath.Join(dir, spec.cacheFileName)
	if sum, ok := readCachedFileSHA(targetPath); ok {
		if spec.version != "latest" {
			return targetPath, sum, true, spec.contentType, nil
		}
		if st, sErr := os.Stat(targetPath); sErr == nil && time.Since(st.ModTime()) < 6*time.Hour {
			return targetPath, sum, true, spec.contentType, nil
		}
	}

	km := c.keyMutex(spec.cacheFileName)
	km.Lock()
	defer km.Unlock()

	if sum, ok := readCachedFileSHA(targetPath); ok {
		if spec.version != "latest" {
			return targetPath, sum, true, spec.contentType, nil
		}
		if st, sErr := os.Stat(targetPath); sErr == nil && time.Since(st.ModTime()) < 6*time.Hour {
			return targetPath, sum, true, spec.contentType, nil
		}
	}

	var expectedSHA string
	if spec.checksumsURL != "" {
		baseURL := strings.TrimSuffix(spec.checksumsURL, "/"+spec.version+"/checksums.txt")
		sums, cErr := selfupdate.FetchChecksums(ctx, client, baseURL, spec.version)
		if cErr != nil {
			return "", "", false, "", fmt.Errorf("fetch checksums for %s %s: %w", spec.kind, spec.version, cErr)
		}
		sum, ok := sums[spec.assetName]
		if !ok || sum == "" {
			return "", "", false, "", fmt.Errorf("checksum missing for %s in %s", spec.assetName, spec.version)
		}
		expectedSHA = sum
	}

	dlRes, err := selfupdate.DownloadToTempFileWithRetry(ctx, selfupdate.DownloadOptions{
		URL:            spec.downloadURL,
		Client:         client,
		DestDir:        dir,
		TempPattern:    "." + spec.kind + "-cache-*.tmp",
		MaxBytes:       256 << 20,
		ExpectedSHA256: expectedSHA,
		UserAgent:      "MixGate/" + version.Version,
		StreamTimeout:  streamTimeout,
		StallTimeout:   stallTimeout,
		MaxRetries:     selfupdate.DefaultRetryAttempts,
		RetryBaseDelay: retryDelay,
	})
	if err != nil {
		if sum, ok := readCachedFileSHA(targetPath); ok {
			return targetPath, sum, true, spec.contentType, nil
		}
		return "", "", false, "", fmt.Errorf("upstream %s failed: %w", spec.downloadURL, err)
	}

	if err := os.Chmod(dlRes.TempPath, 0o644); err != nil {
		_ = os.Remove(dlRes.TempPath)
		return "", "", false, "", err
	}
	if err := os.Rename(dlRes.TempPath, targetPath); err != nil {
		_ = os.Remove(dlRes.TempPath)
		return "", "", false, "", fmt.Errorf("commit artifact cache file: %w", err)
	}
	tmpSHA := targetPath + ".sha256.tmp"
	if err := os.WriteFile(tmpSHA, []byte(dlRes.SHA256Hex+"\n"), 0o644); err == nil {
		_ = os.Rename(tmpSHA, targetPath+".sha256")
	}

	return targetPath, dlRes.SHA256Hex, false, spec.contentType, nil
}

func (c *ArtifactCache) ListCached() ([]CachedArtifactInfo, int64, error) {
	c.mu.Lock()
	dir := c.cacheDir
	c.mu.Unlock()

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []CachedArtifactInfo{}, 0, nil
		}
		return nil, 0, err
	}
	out := make([]CachedArtifactInfo, 0, len(entries))
	var totalBytes int64
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".sha256") || strings.HasSuffix(name, ".tmp") {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		fullPath := filepath.Join(dir, name)
		shaBytes, _ := os.ReadFile(fullPath + ".sha256")
		out = append(out, CachedArtifactInfo{
			Key:       name,
			Filename:  name,
			SizeBytes: info.Size(),
			SHA256:    strings.TrimSpace(string(shaBytes)),
			UpdatedAt: info.ModTime().UTC(),
		})
		totalBytes += info.Size()
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out, totalBytes, nil
}

func (c *ArtifactCache) Clear() (int, error) {
	c.mu.Lock()
	dir := c.cacheDir
	c.mu.Unlock()

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	removed := 0
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		p := filepath.Join(dir, ent.Name())
		if err := os.Remove(p); err == nil && !strings.HasSuffix(ent.Name(), ".sha256") && !strings.HasSuffix(ent.Name(), ".tmp") {
			removed++
		}
	}
	return removed, nil
}

func (h *Hub) ArtifactCache() *ArtifactCache {
	return h.artifactCache
}

func (h *Hub) SetArtifactCacheDir(dir string) {
	if h.artifactCache != nil {
		h.artifactCache.SetCacheDir(dir)
	}
}

func (h *Hub) handleAgentArtifact(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	clientCert := r.TLS.PeerCertificates[0]
	nodeUUID := clientCert.Subject.CommonName
	fingerprint := pki.CertFingerprint(clientCert)

	node, err := h.store.GetNodeByUUID(r.Context(), nodeUUID)
	if err != nil {
		http.Error(w, "unknown or revoked node", http.StatusForbidden)
		return
	}
	if node.CertFingerprint != fingerprint {
		http.Error(w, "certificate fingerprint mismatch", http.StatusForbidden)
		return
	}

	rawKind := r.PathValue("kind")
	rawVer := r.PathValue("version")
	rawArch := r.PathValue("arch")

	kind, err := normalizeArtifactKind(rawKind, r.URL.Query().Get("binary"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	h.updateMu.Lock()
	relBase := h.releaseBaseURL
	h.updateMu.Unlock()

	filePath, shaHex, hit, contentType, err := h.artifactCache.EnsureCached(r.Context(), kind, rawVer, rawArch, relBase)
	if err != nil {
		log.Printf("artifact relay 502 kind=%s version=%s arch=%s node=%s err=%v", kind, rawVer, rawArch, nodeUUID, err)
		http.Error(w, "artifact fetch failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	f, err := os.Open(filePath)
	if err != nil {
		http.Error(w, "open cached artifact failed", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		http.Error(w, "stat cached artifact failed", http.StatusInternalServerError)
		return
	}

	if hit {
		w.Header().Set("X-Artifact-Cache", "HIT")
	} else {
		w.Header().Set("X-Artifact-Cache", "MISS")
	}
	if shaHex != "" {
		w.Header().Set("X-Artifact-SHA256", shaHex)
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, filepath.Base(filePath), st.ModTime(), f)
}
