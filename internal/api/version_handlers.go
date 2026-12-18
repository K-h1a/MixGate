package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"mixgate/internal/models"
	"mixgate/internal/nodeagent/xray"
	"mixgate/internal/selfupdate"
	"mixgate/internal/version"
)

const (
	defaultGitHubAPIBaseURL = "https://api.github.com"
	defaultGitHubWebBaseURL = "https://github.com"
	mixgateRepoSlug         = "Mrzinex/MixGate"
	xrayRepoSlug            = "XTLS/Xray-core"
	releaseCacheTTL         = 15 * time.Minute
	maxReleaseBodyBytes     = 4 << 20
)

type ReleaseEntry struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	PublishedAt string `json:"published_at"`
	Prerelease  bool   `json:"prerelease"`
	IsLatest    bool   `json:"is_latest"`
	IsCurrent   bool   `json:"is_current"`
	Direction   string `json:"direction"`
}

type releaseCacheState struct {
	mu           sync.Mutex
	fetchedAt    time.Time
	panelRaw     []ReleaseEntry
	xrayRaw      []ReleaseEntry
	apiBaseURL   string
	webBaseURL   string
	releaseDLURL string
	httpClient   *http.Client
}

func newReleaseCacheState() *releaseCacheState {
	return &releaseCacheState{
		apiBaseURL:   defaultGitHubAPIBaseURL,
		webBaseURL:   defaultGitHubWebBaseURL,
		releaseDLURL: selfupdate.DefaultReleaseBaseURL,
		httpClient:   &http.Client{Timeout: 20 * time.Second},
	}
}

func (s *Server) SetGitHubAPIBaseURL(baseURL string) {
	s.relCache.mu.Lock()
	defer s.relCache.mu.Unlock()
	if strings.TrimSpace(baseURL) == "" {
		s.relCache.apiBaseURL = defaultGitHubAPIBaseURL
	} else {
		s.relCache.apiBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
	s.relCache.fetchedAt = time.Time{}
}

func (s *Server) SetGitHubWebBaseURL(baseURL string) {
	s.relCache.mu.Lock()
	defer s.relCache.mu.Unlock()
	if strings.TrimSpace(baseURL) == "" {
		s.relCache.webBaseURL = defaultGitHubWebBaseURL
	} else {
		s.relCache.webBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
	s.relCache.fetchedAt = time.Time{}
}

func (s *Server) SetReleaseDownloadBaseURL(baseURL string) {
	s.relCache.mu.Lock()
	defer s.relCache.mu.Unlock()
	if strings.TrimSpace(baseURL) == "" {
		s.relCache.releaseDLURL = selfupdate.DefaultReleaseBaseURL
	} else {
		s.relCache.releaseDLURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
}

func parseSemverParts(tag string) [3]int {
	clean := strings.TrimPrefix(strings.TrimSpace(tag), "v")
	if idx := strings.IndexAny(clean, "-+"); idx >= 0 {
		clean = clean[:idx]
	}
	parts := strings.Split(clean, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.Atoi(parts[i])
		out[i] = n
	}
	return out
}

func CompareSemver(candidate, current string) int {
	a := parseSemverParts(candidate)
	b := parseSemverParts(current)
	for i := 0; i < 3; i++ {
		if a[i] > b[i] {
			return 1
		}
		if a[i] < b[i] {
			return -1
		}
	}
	return 0
}

func annotateReleases(raw []ReleaseEntry, currentVer string) []ReleaseEntry {
	out := make([]ReleaseEntry, len(raw))
	curNorm := strings.TrimSpace(currentVer)
	if curNorm != "" && !strings.HasPrefix(curNorm, "v") {
		curNorm = "v" + curNorm
	}
	latestMarked := false
	for i, item := range raw {
		cp := item
		if !latestMarked && !cp.Prerelease {
			cp.IsLatest = true
			latestMarked = true
		}
		tagNorm := strings.TrimSpace(cp.TagName)
		if curNorm != "" && strings.EqualFold(tagNorm, curNorm) {
			cp.IsCurrent = true
			cp.Direction = "current"
		} else if curNorm != "" {
			cmp := CompareSemver(tagNorm, curNorm)
			if cmp > 0 {
				cp.Direction = "upgrade"
			} else if cmp < 0 {
				cp.Direction = "downgrade"
			} else {
				cp.Direction = "current"
			}
		} else {
			cp.Direction = "upgrade"
		}
		out[i] = cp
	}
	return out
}

func (rc *releaseCacheState) fetchGitHubBody(ctx context.Context, endpoint, accept string) ([]byte, int, error) {
	rc.mu.Lock()
	client := rc.httpClient
	rc.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "MixGate/"+version.Version)
	req.Header.Set("Accept", accept)

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReleaseBodyBytes))
	if readErr != nil {
		return nil, resp.StatusCode, readErr
	}
	return body, resp.StatusCode, nil
}

func (rc *releaseCacheState) fetchReleasesJSON(ctx context.Context, apiBase, repoSlug string) ([]ReleaseEntry, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/releases?per_page=20", apiBase, repoSlug)
	body, status, err := rc.fetchGitHubBody(ctx, endpoint, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		if status == http.StatusForbidden || status == http.StatusTooManyRequests {
			return nil, fmt.Errorf("github api rate-limited (HTTP %d) for %s", status, repoSlug)
		}
		return nil, fmt.Errorf("github releases for %s returned HTTP %d", repoSlug, status)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("github releases for %s returned empty body", repoSlug)
	}
	if !json.Valid(trimmed) {
		return nil, fmt.Errorf("github releases for %s returned truncated or invalid JSON", repoSlug)
	}

	var ghItems []struct {
		TagName     string `json:"tag_name"`
		Name        string `json:"name"`
		PublishedAt string `json:"published_at"`
		Draft       bool   `json:"draft"`
		Prerelease  bool   `json:"prerelease"`
	}
	if err := json.Unmarshal(trimmed, &ghItems); err != nil {
		return nil, fmt.Errorf("decode github releases for %s: %w", repoSlug, err)
	}
	entries := make([]ReleaseEntry, 0, len(ghItems))
	for _, it := range ghItems {
		if it.Draft || strings.TrimSpace(it.TagName) == "" {
			continue
		}
		name := strings.TrimSpace(it.Name)
		if name == "" {
			name = it.TagName
		}
		entries = append(entries, ReleaseEntry{
			TagName:     strings.TrimSpace(it.TagName),
			Name:        name,
			PublishedAt: strings.TrimSpace(it.PublishedAt),
			Prerelease:  it.Prerelease,
		})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("no releases found for %s", repoSlug)
	}
	return entries, nil
}

type atomFeed struct {
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	ID      string     `xml:"id"`
	Title   string     `xml:"title"`
	Updated string     `xml:"updated"`
	Links   []atomLink `xml:"link"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
}

func parseReleasesAtom(raw []byte) ([]ReleaseEntry, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty atom feed")
	}
	var feed atomFeed
	if err := xml.Unmarshal(trimmed, &feed); err != nil {
		return nil, fmt.Errorf("parse releases atom feed: %w", err)
	}
	seen := make(map[string]bool)
	out := make([]ReleaseEntry, 0, len(feed.Entries))
	for _, ent := range feed.Entries {
		tag := ""
		for _, lnk := range ent.Links {
			href := strings.TrimSpace(lnk.Href)
			if idx := strings.Index(href, "/releases/tag/"); idx >= 0 {
				tag = strings.TrimSpace(href[idx+len("/releases/tag/"):])
				if q := strings.IndexAny(tag, "?#"); q >= 0 {
					tag = tag[:q]
				}
				break
			}
		}
		if tag == "" && strings.Contains(ent.ID, "/") {
			tag = strings.TrimSpace(path.Base(strings.TrimSpace(ent.ID)))
		}
		if tag == "" {
			tag = strings.TrimSpace(ent.Title)
		}
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		name := strings.TrimSpace(ent.Title)
		if name == "" {
			name = tag
		}
		lowerTag := strings.ToLower(tag)
		prerelease := strings.Contains(lowerTag, "-rc") || strings.Contains(lowerTag, "-beta") || strings.Contains(lowerTag, "-alpha") || strings.Contains(lowerTag, "-pre")
		out = append(out, ReleaseEntry{
			TagName:     tag,
			Name:        name,
			PublishedAt: strings.TrimSpace(ent.Updated),
			Prerelease:  prerelease,
		})
		if len(out) >= 20 {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("atom feed contained no release entries")
	}
	return out, nil
}

func (rc *releaseCacheState) fetchReleasesAtom(ctx context.Context, webBase, repoSlug string) ([]ReleaseEntry, error) {
	endpoint := fmt.Sprintf("%s/%s/releases.atom", webBase, repoSlug)
	body, status, err := rc.fetchGitHubBody(ctx, endpoint, "application/atom+xml, application/xml, text/xml")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("github atom feed for %s returned HTTP %d", repoSlug, status)
	}
	return parseReleasesAtom(body)
}

func (rc *releaseCacheState) fetchTagsJSON(ctx context.Context, apiBase, repoSlug string) ([]ReleaseEntry, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/tags?per_page=20", apiBase, repoSlug)
	body, status, err := rc.fetchGitHubBody(ctx, endpoint, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("github tags for %s returned HTTP %d", repoSlug, status)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return nil, fmt.Errorf("github tags for %s returned empty or invalid JSON", repoSlug)
	}
	var tags []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(trimmed, &tags); err != nil {
		return nil, err
	}
	entries := make([]ReleaseEntry, 0, len(tags))
	for _, tg := range tags {
		tag := strings.TrimSpace(tg.Name)
		if tag == "" {
			continue
		}
		lowerTag := strings.ToLower(tag)
		prerelease := strings.Contains(lowerTag, "-rc") || strings.Contains(lowerTag, "-beta") || strings.Contains(lowerTag, "-alpha")
		entries = append(entries, ReleaseEntry{
			TagName:    tag,
			Name:       tag,
			Prerelease: prerelease,
		})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("no tags found for %s", repoSlug)
	}
	return entries, nil
}

func (rc *releaseCacheState) fetchRepoReleases(ctx context.Context, repoSlug string, staleCache []ReleaseEntry) ([]ReleaseEntry, error) {
	rc.mu.Lock()
	apiBase := rc.apiBaseURL
	webBase := rc.webBaseURL
	rc.mu.Unlock()

	if entries, err := rc.fetchReleasesJSON(ctx, apiBase, repoSlug); err == nil {
		return entries, nil
	} else {
		primaryErr := err
		if atomEntries, atomErr := rc.fetchReleasesAtom(ctx, webBase, repoSlug); atomErr == nil {
			return atomEntries, nil
		}
		if tagEntries, tagErr := rc.fetchTagsJSON(ctx, apiBase, repoSlug); tagErr == nil {
			return tagEntries, nil
		}
		if len(staleCache) > 0 {
			return staleCache, nil
		}
		return nil, primaryErr
	}
}

func (s *Server) detectActiveXrayVersion(ctx context.Context) string {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return ""
	}
	for _, n := range nodes {
		if n.NodeRole != models.NodeRoleMixel && n.Status == "online" && strings.TrimSpace(n.EngineStatus.XrayVersion) != "" {
			return strings.TrimSpace(n.EngineStatus.XrayVersion)
		}
	}
	for _, n := range nodes {
		if n.NodeRole != models.NodeRoleMixel && strings.TrimSpace(n.EngineStatus.XrayVersion) != "" {
			return strings.TrimSpace(n.EngineStatus.XrayVersion)
		}
	}
	return ""
}

func (s *Server) handleGetSystemReleases(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	forceRefresh := strings.EqualFold(r.URL.Query().Get("refresh"), "true") || r.URL.Query().Get("refresh") == "1"

	s.relCache.mu.Lock()
	cachedValid := !forceRefresh && !s.relCache.fetchedAt.IsZero() && time.Since(s.relCache.fetchedAt) < releaseCacheTTL && (len(s.relCache.panelRaw) > 0 || len(s.relCache.xrayRaw) > 0)
	panelRaw := s.relCache.panelRaw
	xrayRaw := s.relCache.xrayRaw
	s.relCache.mu.Unlock()

	var panelErrStr, xrayErrStr string
	if !cachedValid {
		pList, pErr := s.relCache.fetchRepoReleases(ctx, mixgateRepoSlug, panelRaw)
		if pErr != nil {
			panelErrStr = pErr.Error()
		} else {
			panelRaw = pList
		}
		xList, xErr := s.relCache.fetchRepoReleases(ctx, xrayRepoSlug, xrayRaw)
		if xErr != nil {
			xrayErrStr = xErr.Error()
		} else {
			xrayRaw = xList
		}
		if pErr == nil || xErr == nil {
			s.relCache.mu.Lock()
			if pErr == nil {
				s.relCache.panelRaw = panelRaw
			}
			if xErr == nil {
				s.relCache.xrayRaw = xrayRaw
			}
			s.relCache.fetchedAt = time.Now()
			s.relCache.mu.Unlock()
		}
	}

	curXray := s.detectActiveXrayVersion(ctx)
	panelAnnotated := annotateReleases(panelRaw, version.Version)
	xrayAnnotated := annotateReleases(xrayRaw, curXray)
	combinedErr := ""
	if panelErrStr != "" && xrayErrStr != "" {
		combinedErr = panelErrStr + "; " + xrayErrStr
	} else if panelErrStr != "" {
		combinedErr = panelErrStr
	} else if xrayErrStr != "" {
		combinedErr = xrayErrStr
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"current_panel_version": version.Version,
		"current_xray_version":  curXray,
		"panel":                 panelAnnotated,
		"xray":                  xrayAnnotated,
		"panel_releases":        panelAnnotated,
		"xray_releases":         xrayAnnotated,
		"panel_error":           panelErrStr,
		"xray_error":            xrayErrStr,
		"error":                 combinedErr,
		"github_repo":           "https://github.com/" + mixgateRepoSlug,
		"xray_repo":             "https://github.com/" + xrayRepoSlug,
	})
}

func (s *Server) handleChangePanelVersion(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid version request payload")
		return
	}
	targetVer := strings.TrimSpace(req.Version)
	if err := selfupdate.ValidateTargetVersion(targetVer); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.relCache.mu.Lock()
	dlBase := s.relCache.releaseDLURL
	s.relCache.mu.Unlock()

	streamClient := selfupdate.NewStreamingHTTPClient(nil)

	assetName, err := selfupdate.BinaryAssetName("mixgate-master", runtime.GOARCH)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	sums, err := selfupdate.FetchChecksums(r.Context(), streamClient, dlBase, targetVer)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("failed to fetch checksums for %s: %v", targetVer, err))
		return
	}
	expectedSHA, ok := sums[assetName]
	if !ok || expectedSHA == "" {
		writeError(w, http.StatusNotFound, fmt.Sprintf("release %s does not include asset %s", targetVer, assetName))
		return
	}

	direction := "upgrade"
	if CompareSemver(targetVer, version.Version) < 0 {
		direction = "downgrade"
	} else if CompareSemver(targetVer, version.Version) == 0 {
		direction = "reinstall"
	}

	if err := selfupdate.ApplyUpdate(r.Context(), selfupdate.UpdateOptions{
		BinaryName:     "mixgate-master",
		TargetVersion:  targetVer,
		ExpectedSHA256: expectedSHA,
		MenuScriptPath: "/usr/local/bin/mix",
		ReleaseBaseURL: dlBase,
		HTTPClient:     streamClient,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "panel version switch failed: "+err.Error())
		return
	}

	var syncedAgents []int64
	if s.hub != nil {
		s.hub.SetMasterVersion(targetVer)
		syncedAgents, _, _ = s.hub.TriggerUpdateAll(r.Context())
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "restarting",
		"direction":      direction,
		"target_version": targetVer,
		"synced_agents":  syncedAgents,
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	if s.restartFn != nil {
		go func() {
			time.Sleep(350 * time.Millisecond)
			s.restartFn()
		}()
	}
}

func (s *Server) handleSetNodeXrayVersion(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		Version string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid xray version payload")
		return
	}
	cleanVer, err := xray.ValidateXrayVersion(req.Version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.hub.SetNodeXrayVersion(r.Context(), id, cleanVer); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "dispatched",
		"node_id":        id,
		"target_version": cleanVer,
	})
}

func (s *Server) handleSetAllNodesXrayVersion(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable")
		return
	}
	var req struct {
		Version string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid xray version payload")
		return
	}
	cleanVer, err := xray.ValidateXrayVersion(req.Version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	triggered, skipped, errs := s.hub.SetAllNodesXrayVersion(r.Context(), cleanVer)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "dispatched",
		"target_version": cleanVer,
		"triggered":      triggered,
		"skipped":        skipped,
		"errors":         errs,
	})
}
