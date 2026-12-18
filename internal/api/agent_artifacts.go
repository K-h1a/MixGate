package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"mixgate/internal/agenthub"
)

func resolveArtifactCacheDir(dataDir string) string {
	if envDir := strings.TrimSpace(os.Getenv("MIXGATE_ARTIFACT_CACHE_DIR")); envDir != "" {
		return envDir
	}
	if err := os.MkdirAll(agenthub.DefaultArtifactCacheDir, 0o755); err == nil {
		return agenthub.DefaultArtifactCacheDir
	}
	if strings.TrimSpace(dataDir) != "" {
		return filepath.Join(strings.TrimSpace(dataDir), "artifact-cache")
	}
	return filepath.Join(os.TempDir(), "mixgate-artifact-cache")
}

func (s *Server) configureArtifactCache(hub *agenthub.Hub) {
	if hub == nil {
		return
	}
	dataDir := ""
	if s.cfg != nil {
		dataDir = s.cfg.DataDir
	}
	hub.SetArtifactCacheDir(resolveArtifactCacheDir(dataDir))
}

func (s *Server) handleListArtifactCache(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil || s.hub.ArtifactCache() == nil {
		writeError(w, http.StatusServiceUnavailable, "artifact relay cache unavailable")
		return
	}
	items, totalBytes, err := s.hub.ArtifactCache().ListCached()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to inspect artifact cache: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cache_dir":   s.hub.ArtifactCache().CacheDir(),
		"total_bytes": totalBytes,
		"count":       len(items),
		"artifacts":   items,
	})
}

func (s *Server) handleClearArtifactCache(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil || s.hub.ArtifactCache() == nil {
		writeError(w, http.StatusServiceUnavailable, "artifact relay cache unavailable")
		return
	}
	removed, err := s.hub.ArtifactCache().Clear()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to clear artifact cache: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "cleared",
		"removed": removed,
	})
}
