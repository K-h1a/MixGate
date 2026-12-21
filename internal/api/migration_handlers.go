package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/integrations/threexui"
	"mixgate/internal/middleware"
	"mixgate/internal/migration"
	"mixgate/internal/models"
)

type migrationPreviewEntry struct {
	result    *migration.ParseResult
	createdAt time.Time
}

type migrationPreviewCache struct {
	mu      sync.Mutex
	entries map[string]migrationPreviewEntry
}

func newMigrationPreviewCache() *migrationPreviewCache {
	return &migrationPreviewCache{
		entries: make(map[string]migrationPreviewEntry),
	}
}

func (c *migrationPreviewCache) Put(res *migration.ParseResult) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, v := range c.entries {
		if now.Sub(v.createdAt) > 15*time.Minute {
			delete(c.entries, k)
		}
	}
	id, err := crypto.RandomTokenHex(16)
	if err != nil {
		id = fmt.Sprintf("mig-%d", now.UnixNano())
	}
	c.entries[id] = migrationPreviewEntry{result: res, createdAt: now}
	return id
}

func (c *migrationPreviewCache) Get(id string) (*migration.ParseResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[id]
	if !ok {
		return nil, false
	}
	if time.Since(entry.createdAt) > 15*time.Minute {
		delete(c.entries, id)
		return nil, false
	}
	return entry.result, true
}

func (c *migrationPreviewCache) Delete(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, id)
}

type migrationLivePreviewReq struct {
	SourcePanel string `json:"source_panel"`
	SourceMode  string `json:"source_mode"`
	NodePanelID int64  `json:"node_panel_id"`
	BaseURL     string `json:"base_url"`
	BasePath    string `json:"base_path"`
	AuthMode    string `json:"auth_mode"`
	Token       string `json:"token"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	TOTPSecret  string `json:"totp_secret"`
	InsecureTLS bool   `json:"insecure_tls"`
	RawContent  string `json:"raw_content"`
}

func (s *Server) handleMigrationPreview(w http.ResponseWriter, r *http.Request) {
	const maxUpload = 128 << 20
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)

	ctx := r.Context()
	ct := strings.ToLower(r.Header.Get("Content-Type"))

	var parsed *migration.ParseResult
	var err error

	if strings.HasPrefix(ct, "multipart/form-data") {
		if parseErr := r.ParseMultipartForm(32 << 20); parseErr != nil {
			if isMaxBytesError(parseErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "migration upload exceeds maximum size of 128 MB")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid multipart migration upload")
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		sourcePanel := strings.ToLower(strings.TrimSpace(r.FormValue("source_panel")))
		file, header, fErr := r.FormFile("file")
		if fErr != nil {
			writeError(w, http.StatusBadRequest, "migration file upload is required")
			return
		}
		defer file.Close()
		data, rErr := io.ReadAll(io.LimitReader(file, maxUpload+1))
		if rErr != nil {
			if isMaxBytesError(rErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "migration upload exceeds maximum size of 128 MB")
				return
			}
			writeError(w, http.StatusBadRequest, "failed to read uploaded migration file")
			return
		}
		if len(data) == 0 {
			writeError(w, http.StatusBadRequest, "uploaded migration file is empty")
			return
		}
		if len(data) > maxUpload {
			writeError(w, http.StatusRequestEntityTooLarge, "migration upload exceeds maximum size of 128 MB")
			return
		}
		safeFilename := filepath.Base(strings.TrimSpace(header.Filename))
		parsed, err = parseUploadedMigrationBytes(ctx, sourcePanel, safeFilename, data)
	} else {
		var req migrationLivePreviewReq
		if decErr := decodeJSON(r, &req); decErr != nil {
			writeDecodeError(w, decErr, "invalid migration preview payload")
			return
		}
		sourcePanel := strings.ToLower(strings.TrimSpace(req.SourcePanel))
		if strings.TrimSpace(req.RawContent) != "" {
			parsed, err = parseUploadedMigrationBytes(ctx, sourcePanel, "paste.json", []byte(req.RawContent))
		} else {
			parsed, err = s.fetchLiveMigration(ctx, sourcePanel, req)
		}
	}

	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existingConflicts := 0
	conflictNames := make([]string, 0)
	for _, mc := range parsed.Clients {
		if _, gErr := s.store.GetClientByName(ctx, mc.Username, 0); gErr == nil {
			existingConflicts++
			if len(conflictNames) < 20 {
				conflictNames = append(conflictNames, mc.Username)
			}
		}
	}

	previewID := s.migCache.Put(parsed)
	sampleClients := parsed.Clients
	if len(sampleClients) > 25 {
		sampleClients = sampleClients[:25]
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"preview_id":         previewID,
		"source_panel":       parsed.SourcePanel,
		"stats":              parsed.Stats,
		"inbounds":           parsed.Inbounds,
		"sample_clients":     sampleClients,
		"existing_conflicts": existingConflicts,
		"conflict_names":     conflictNames,
		"warnings":           parsed.Warnings,
	})
}

func parseUploadedMigrationBytes(ctx context.Context, sourcePanel, filename string, data []byte) (*migration.ParseResult, error) {
	isSQLite := len(data) >= 16 && bytes.HasPrefix(data, []byte("SQLite format 3\x00"))
	switch sourcePanel {
	case migration.Source3xUI:
		if !isSQLite {
			return nil, errors.New("3x-ui file import expects a valid x-ui.db SQLite database")
		}
		tmpPath, cleanup, err := writeTempMigrationFile(data, "xui-*.db")
		if err != nil {
			return nil, err
		}
		defer cleanup()
		return migration.Parse3xUISQLite(ctx, tmpPath)

	case migration.SourceMarzban, migration.SourcePasarGuard:
		if isSQLite {
			tmpPath, cleanup, err := writeTempMigrationFile(data, sourcePanel+"-*.db")
			if err != nil {
				return nil, err
			}
			defer cleanup()
			return migration.ParseMarzbanSQLite(ctx, tmpPath, sourcePanel)
		}
		return migration.ParseMarzbanJSON(data, sourcePanel)

	case migration.SourceHiddify:
		return migration.ParseHiddifyJSON(data)

	case migration.SourceGeneric, "":
		if isSQLite {
			tmpPath, cleanup, err := writeTempMigrationFile(data, "auto-*.db")
			if err != nil {
				return nil, err
			}
			defer cleanup()
			if res, err := migration.Parse3xUISQLite(ctx, tmpPath); err == nil {
				return res, nil
			}
			return migration.ParseMarzbanSQLite(ctx, tmpPath, migration.SourceMarzban)
		}
		if strings.HasSuffix(strings.ToLower(filename), ".json") {
			if bytes.Contains(data, []byte(`"usage_limit_GB"`)) {
				return migration.ParseHiddifyJSON(data)
			}
		}
		return migration.ParseGenericJSONOrCSV(data)

	default:
		return nil, fmt.Errorf("unsupported source_panel %q", sourcePanel)
	}
}

func (s *Server) fetchLiveMigration(ctx context.Context, sourcePanel string, req migrationLivePreviewReq) (*migration.ParseResult, error) {
	switch sourcePanel {
	case migration.Source3xUI:
		var client *threexui.Client
		var err error
		if req.NodePanelID > 0 {
			panel, pErr := s.store.GetNodePanelByID(ctx, req.NodePanelID)
			if pErr != nil {
				return nil, errors.New("selected remote 3x-ui panel not found")
			}
			if panel.PanelType != models.PanelType3xUI {
				return nil, errors.New("selected remote panel is not a 3x-ui panel")
			}
			creds, cErr := s.store.DecryptPanelCredentials(panel.CredentialsEnc)
			if cErr != nil {
				return nil, errors.New("failed to decrypt remote 3x-ui credentials")
			}
			client, err = s.new3xUIClient(panel, creds)
		} else {
			if strings.TrimSpace(req.BaseURL) == "" {
				return nil, errors.New("base_url or node_panel_id is required for live 3x-ui import")
			}
			authMode := strings.TrimSpace(req.AuthMode)
			if authMode == "" {
				if strings.TrimSpace(req.Token) != "" {
					authMode = models.PanelAuthBearer
				} else {
					authMode = models.PanelAuthCookie
				}
			}
			tlsMode := models.TLSModeVerify
			panel := &models.NodePanel{
				BaseURL:       strings.TrimSpace(req.BaseURL),
				BasePath:      strings.TrimSpace(req.BasePath),
				AuthMode:      authMode,
				TLSMode:       tlsMode,
				APIGeneration: models.APIGenAuto,
			}
			creds := models.NodePanelCredentials{
				Token:      strings.TrimSpace(req.Token),
				Username:   strings.TrimSpace(req.Username),
				Password:   req.Password,
				TOTPSecret: strings.TrimSpace(req.TOTPSecret),
			}
			client, err = s.new3xUIClient(panel, creds)
		}
		if err != nil {
			return nil, fmt.Errorf("init 3x-ui client: %w", err)
		}
		inbs, err := client.ListInbounds(ctx)
		if err != nil {
			return nil, fmt.Errorf("fetch 3x-ui inbounds: %w", err)
		}
		return migration.Parse3xUILiveInbounds(inbs), nil

	case migration.SourceMarzban, migration.SourcePasarGuard:
		return migration.FetchMarzbanLiveAPI(ctx, req.BaseURL, req.Username, req.Password, req.InsecureTLS, sourcePanel)

	default:
		return nil, fmt.Errorf("live API import is not supported for source %q", sourcePanel)
	}
}

func writeTempMigrationFile(data []byte, pattern string) (string, func(), error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", func() {}, fmt.Errorf("create temp migration file: %w", err)
	}
	path := f.Name()
	cleanup := func() { _ = os.Remove(path) }
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return "", func() {}, fmt.Errorf("write temp migration file: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return path, cleanup, nil
}

type migrationExecuteRequest struct {
	PreviewID        string            `json:"preview_id"`
	TargetNodeIDs    flexibleInt64List `json:"target_node_ids"`
	ImportMode       string            `json:"import_mode"`
	TargetInboundIDs flexibleInt64List `json:"target_inbound_ids"`
	ConflictPolicy   string            `json:"conflict_policy"`
	GroupID          *int64            `json:"group_id"`
	CreateGroupName  string            `json:"create_group_name"`
}

func (s *Server) handleMigrationExecute(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req migrationExecuteRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid migration execute payload")
		return
	}
	req.PreviewID = strings.TrimSpace(req.PreviewID)
	parsed, found := s.migCache.Get(req.PreviewID)
	if !found || parsed == nil {
		writeError(w, http.StatusBadRequest, "migration preview expired or not found; please run preview again")
		return
	}

	report, err := migration.Execute(r.Context(), s.store, parsed, migration.ExecuteOptions{
		AdminID:          admin.ID,
		TargetNodeIDs:    []int64(req.TargetNodeIDs),
		ImportMode:       req.ImportMode,
		TargetInboundIDs: []int64(req.TargetInboundIDs),
		ConflictPolicy:   req.ConflictPolicy,
		GroupID:          req.GroupID,
		CreateGroupName:  req.CreateGroupName,
	}, s.generateConfigForInbound)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.migCache.Delete(req.PreviewID)
	nodeSet := make(map[int64]bool, len(report.AffectedNodeIDs))
	for _, nid := range report.AffectedNodeIDs {
		nodeSet[nid] = true
	}
	s.syncNodeSet(r.Context(), nodeSet)

	adminID := admin.ID
	_ = s.store.InsertAuditLog(r.Context(), &adminID, "migration.execute", "migration", parsed.SourcePanel, r.RemoteAddr, map[string]any{
		"source_panel":        parsed.SourcePanel,
		"inbounds_created":    report.InboundsCreated,
		"clients_imported":    report.ClientsImported,
		"clients_merged":      report.ClientsMerged,
		"clients_overwritten": report.ClientsOverwritten,
		"clients_skipped":     report.ClientsSkipped,
		"errors_count":        len(report.Errors),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"report": report,
	})
}

func parseInt64FormVal(v string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	return n
}
