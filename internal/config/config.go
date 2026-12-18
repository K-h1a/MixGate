package config

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const Version = "0.3.0"

const DefaultConfigEnvPath = "/etc/mixgate/config.env"

type Config struct {
	DataDir       string
	DBType        string
	DBDSN         string
	DBPath        string
	ConfigEnvPath string
	MasterKeyPath string
	MasterKeyHex  string
	JWTSecret     string
	PanelHost     string
	PanelPort     int
	SubHost       string
	SubPort       int
	ControlHost   string
	ControlPort   int
	PanelDomain   string
	SubDomain     string
	PublicIP      string
	SecureCookies bool
	TLSMode       string
}

type PersistedDBConfig struct {
	DBType string `json:"db_type"`
	DBDSN  string `json:"db_dsn"`
}

func Load() (*Config, error) {
	configEnvPath := getEnv("MIXGATE_CONFIG_ENV", DefaultConfigEnvPath)
	fileEnv := readEnvFile(configEnvPath)

	dataDir := getEnvWithFallback("MIXGATE_DATA_DIR", fileEnv, "./data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	panelPort, err := getPortEnv("MIXGATE_PANEL_PORT", 2053)
	if err != nil {
		return nil, err
	}

	subPort, err := getPortEnv("MIXGATE_SUB_PORT", 2096)
	if err != nil {
		return nil, err
	}

	if panelPort == subPort {
		subPort, err = RandomAvailablePort(panelPort)
		if err != nil {
			return nil, err
		}
	}

	controlPort, err := getPortEnv("MIXGATE_CONTROL_PORT", 2083)
	if err != nil {
		return nil, err
	}

	dbPath := getEnvWithFallback("MIXGATE_DB_PATH", fileEnv, filepath.Join(dataDir, "mixgate.db"))
	dbType := firstNonEmpty(
		os.Getenv("DB_TYPE"),
		os.Getenv("MIXGATE_DB_TYPE"),
		fileEnv["DB_TYPE"],
		fileEnv["MIXGATE_DB_TYPE"],
	)
	dbDSN := firstNonEmpty(
		os.Getenv("DB_DSN"),
		os.Getenv("MIXGATE_DB_DSN"),
		fileEnv["DB_DSN"],
		fileEnv["MIXGATE_DB_DSN"],
	)
	if dbType == "" {
		if persisted, pErr := ReadPersistedDBConfig(dataDir); pErr == nil && persisted.DBType != "" {
			dbType = persisted.DBType
			if dbDSN == "" {
				dbDSN = persisted.DBDSN
			}
		}
	}
	dbType = NormalizeDBType(dbType)
	if dbType == "sqlite" && dbDSN == "" {
		dbDSN = dbPath
	}
	if dbType == "sqlite" && dbDSN != "" && dbPath == filepath.Join(dataDir, "mixgate.db") {
		dbPath = dbDSN
	}

	cfg := &Config{
		DataDir:       dataDir,
		DBType:        dbType,
		DBDSN:         dbDSN,
		DBPath:        dbPath,
		ConfigEnvPath: configEnvPath,
		MasterKeyPath: getEnvWithFallback("MIXGATE_KEY_PATH", fileEnv, filepath.Join(dataDir, "master.key")),
		MasterKeyHex:  strings.TrimSpace(os.Getenv("MIXGATE_MASTER_KEY")),
		JWTSecret:     strings.TrimSpace(os.Getenv("MIXGATE_JWT_SECRET")),
		PanelHost:     getEnv("MIXGATE_PANEL_HOST", "0.0.0.0"),
		PanelPort:     panelPort,
		SubHost:       getEnv("MIXGATE_SUB_HOST", "0.0.0.0"),
		SubPort:       subPort,
		ControlHost:   getEnv("MIXGATE_CONTROL_HOST", "0.0.0.0"),
		ControlPort:   controlPort,
		PanelDomain:   strings.TrimSpace(os.Getenv("MIXGATE_PANEL_DOMAIN")),
		SubDomain:     strings.TrimSpace(os.Getenv("MIXGATE_SUB_DOMAIN")),
		PublicIP:      strings.TrimSpace(os.Getenv("MIXGATE_PUBLIC_IP")),
		SecureCookies: getBoolEnv("MIXGATE_SECURE_COOKIES", false),
		TLSMode:       getEnv("MIXGATE_TLS_MODE", "none"),
	}

	return cfg, nil
}

func NormalizeDBType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "postgres", "postgresql", "pg":
		return "postgres"
	default:
		return "sqlite"
	}
}

func ReadPersistedDBConfig(dataDir string) (PersistedDBConfig, error) {
	var out PersistedDBConfig
	raw, err := os.ReadFile(filepath.Join(dataDir, "db_config.json"))
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	out.DBType = NormalizeDBType(out.DBType)
	out.DBDSN = strings.TrimSpace(out.DBDSN)
	return out, nil
}

func PersistDBConfig(dataDir, configEnvPath, dbType, dbDSN string) error {
	cleanType := NormalizeDBType(dbType)
	cleanDSN := strings.TrimSpace(dbDSN)
	if dataDir != "" {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return fmt.Errorf("mkdir data dir: %w", err)
		}
		raw, _ := json.MarshalIndent(PersistedDBConfig{
			DBType: cleanType,
			DBDSN:  cleanDSN,
		}, "", "  ")
		if err := os.WriteFile(filepath.Join(dataDir, "db_config.json"), raw, 0o600); err != nil {
			return fmt.Errorf("write db_config.json: %w", err)
		}
	}
	if strings.TrimSpace(configEnvPath) != "" {
		if err := UpsertEnvFile(configEnvPath, map[string]string{
			"DB_TYPE": cleanType,
			"DB_DSN":  cleanDSN,
		}); err != nil {
			return err
		}
	}
	return nil
}

func UpsertEnvFile(path string, updates map[string]string) error {
	existing := readEnvFile(path)
	for k, v := range updates {
		existing[k] = v
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create env dir: %w", err)
	}
	keys := make([]string, 0, len(existing))
	for k := range existing {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(existing[k])
		b.WriteByte('\n')
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("write env file: %w", err)
	}
	return os.Rename(tmpPath, path)
}

func readEnvFile(path string) map[string]string {
	out := make(map[string]string)
	if strings.TrimSpace(path) == "" {
		return out
	}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		val = strings.Trim(val, `"'`)
		if key != "" {
			out[key] = val
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func RandomCustomPath() (string, error) {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random path: %w", err)
	}
	return "/mg-" + hex.EncodeToString(buf)[:6], nil
}

func RandomAvailablePort(excludePort int) (int, error) {
	const minPort = 10000
	const maxPort = 60000
	span := big.NewInt(maxPort - minPort + 1)

	for attempt := 0; attempt < 100; attempt++ {
		n, err := rand.Int(rand.Reader, span)
		if err != nil {
			return 0, fmt.Errorf("generate random port: %w", err)
		}
		port := int(n.Int64()) + minPort
		if port == excludePort {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = ln.Close()
			return port, nil
		}
	}
	return 0, fmt.Errorf("unable to find an available port in range %d-%d", minPort, maxPort)
}

func NormalizeCustomPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("custom path is required")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if len(p) < 2 || len(p) > 64 {
		return "", fmt.Errorf("custom path length must be between 2 and 64 characters")
	}
	segment := p[1:]
	if strings.Contains(segment, "/") {
		return "", fmt.Errorf("custom path must be a single path segment")
	}
	for _, r := range segment {
		valid := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !valid {
			return "", fmt.Errorf("custom path may only contain letters, digits, hyphens, and underscores")
		}
	}
	lower := strings.ToLower(segment)
	reserved := map[string]bool{
		"api": true, "assets": true, "static": true, "sub": true,
		"health": true, "favicon.ico": true, "robots.txt": true,
	}
	if reserved[lower] {
		return "", fmt.Errorf("custom path %q is reserved", p)
	}
	return p, nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvWithFallback(key string, fileEnv map[string]string, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	if v := strings.TrimSpace(fileEnv[key]); v != "" {
		return v
	}
	return fallback
}

func getBoolEnv(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "yes"
}

func getPortEnv(key string, fallback int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	if strings.EqualFold(v, "random") {
		return RandomAvailablePort(0)
	}
	port, err := strconv.Atoi(v)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port for %s: %q", key, v)
	}
	return port, nil
}
