package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const Version = "0.6.0"

type Config struct {
	DataDir       string
	DBPath        string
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

func Load() (*Config, error) {
	dataDir := getEnv("MIXGATE_DATA_DIR", "./data")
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

	cfg := &Config{
		DataDir:       dataDir,
		DBPath:        getEnv("MIXGATE_DB_PATH", filepath.Join(dataDir, "mixgate.db")),
		MasterKeyPath: getEnv("MIXGATE_KEY_PATH", filepath.Join(dataDir, "master.key")),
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
