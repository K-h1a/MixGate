package publicapi

import (
	"net/http"

	"mixgate/internal/config"
	"mixgate/internal/events"
)

func (h *Handler) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=60")
	writeJSON(w, http.StatusOK, BuildOpenAPISpec())
}

func BuildOpenAPISpec() map[string]any {
	errorRef := map[string]any{"$ref": "#/components/schemas/ErrorResponse"}
	errResp := func(desc string) map[string]any {
		return map[string]any{
			"description": desc,
			"content": map[string]any{
				"application/json": map[string]any{"schema": errorRef},
			},
		}
	}
	okJSON := func(desc string, schema map[string]any) map[string]any {
		return map[string]any{
			"description": desc,
			"content": map[string]any{
				"application/json": map[string]any{"schema": schema},
			},
		}
	}
	objSchema := func(props map[string]any, req ...string) map[string]any {
		s := map[string]any{"type": "object", "properties": props}
		if len(req) > 0 {
			s["required"] = req
		}
		return s
	}
	stdErrors := func() map[string]any {
		return map[string]any{
			"401": errResp("Missing or invalid credentials / API key"),
			"403": errResp("Insufficient permissions, CSRF failure, disabled key, or quota exceeded"),
			"429": errResp("Rate limit exceeded"),
			"503": errResp("Panel or hub temporarily unavailable"),
		}
	}
	withStd := func(m map[string]any) map[string]any {
		for k, v := range stdErrors() {
			if _, exists := m[k]; !exists {
				m[k] = v
			}
		}
		return m
	}
	jsonBody := func(schema map[string]any) map[string]any {
		return map[string]any{
			"required": true,
			"content": map[string]any{
				"application/json": map[string]any{"schema": schema},
			},
		}
	}
	idParam := map[string]any{
		"name":        "id",
		"in":          "path",
		"required":    true,
		"description": "Numeric resource identifier",
		"schema":      map[string]any{"type": "integer", "format": "int64", "minimum": 1},
	}
	strIDParam := map[string]any{
		"name":        "id",
		"in":          "path",
		"required":    true,
		"description": "UUID resource identifier",
		"schema":      map[string]any{"type": "string"},
	}

	webhooksMap := map[string]any{}
	for _, ev := range events.AllTypes {
		webhooksMap[ev] = map[string]any{
			"post": map[string]any{
				"summary":     "Webhook notification for " + ev,
				"operationId": "webhook_" + ev,
				"tags":        []string{"Webhooks"},
				"parameters": []map[string]any{
					{
						"name":        "X-MixGate-Event",
						"in":          "header",
						"required":    true,
						"description": "Event identifier",
						"schema":      map[string]any{"type": "string", "const": ev},
					},
					{
						"name":        "X-MixGate-Event-ID",
						"in":          "header",
						"required":    true,
						"description": "Unique UUIDv4 event delivery identifier for replay protection",
						"schema":      map[string]any{"type": "string", "format": "uuid"},
					},
					{
						"name":        "X-MixGate-Timestamp",
						"in":          "header",
						"required":    true,
						"description": "Unix timestamp in seconds when the webhook was signed",
						"schema":      map[string]any{"type": "string", "example": "1735689600"},
					},
					{
						"name":        "X-MixGate-Signature-256",
						"in":          "header",
						"required":    true,
						"description": "Replay-protected HMAC-SHA256 signature over '<timestamp>.<event_id>.<raw_body>' formatted as sha256=<hex>",
						"schema":      map[string]any{"type": "string", "example": "sha256=8f4b2e..."},
					},
					{
						"name":        "X-MixGate-Signature",
						"in":          "header",
						"required":    false,
						"description": "Legacy HMAC-SHA256 signature over raw body formatted as sha256=<hex>",
						"schema":      map[string]any{"type": "string", "example": "sha256=8f4b2e..."},
					},
				},
				"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/WebhookPayload"}),
				"responses": map[string]any{
					"200": map[string]any{"description": "Webhook received successfully"},
				},
			},
		}
	}

	return map[string]any{
		"openapi":           "3.1.0",
		"jsonSchemaDialect": "https://spec.openapis.org/oas/3.1/dialect/base",
		"info": map[string]any{
			"title":       "MixGate Control Plane & Public Bot REST API",
			"version":     config.Version,
			"summary":     "Complete OpenAPI 3.1 specification covering Panel Administration APIs, Multi-Engine Tunnels, Public Bot API v1, and HMAC-SHA256 signed Webhooks.",
			"description": "Panel endpoints use session cookies + `X-CSRF-Token` under the admin's secret custom path. Public Bot API v1 (`/api/v1/*`) authenticates via `X-API-Key: mgapi_...` or `Authorization: Bearer mgapi_...`. Reseller keys inherit node/inbound scope and quota limits.",
		},
		"servers": []map[string]any{
			{"url": "/", "description": "Current MixGate Master Panel"},
		},
		"security": []map[string]any{
			{"ApiKeyHeader": []string{}},
			{"BearerAuth": []string{}},
			{"SessionCookie": []string{}},
		},
		"tags": []map[string]any{
			{"name": "Auth & 2FA", "description": "Panel authentication, session lifecycle, password management, and TOTP 2FA"},
			{"name": "Dashboard & System", "description": "Cluster telemetry, GitHub release versions, panel version switching, and restarts"},
			{"name": "Nodes & Relays", "description": "node_mix VPN nodes, mixel Iran relays, Xray versions, and tunnel engine installs"},
			{"name": "Tunnels", "description": "Multi-engine Iran <-> Foreign tunnels (Native, Backhaul, Rathole, GOST v3)"},
			{"name": "Inbounds & Auto-Config", "description": "Kernel WireGuard, AmneziaWG, Xray Reality, MTProto, Reality probe, and Auto-Config"},
			{"name": "Hosts", "description": "Managed CDN/SNI/Tunnel subscription host entries per inbound"},
			{"name": "Clients & Groups", "description": "Multi-inbound clients, client groups, smart search, bulk actions, and exports"},
			{"name": "Outbounds & Routing", "description": "WARP, WireGuard, VLESS/VMess outbounds and per-inbound routing/PBR rules"},
			{"name": "Migration", "description": "Preview and import databases from 3x-ui, PasarGuard, Marzban, and Hiddify"},
			{"name": "Backups & Telegram", "description": "Encrypted backup export/restore and scheduled nightly Telegram backups"},
			{"name": "Public Bot API v1", "description": "Scoped REST API for sales bots, billing integrations, and automation"},
			{"name": "Webhooks", "description": "HMAC-SHA256 signed outgoing event notifications"},
		},
		"paths": map[string]any{
			"/api/auth/login": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Sign in with username, password, and optional TOTP code",
					"operationId": "authLogin",
					"requestBody": jsonBody(objSchema(map[string]any{
						"username":  map[string]any{"type": "string"},
						"password":  map[string]any{"type": "string"},
						"totp_code": map[string]any{"type": "string"},
					}, "username", "password")),
					"responses": withStd(map[string]any{
						"200": okJSON("Authenticated admin session", objSchema(map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}})),
					}),
				},
			},
			"/api/auth/logout": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "End current admin session",
					"operationId": "authLogout",
					"responses":   withStd(map[string]any{"200": okJSON("Logged out", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/auth/me": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Get currently authenticated admin profile",
					"operationId": "authMe",
					"responses":   withStd(map[string]any{"200": okJSON("Current admin", objSchema(map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}}))}),
				},
			},
			"/api/auth/totp/setup": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Generate a new TOTP 2FA secret and otpauth URI",
					"operationId": "authTOTPSetup",
					"responses": withStd(map[string]any{
						"200": okJSON("TOTP setup secret", objSchema(map[string]any{
							"secret":      map[string]any{"type": "string"},
							"otpauth_uri": map[string]any{"type": "string"},
						})),
					}),
				},
			},
			"/api/auth/totp/enable": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Verify a 6-digit TOTP code and enable 2FA",
					"operationId": "authTOTPEnable",
					"requestBody": jsonBody(objSchema(map[string]any{"code": map[string]any{"type": "string"}}, "code")),
					"responses":   withStd(map[string]any{"200": okJSON("2FA enabled", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/auth/totp/disable": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Disable TOTP 2FA for the current admin",
					"operationId": "authTOTPDisable",
					"responses":   withStd(map[string]any{"200": okJSON("2FA disabled", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/dashboard/info": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Get cluster health, nodes, tunnels, and traffic timeline",
					"operationId": "dashboardInfo",
					"responses":   withStd(map[string]any{"200": okJSON("Dashboard snapshot", map[string]any{"$ref": "#/components/schemas/DashboardInfo"})}),
				},
			},
			"/api/system/releases": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "List MixGate and Xray-core releases with upgrade/downgrade classification",
					"operationId": "getSystemReleases",
					"responses":   withStd(map[string]any{"200": okJSON("Release list", objSchema(map[string]any{"current_panel_version": map[string]any{"type": "string"}, "panel_releases": map[string]any{"type": "array"}, "xray_releases": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/system/panel-version": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Upgrade or downgrade mixgate-master to a specific release tag",
					"operationId": "setPanelVersion",
					"requestBody": jsonBody(objSchema(map[string]any{"version": map[string]any{"type": "string", "example": "v0.4.0"}}, "version")),
					"responses":   withStd(map[string]any{"200": okJSON("Switch initiated", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/settings/restart-panel": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Gracefully restart the mixgate-master service",
					"operationId": "restartPanel",
					"responses":   withStd(map[string]any{"200": okJSON("Restart scheduled", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "List all node_mix VPN nodes and mixel Iran relays with telemetry & engine versions",
					"operationId": "panelListNodes",
					"responses":   withStd(map[string]any{"200": okJSON("Nodes list", objSchema(map[string]any{"nodes": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/NodeServer"}}, "master_version": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/enroll-token": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Generate a one-time 10-minute mTLS enrollment token and bootstrap command",
					"operationId": "createEnrollToken",
					"requestBody": jsonBody(objSchema(map[string]any{
						"node_name":   map[string]any{"type": "string"},
						"target_type": map[string]any{"type": "string", "enum": []string{"node_mix", "mixel"}},
					}, "node_name")),
					"responses": withStd(map[string]any{"201": okJSON("Enrollment command", objSchema(map[string]any{"token": map[string]any{"type": "string"}, "command": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/{id}/update": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Trigger verified self-update on a connected node_mix or mixel agent",
					"operationId": "updateNodeAgent",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Update dispatched", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/update-all": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Update all outdated connected agents to match Master version",
					"operationId": "updateAllNodes",
					"responses":   withStd(map[string]any{"200": okJSON("Batch update status", objSchema(map[string]any{"triggered": map[string]any{"type": "array"}, "skipped": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/nodes/{id}/xray-version": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Install or switch Xray-core version on a node_mix server",
					"operationId": "setNodeXrayVersion",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(objSchema(map[string]any{"version": map[string]any{"type": "string", "example": "latest"}}, "version")),
					"responses":   withStd(map[string]any{"200": okJSON("Xray version switch dispatched", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/{id}/engines/install": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Download and install official Backhaul, Rathole, or GOST v3 binary in pure Go on a node or relay",
					"operationId": "installNodeTunnelEngine",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(objSchema(map[string]any{
						"engine":  map[string]any{"type": "string", "enum": []string{"backhaul", "rathole", "gost"}},
						"version": map[string]any{"type": "string", "example": "latest"},
					}, "engine")),
					"responses": withStd(map[string]any{
						"200": okJSON("Installed engine details", objSchema(map[string]any{
							"engine":    map[string]any{"type": "string"},
							"installed": map[string]any{"type": "boolean"},
							"version":   map[string]any{"type": "string"},
							"path":      map[string]any{"type": "string"},
						})),
					}),
				},
			},
			"/api/nodes/{id}/restart-engine": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Restart Xray or tunnel engine on a connected node",
					"operationId": "restartNodeEngine",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(objSchema(map[string]any{"engine": map[string]any{"type": "string", "enum": []string{"all", "xray", "tunnels"}}})),
					"responses":   withStd(map[string]any{"200": okJSON("Restart dispatched", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/tunnels": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "List all Iran <-> Foreign tunnels across Native, Backhaul, Rathole, and GOST v3",
					"operationId": "panelListTunnels",
					"responses":   withStd(map[string]any{"200": okJSON("Tunnels list", objSchema(map[string]any{"tunnels": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Tunnel"}}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Create a multi-engine tunnel and immediately sync both Iran mixel and Kharej node_mix",
					"operationId": "createTunnel",
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateTunnelRequest"}),
					"responses":   withStd(map[string]any{"201": okJSON("Created tunnel", objSchema(map[string]any{"tunnel": map[string]any{"$ref": "#/components/schemas/Tunnel"}}))}),
				},
			},
			"/api/tunnels/{id}": map[string]any{
				"put": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Update tunnel engine, transport, ports, or limits and push immediate dual-side sync",
					"operationId": "updateTunnel",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateTunnelRequest"}),
					"responses":   withStd(map[string]any{"200": okJSON("Updated tunnel", objSchema(map[string]any{"tunnel": map[string]any{"$ref": "#/components/schemas/Tunnel"}}))}),
				},
				"delete": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Delete tunnel and clean up both endpoints",
					"operationId": "deleteTunnel",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Deleted", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/tunnels/{id}/toggle": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Enable or disable a tunnel with immediate dual-side sync",
					"operationId": "toggleTunnel",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Toggle result", objSchema(map[string]any{"enabled": map[string]any{"type": "boolean"}}))}),
				},
			},
			"/api/tunnels/{id}/test": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Run live end-to-end carrier RTT, Kharej target port, and firewall port check",
					"operationId": "testTunnel",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Live diagnostic report", map[string]any{"$ref": "#/components/schemas/TunnelTestResponse"})}),
				},
			},
			"/api/inbounds": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "List all VPN and proxy inbounds",
					"operationId": "panelListInbounds",
					"responses":   withStd(map[string]any{"200": okJSON("Inbounds list", objSchema(map[string]any{"inbounds": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/InboundSummary"}}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Create an inbound and sync target node_mix",
					"operationId": "createInbound",
					"requestBody": jsonBody(objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "tag": map[string]any{"type": "string"}, "protocol": map[string]any{"type": "string"}, "listen_port": map[string]any{"type": "integer"}, "settings": map[string]any{"type": "object"}}, "node_id", "tag", "protocol", "listen_port")),
					"responses":   withStd(map[string]any{"201": okJSON("Created inbound", objSchema(map[string]any{"inbound": map[string]any{"$ref": "#/components/schemas/InboundSummary"}}))}),
				},
			},
			"/api/inbounds/{id}": map[string]any{
				"put": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Update inbound and atomically cascade changes to clients, hosts, tunnels, node_mix, and mixel",
					"operationId": "updateInbound",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(objSchema(map[string]any{"tag": map[string]any{"type": "string"}, "listen_port": map[string]any{"type": "integer"}, "settings": map[string]any{"type": "object"}, "enabled": map[string]any{"type": "boolean"}})),
					"responses":   withStd(map[string]any{"200": okJSON("Updated inbound", objSchema(map[string]any{"inbound": map[string]any{"$ref": "#/components/schemas/InboundSummary"}}))}),
				},
				"delete": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Delete inbound and sync target node",
					"operationId": "deleteInbound",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Deleted", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/inbounds/probe-reality": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Probe TLS 1.3 + HTTP/2 Reality camouflage SNI candidates from a node",
					"operationId": "probeReality",
					"requestBody": jsonBody(objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "targets": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}})),
					"responses":   withStd(map[string]any{"200": okJSON("Probe results", objSchema(map[string]any{"results": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/autoconfig/analyze": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Analyze node network, DNS, MTU, Reality SNI, and recommend optimal TCP-Mux tunnel",
					"operationId": "autoConfigAnalyze",
					"requestBody": jsonBody(objSchema(map[string]any{"foreign_node_id": map[string]any{"type": "integer"}, "iran_node_id": map[string]any{"type": "integer"}, "desired_profile": map[string]any{"type": "string", "enum": []string{"kernel_wireguard", "amneziawg", "vless_reality", "hybrid_wg_reality"}}}, "foreign_node_id", "desired_profile")),
					"responses":   withStd(map[string]any{"200": okJSON("Auto-Config plan", objSchema(map[string]any{"plan": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/autoconfig/apply": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Apply Auto-Config plan to create inbounds, tunnel, and managed hosts atomically",
					"operationId": "autoConfigApply",
					"requestBody": jsonBody(objSchema(map[string]any{"foreign_node_id": map[string]any{"type": "integer"}, "desired_profile": map[string]any{"type": "string"}}, "foreign_node_id", "desired_profile")),
					"responses":   withStd(map[string]any{"201": okJSON("Applied resources", objSchema(map[string]any{"inbounds": map[string]any{"type": "array"}, "tunnel": map[string]any{"type": "object"}, "hosts": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/hosts": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Hosts"},
					"summary":     "List managed subscription hosts across all inbounds",
					"operationId": "listHosts",
					"responses":   withStd(map[string]any{"200": okJSON("Hosts list", objSchema(map[string]any{"hosts": map[string]any{"type": "array"}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Hosts"},
					"summary":     "Create a managed host override for an inbound",
					"operationId": "createHost",
					"requestBody": jsonBody(objSchema(map[string]any{"inbound_id": map[string]any{"type": "integer"}, "address": map[string]any{"type": "string"}, "port": map[string]any{"type": "integer"}, "remark": map[string]any{"type": "string"}}, "inbound_id", "address")),
					"responses":   withStd(map[string]any{"201": okJSON("Created host", objSchema(map[string]any{"host": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/hosts/{id}": map[string]any{
				"put": map[string]any{
					"tags":        []string{"Hosts"},
					"summary":     "Update a managed host entry",
					"operationId": "updateHost",
					"parameters":  []map[string]any{strIDParam},
					"requestBody": jsonBody(objSchema(map[string]any{"address": map[string]any{"type": "string"}, "port": map[string]any{"type": "integer"}, "sni": map[string]any{"type": "string"}})),
					"responses":   withStd(map[string]any{"200": okJSON("Updated host", objSchema(map[string]any{"host": map[string]any{"type": "object"}}))}),
				},
				"delete": map[string]any{
					"tags":        []string{"Hosts"},
					"summary":     "Delete a managed host entry",
					"operationId": "deleteHost",
					"parameters":  []map[string]any{strIDParam},
					"responses":   withStd(map[string]any{"200": okJSON("Deleted", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/clients": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "List clients with smart search (name, UUID, note, or pasted subscription URL)",
					"operationId": "panelListClients",
					"parameters": []map[string]any{
						{"name": "q", "in": "query", "schema": map[string]any{"type": "string"}},
						{"name": "group_id", "in": "query", "schema": map[string]any{"type": "integer"}},
						{"name": "inbound_id", "in": "query", "schema": map[string]any{"type": "integer"}},
						{"name": "status", "in": "query", "schema": map[string]any{"type": "string"}},
					},
					"responses": withStd(map[string]any{"200": okJSON("Clients list", objSchema(map[string]any{"clients": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Client"}}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "Create a multi-inbound VPN client",
					"operationId": "panelCreateClient",
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateClientRequest"}),
					"responses":   withStd(map[string]any{"201": okJSON("Created client", objSchema(map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}}))}),
				},
			},
			"/api/clients/bulk": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "Bulk enable, disable, reset traffic, assign group, add/remove inbounds, or delete clients",
					"operationId": "bulkClientsAction",
					"requestBody": jsonBody(objSchema(map[string]any{
						"action":     map[string]any{"type": "string", "enum": []string{"enable", "disable", "reset_traffic", "delete", "set_group", "attach_inbounds", "detach_inbounds"}},
						"client_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
					}, "action", "client_ids")),
					"responses": withStd(map[string]any{"200": okJSON("Bulk action report", objSchema(map[string]any{"affected": map[string]any{"type": "integer"}}))}),
				},
			},
			"/api/clients/{id}/export": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "Export dynamically derived live configs, WireGuard profiles, share URIs, and subscription URLs",
					"operationId": "panelExportClient",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Exported client bundle", map[string]any{"$ref": "#/components/schemas/ClientExportResponse"})}),
				},
			},
			"/api/client-groups": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "List client groups with default inbound templates",
					"operationId": "listClientGroups",
					"responses":   withStd(map[string]any{"200": okJSON("Client groups", objSchema(map[string]any{"groups": map[string]any{"type": "array"}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "Create a client group",
					"operationId": "createClientGroup",
					"requestBody": jsonBody(objSchema(map[string]any{"name": map[string]any{"type": "string"}, "color": map[string]any{"type": "string"}, "default_inbound_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}}, "name")),
					"responses":   withStd(map[string]any{"201": okJSON("Created group", objSchema(map[string]any{"group": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/outbounds": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Outbounds & Routing"},
					"summary":     "List configured WARP, WireGuard, VLESS, and VMess outbounds",
					"operationId": "listOutbounds",
					"responses":   withStd(map[string]any{"200": okJSON("Outbounds list", objSchema(map[string]any{"outbounds": map[string]any{"type": "array"}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Outbounds & Routing"},
					"summary":     "Create an outbound and sync target node",
					"operationId": "createOutbound",
					"requestBody": jsonBody(objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "tag": map[string]any{"type": "string"}, "protocol": map[string]any{"type": "string", "enum": []string{"wireguard", "warp", "vless", "vmess"}}, "settings": map[string]any{"type": "object"}}, "node_id", "tag", "protocol")),
					"responses":   withStd(map[string]any{"201": okJSON("Created outbound", objSchema(map[string]any{"outbound": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/routing": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Outbounds & Routing"},
					"summary":     "List per-inbound routing and WireGuard PBR rules",
					"operationId": "listRoutingRules",
					"responses":   withStd(map[string]any{"200": okJSON("Routing rules", objSchema(map[string]any{"rules": map[string]any{"type": "array"}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Outbounds & Routing"},
					"summary":     "Create a per-inbound routing rule",
					"operationId": "createRoutingRule",
					"requestBody": jsonBody(objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "inbound_id": map[string]any{"type": "integer"}, "use_warp": map[string]any{"type": "boolean"}}, "node_id", "inbound_id")),
					"responses":   withStd(map[string]any{"201": okJSON("Created rule", objSchema(map[string]any{"rule": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/migration/preview": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Migration"},
					"summary":     "Upload and inspect a 3x-ui, PasarGuard, Marzban, or Hiddify export before importing",
					"operationId": "migrationPreview",
					"responses":   withStd(map[string]any{"200": okJSON("Preview summary", objSchema(map[string]any{"preview_id": map[string]any{"type": "string"}, "stats": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/migration/execute": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Migration"},
					"summary":     "Execute a previewed migration into MixGate and sync target nodes",
					"operationId": "migrationExecute",
					"requestBody": jsonBody(objSchema(map[string]any{"preview_id": map[string]any{"type": "string"}, "target_node_id": map[string]any{"type": "integer"}, "conflict_policy": map[string]any{"type": "string", "enum": []string{"skip", "merge", "overwrite"}}}, "preview_id", "target_node_id")),
					"responses":   withStd(map[string]any{"200": okJSON("Migration report", objSchema(map[string]any{"report": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/settings/backup/download": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Backups & Telegram"},
					"summary":     "Download an AES-256-GCM encrypted backup bundle (.mgbak)",
					"operationId": "downloadBackup",
					"responses":   withStd(map[string]any{"200": map[string]any{"description": "Encrypted backup binary stream"}}),
				},
			},
			"/api/settings/backup/restore": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Backups & Telegram"},
					"summary":     "Restore an encrypted .mgbak bundle with passphrase",
					"operationId": "restoreBackup",
					"responses":   withStd(map[string]any{"200": okJSON("Restore complete", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/settings/telegram/backup-now": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Backups & Telegram"},
					"summary":     "Immediately generate and send an encrypted backup bundle to Telegram admins",
					"operationId": "telegramBackupNow",
					"responses":   withStd(map[string]any{"200": okJSON("Backup sent", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/v1/info": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Get cluster status and traffic summary",
					"operationId": "getClusterInfo",
					"x-scope":     ScopeInfoRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Cluster overview", map[string]any{"$ref": "#/components/schemas/ClusterInfoResponse"}),
					}),
				},
			},
			"/api/v1/nodes": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List accessible node_mix, mixel, and node_panels",
					"operationId": "listNodes",
					"x-scope":     ScopeNodesRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Accessible nodes and panels", map[string]any{"$ref": "#/components/schemas/NodesListResponse"}),
					}),
				},
			},
			"/api/v1/inbounds": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List accessible VPN/proxy inbounds",
					"operationId": "listInbounds",
					"x-scope":     ScopeInboundsRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Inbound list", objSchema(map[string]any{
							"inbounds": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/InboundSummary"}},
						}, "inbounds")),
					}),
				},
			},
			"/api/v1/clients": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Query clients with optional filters",
					"operationId": "listClients",
					"x-scope":     ScopeClientsRead,
					"parameters": []map[string]any{
						{"name": "search", "in": "query", "schema": map[string]any{"type": "string"}, "description": "Filter by client name or inbound tag"},
						{"name": "status", "in": "query", "schema": map[string]any{"type": "string", "enum": []string{"active", "disabled", "online", "on_hold"}}},
						{"name": "node_id", "in": "query", "schema": map[string]any{"type": "integer", "format": "int64"}},
						{"name": "inbound_id", "in": "query", "schema": map[string]any{"type": "integer", "format": "int64"}},
						{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "default": 100, "maximum": 1000}},
						{"name": "offset", "in": "query", "schema": map[string]any{"type": "integer", "default": 0, "minimum": 0}},
					},
					"responses": withStd(map[string]any{
						"200": okJSON("Paginated client list", objSchema(map[string]any{
							"clients": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Client"}},
							"total":   map[string]any{"type": "integer"},
							"limit":   map[string]any{"type": "integer"},
							"offset":  map[string]any{"type": "integer"},
						}, "clients", "total")),
					}),
				},
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Create a new VPN client via Bot API",
					"operationId": "createClient",
					"x-scope":     ScopeClientsWrite,
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateClientRequest"}),
					"responses": withStd(map[string]any{
						"201": okJSON("Created client", objSchema(map[string]any{
							"client":               map[string]any{"$ref": "#/components/schemas/Client"},
							"remote_binding":       map[string]any{"type": "string"},
							"remote_binding_error": map[string]any{"type": "string"},
						}, "client")),
						"400": errResp("Invalid request payload"),
						"404": errResp("Target inbound not found"),
					}),
				},
			},
			"/api/v1/clients/by-name/{name}": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Get client by exact name or email",
					"operationId": "getClientByName",
					"x-scope":     ScopeClientsRead,
					"parameters": []map[string]any{
						{"name": "name", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
					},
					"responses": withStd(map[string]any{
						"200": okJSON("Client record", objSchema(map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}}, "client")),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Get client by ID",
					"operationId": "getClient",
					"x-scope":     ScopeClientsRead,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Client record", objSchema(map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}}, "client")),
						"404": errResp("Client not found"),
					}),
				},
				"patch": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Update client limits, expiry, or status",
					"operationId": "updateClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/UpdateClientRequest"}),
					"responses": withStd(map[string]any{
						"200": okJSON("Updated client", objSchema(map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}}, "client")),
						"400": errResp("Invalid update payload"),
						"404": errResp("Client not found"),
					}),
				},
				"delete": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Delete a client",
					"operationId": "deleteClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Client deleted", objSchema(map[string]any{"status": map[string]any{"type": "string", "example": "deleted"}})),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/reset-traffic": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Reset client consumed traffic to zero",
					"operationId": "resetClientTraffic",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Traffic reset", objSchema(map[string]any{"status": map[string]any{"type": "string", "example": "reset"}})),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/toggle": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Toggle client enabled/disabled state",
					"operationId": "toggleClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("New enabled state", objSchema(map[string]any{"enabled": map[string]any{"type": "boolean"}})),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/export": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Export subscription link, WireGuard .conf files, share URIs, and QR payloads",
					"operationId": "exportClient",
					"x-scope":     ScopeClientsRead,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Exported client bundle", map[string]any{"$ref": "#/components/schemas/ClientExportResponse"}),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/tunnels": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List Iran-to-Foreign tunnels with engine, latency, and packet loss",
					"operationId": "listTunnels",
					"x-scope":     ScopeTunnelsRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Tunnel list", objSchema(map[string]any{
							"tunnels": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Tunnel"}},
						}, "tunnels")),
					}),
				},
			},
			"/api/v1/admins": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List panel admins and resellers (Super-Admin keys only)",
					"operationId": "listAdmins",
					"x-scope":     ScopeAdminsWrite,
					"responses": withStd(map[string]any{
						"200": okJSON("Admin list", objSchema(map[string]any{
							"admins": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Admin"}},
						}, "admins")),
					}),
				},
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Create a reseller admin account (Super-Admin keys only)",
					"operationId": "createAdmin",
					"x-scope":     ScopeAdminsWrite,
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateAdminRequest"}),
					"responses": withStd(map[string]any{
						"201": okJSON("Created reseller admin", objSchema(map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}}, "admin")),
						"400": errResp("Validation failed"),
						"409": errResp("Duplicate username or custom path"),
					}),
				},
			},
			"/api/v1/admins/{id}": map[string]any{
				"patch": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Update reseller quotas, permissions, or status (Super-Admin keys only)",
					"operationId": "updateAdmin",
					"x-scope":     ScopeAdminsWrite,
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/UpdateAdminRequest"}),
					"responses": withStd(map[string]any{
						"200": okJSON("Updated reseller admin", objSchema(map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}}, "admin")),
						"400": errResp("Invalid update payload"),
						"404": errResp("Admin not found"),
						"409": errResp("Custom path already exists"),
					}),
				},
			},
		},
		"webhooks": webhooksMap,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"ApiKeyHeader": map[string]any{
					"type":        "apiKey",
					"in":          "header",
					"name":        "X-API-Key",
					"description": "MixGate Bot API key prefixed with `mgapi_`",
				},
				"BearerAuth": map[string]any{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "mgapi_<token>",
					"description":  "Bearer token authentication with `mgapi_` key",
				},
				"SessionCookie": map[string]any{
					"type":        "apiKey",
					"in":          "cookie",
					"name":        "mixgate_session",
					"description": "HttpOnly JWT session cookie paired with X-CSRF-Token header for panel administration routes",
				},
			},
			"schemas": map[string]any{
				"ErrorResponse": objSchema(map[string]any{
					"error":          map[string]any{"type": "string"},
					"code":           map[string]any{"type": "string"},
					"required_scope": map[string]any{"type": "string"},
				}, "error", "code"),
				"DashboardInfo": objSchema(map[string]any{
					"master_version":      map[string]any{"type": "string", "example": "v" + config.Version},
					"db_engine":           map[string]any{"type": "string", "enum": []string{"sqlite", "postgres"}},
					"total_users":         map[string]any{"type": "integer"},
					"online_users":        map[string]any{"type": "integer"},
					"total_traffic_bytes": map[string]any{"type": "integer", "format": "int64"},
					"online_nodes":        map[string]any{"type": "integer"},
					"total_nodes":         map[string]any{"type": "integer"},
					"nodes":               map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/NodeServer"}},
					"tunnels":             map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Tunnel"}},
				}),
				"NodeServer": objSchema(map[string]any{
					"id":            map[string]any{"type": "integer", "format": "int64"},
					"name":          map[string]any{"type": "string"},
					"host":          map[string]any{"type": "string"},
					"node_role":     map[string]any{"type": "string", "enum": []string{"node_mix", "mixel"}},
					"agent_version": map[string]any{"type": "string"},
					"status":        map[string]any{"type": "string", "enum": []string{"online", "offline"}},
					"cpu_usage":     map[string]any{"type": "number"},
					"ram_usage":     map[string]any{"type": "number"},
					"engine_status": map[string]any{"type": "object"},
				}),
				"ClusterInfoResponse": objSchema(map[string]any{
					"version":             map[string]any{"type": "string", "example": config.Version},
					"total_users":         map[string]any{"type": "integer"},
					"online_users":        map[string]any{"type": "integer"},
					"deleted_clients":     map[string]any{"type": "integer"},
					"total_traffic_bytes": map[string]any{"type": "integer", "format": "int64"},
					"nodes_total":         map[string]any{"type": "integer"},
					"nodes_online":        map[string]any{"type": "integer"},
					"node_panels_total":   map[string]any{"type": "integer"},
					"node_panels_online":  map[string]any{"type": "integer"},
					"tunnels":             objSchema(map[string]any{"up": map[string]any{"type": "integer"}, "degraded": map[string]any{"type": "integer"}, "down": map[string]any{"type": "integer"}}),
					"servers":             map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				}, "version", "total_users", "online_users", "total_traffic_bytes"),
				"NodesListResponse": objSchema(map[string]any{
					"node_mix":    map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"mixel":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"node_panels": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				}, "node_mix", "mixel", "node_panels"),
				"InboundSummary": objSchema(map[string]any{
					"id":             map[string]any{"type": "integer", "format": "int64"},
					"tag":            map[string]any{"type": "string"},
					"protocol":       map[string]any{"type": "string"},
					"engine":         map[string]any{"type": "string"},
					"node_id":        map[string]any{"type": "integer", "format": "int64"},
					"node_name":      map[string]any{"type": "string"},
					"listen_port":    map[string]any{"type": "integer"},
					"enabled":        map[string]any{"type": "boolean"},
					"client_count":   map[string]any{"type": "integer"},
					"active_clients": map[string]any{"type": "integer"},
				}, "id", "tag", "protocol", "node_id", "listen_port", "enabled"),
				"Client": objSchema(map[string]any{
					"id":                   map[string]any{"type": "integer", "format": "int64"},
					"name":                 map[string]any{"type": "string"},
					"admin_id":             map[string]any{"type": "integer", "format": "int64"},
					"inbound_id":           map[string]any{"type": "integer", "format": "int64"},
					"inbound_tag":          map[string]any{"type": "string"},
					"protocol":             map[string]any{"type": "string"},
					"node_id":              map[string]any{"type": "integer", "format": "int64"},
					"node_name":            map[string]any{"type": "string"},
					"sub_token":            map[string]any{"type": "string"},
					"sub_url":              map[string]any{"type": "string", "format": "uri"},
					"status":               map[string]any{"type": "string", "enum": []string{"active", "on_hold", "expired", "depleted", "disabled"}},
					"enabled":              map[string]any{"type": "boolean"},
					"online":               map[string]any{"type": "boolean"},
					"traffic_limit_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"traffic_used_bytes":   map[string]any{"type": "integer", "format": "int64"},
					"remaining_bytes":      map[string]any{"type": "integer", "format": "int64"},
					"expiry_time":          map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
					"remaining_days":       map[string]any{"type": "integer", "format": "int64"},
					"on_hold":              map[string]any{"type": "boolean"},
					"on_hold_duration_sec": map[string]any{"type": "integer", "format": "int64"},
					"max_devices":          map[string]any{"type": "integer"},
					"created_at":           map[string]any{"type": "string", "format": "date-time"},
				}, "id", "name", "inbound_id", "sub_url", "status", "enabled"),
				"CreateClientRequest": objSchema(map[string]any{
					"inbound_id":           map[string]any{"type": "integer", "format": "int64", "example": 1},
					"inbound_ids":          map[string]any{"type": "array", "items": map[string]any{"type": "integer", "format": "int64"}},
					"name":                 map[string]any{"type": "string", "example": "tg_user_1042"},
					"traffic_limit_bytes":  map[string]any{"type": "integer", "format": "int64", "example": int64(53687091200)},
					"expiry_time":          map[string]any{"type": "string", "format": "date-time", "example": "2027-01-20T00:00:00Z"},
					"on_hold":              map[string]any{"type": "boolean", "default": false},
					"on_hold_duration_sec": map[string]any{"type": "integer", "format": "int64", "example": 2592000},
					"max_devices":          map[string]any{"type": "integer", "default": 1, "minimum": 1, "maximum": 10},
					"enabled":              map[string]any{"type": "boolean", "default": true},
				}, "inbound_id", "name"),
				"UpdateClientRequest": objSchema(map[string]any{
					"name":                 map[string]any{"type": "string"},
					"traffic_limit_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"expiry_time":          map[string]any{"type": "string", "format": "date-time"},
					"on_hold":              map[string]any{"type": "boolean"},
					"on_hold_duration_sec": map[string]any{"type": "integer", "format": "int64"},
					"max_devices":          map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
					"enabled":              map[string]any{"type": "boolean"},
				}),
				"ClientExportResponse": objSchema(map[string]any{
					"client_id":    map[string]any{"type": "integer", "format": "int64"},
					"protocol":     map[string]any{"type": "string"},
					"sub_url":      map[string]any{"type": "string", "format": "uri"},
					"sub_page_url": map[string]any{"type": "string", "format": "uri"},
					"share_uris":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"conf_files":   map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"qr_payloads":  map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				}, "client_id", "protocol", "sub_url", "share_uris", "conf_files", "qr_payloads"),
				"CreateTunnelRequest": objSchema(map[string]any{
					"name":                map[string]any{"type": "string", "example": "tehran-to-frankfurt"},
					"iran_node_id":        map[string]any{"type": "integer", "format": "int64"},
					"foreign_node_id":     map[string]any{"type": "integer", "format": "int64"},
					"inbound_id":          map[string]any{"type": "integer", "format": "int64"},
					"engine":              map[string]any{"type": "string", "enum": []string{"native", "backhaul", "rathole", "gost"}, "default": "native"},
					"mode":                map[string]any{"type": "string", "example": "tcpmux"},
					"carry_tcp":           map[string]any{"type": "boolean", "default": true},
					"carry_udp":           map[string]any{"type": "boolean", "default": false},
					"preset":              map[string]any{"type": "string", "enum": []string{"balanced", "turbo", "aggressive", "throughput"}},
					"listen_port":         map[string]any{"type": "integer"},
					"target_port":         map[string]any{"type": "integer"},
					"transport_port":      map[string]any{"type": "integer"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
					"fallback_mode":       map[string]any{"type": "string"},
					"auto_create_host":    map[string]any{"type": "boolean"},
				}, "name", "iran_node_id", "foreign_node_id", "listen_port"),
				"Tunnel": objSchema(map[string]any{
					"id":                  map[string]any{"type": "integer", "format": "int64"},
					"name":                map[string]any{"type": "string"},
					"iran_node_id":        map[string]any{"type": "integer", "format": "int64"},
					"foreign_node_id":     map[string]any{"type": "integer", "format": "int64"},
					"engine":              map[string]any{"type": "string", "enum": []string{"native", "backhaul", "rathole", "gost"}},
					"mode":                map[string]any{"type": "string"},
					"listen_port":         map[string]any{"type": "integer"},
					"target_port":         map[string]any{"type": "integer"},
					"transport_port":      map[string]any{"type": "integer"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
					"status":              map[string]any{"type": "string", "enum": []string{"up", "degraded", "down", "pending"}},
					"latency_ms":          map[string]any{"type": "number"},
					"packet_loss":         map[string]any{"type": "number"},
					"rx_bytes":            map[string]any{"type": "integer", "format": "int64"},
					"tx_bytes":            map[string]any{"type": "integer", "format": "int64"},
					"active_conns":        map[string]any{"type": "integer"},
					"iran_error":          map[string]any{"type": "string"},
					"foreign_error":       map[string]any{"type": "string"},
					"enabled":             map[string]any{"type": "boolean"},
				}, "id", "name", "engine", "mode", "status", "latency_ms"),
				"TunnelTestResponse": objSchema(map[string]any{
					"reachable":        map[string]any{"type": "boolean"},
					"target_port_open": map[string]any{"type": "boolean"},
					"latency_ms":       map[string]any{"type": "number"},
					"packet_loss":      map[string]any{"type": "number"},
					"iran_error":       map[string]any{"type": "string"},
					"foreign_error":    map[string]any{"type": "string"},
					"required_ports":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"detail":           map[string]any{"type": "string"},
				}),
				"AdminPermissions": objSchema(map[string]any{
					"allowed_nodes":        map[string]any{"type": "array", "items": map[string]any{"type": "integer", "format": "int64"}},
					"allowed_inbounds":     map[string]any{"type": "array", "items": map[string]any{"type": "integer", "format": "int64"}},
					"can_create_client":    map[string]any{"type": "boolean"},
					"can_edit_client":      map[string]any{"type": "boolean"},
					"can_delete_client":    map[string]any{"type": "boolean"},
					"can_manage_nodes":     map[string]any{"type": "boolean"},
					"can_view_stats":       map[string]any{"type": "boolean"},
					"can_manage_inbounds":  map[string]any{"type": "boolean"},
					"can_manage_hosts":     map[string]any{"type": "boolean"},
					"can_manage_outbounds": map[string]any{"type": "boolean"},
					"can_manage_routing":   map[string]any{"type": "boolean"},
					"can_view_docs":        map[string]any{"type": "boolean"},
				}),
				"Admin": objSchema(map[string]any{
					"id":                  map[string]any{"type": "integer", "format": "int64"},
					"username":            map[string]any{"type": "string"},
					"role":                map[string]any{"type": "string", "enum": []string{"super_admin", "reseller"}},
					"custom_path":         map[string]any{"type": "string"},
					"permissions":         map[string]any{"$ref": "#/components/schemas/AdminPermissions"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
					"traffic_used_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"max_clients":         map[string]any{"type": "integer", "format": "int64"},
					"client_count":        map[string]any{"type": "integer", "format": "int64"},
					"expires_at":          map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
					"enabled":             map[string]any{"type": "boolean"},
				}, "id", "username", "role", "custom_path", "enabled"),
				"CreateAdminRequest": objSchema(map[string]any{
					"username":            map[string]any{"type": "string", "example": "reseller_bot"},
					"password":            map[string]any{"type": "string", "example": "StrongResellerPass!23"},
					"custom_path":         map[string]any{"type": "string", "example": "/reseller-bot"},
					"permissions":         map[string]any{"$ref": "#/components/schemas/AdminPermissions"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64", "example": int64(1099511627776)},
					"max_clients":         map[string]any{"type": "integer", "format": "int64", "example": 100},
					"expires_at":          map[string]any{"type": "string", "format": "date-time"},
					"enabled":             map[string]any{"type": "boolean", "default": true},
				}, "username", "password", "custom_path"),
				"UpdateAdminRequest": objSchema(map[string]any{
					"custom_path":         map[string]any{"type": "string"},
					"permissions":         map[string]any{"$ref": "#/components/schemas/AdminPermissions"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
					"max_clients":         map[string]any{"type": "integer", "format": "int64"},
					"expires_at":          map[string]any{"type": "string", "format": "date-time"},
					"enabled":             map[string]any{"type": "boolean"},
					"password":            map[string]any{"type": "string"},
				}),
				"WebhookPayload": objSchema(map[string]any{
					"event":     map[string]any{"type": "string", "enum": events.AllTypes},
					"title":     map[string]any{"type": "string"},
					"message":   map[string]any{"type": "string"},
					"data":      map[string]any{"type": "object"},
					"timestamp": map[string]any{"type": "string", "format": "date-time"},
				}, "event", "title", "message", "data", "timestamp"),
			},
		},
	}
}
