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
	stdErrors := func() map[string]any {
		return map[string]any{
			"401": errResp("Missing or invalid API key"),
			"403": errResp("Insufficient scope, disabled key, or reseller quota exceeded"),
			"429": errResp("Per-key RPM rate limit exceeded"),
			"503": errResp("Panel is temporarily disabled"),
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
	idParam := map[string]any{
		"name":        "id",
		"in":          "path",
		"required":    true,
		"description": "Numeric resource identifier",
		"schema":      map[string]any{"type": "integer", "format": "int64", "minimum": 1},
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
						"name":        "X-MixGate-Signature",
						"in":          "header",
						"required":    true,
						"description": "HMAC-SHA256 signature formatted as sha256=<hex>",
						"schema":      map[string]any{"type": "string", "example": "sha256=8f4b2e..."},
					},
				},
				"requestBody": map[string]any{
					"required": true,
					"content": map[string]any{
						"application/json": map[string]any{
							"schema": map[string]any{"$ref": "#/components/schemas/WebhookPayload"},
						},
					},
				},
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
			"title":       "MixGate Public Bot & Automation REST API",
			"version":     config.Version,
			"summary":     "Scoped REST API and signed Webhooks for VPN sales bots, billing integrations, and automation.",
			"description": "Authenticate using `X-API-Key: mgapi_...` or `Authorization: Bearer mgapi_...`. Keys bound to a reseller admin inherit that reseller's node/inbound visibility and client/traffic/expiry quotas.",
		},
		"servers": []map[string]any{
			{"url": "/", "description": "Current MixGate Master Panel"},
		},
		"security": []map[string]any{
			{"ApiKeyHeader": []string{}},
			{"BearerAuth": []string{}},
		},
		"tags": []map[string]any{
			{"name": "Info", "description": "Cluster status, health telemetry, and aggregate traffic"},
			{"name": "Nodes", "description": "Accessible node_mix, mixel, and federated node_panels"},
			{"name": "Inbounds", "description": "VPN and proxy inbound listeners"},
			{"name": "Clients", "description": "VPN client lifecycle, traffic quotas, on-hold timers, and config export"},
			{"name": "Tunnels", "description": "Iran-to-Foreign tunnel health and RTT telemetry"},
			{"name": "Admins", "description": "Reseller admin management (Super-Admin API keys only)"},
			{"name": "Webhooks", "description": "HMAC-SHA256 signed outgoing event notifications"},
		},
		"paths": map[string]any{
			"/api/v1/info": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Info"},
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
					"tags":        []string{"Nodes"},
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
					"tags":        []string{"Inbounds"},
					"summary":     "List accessible VPN/proxy inbounds",
					"operationId": "listInbounds",
					"x-scope":     ScopeInboundsRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Inbound list", map[string]any{
							"type": "object",
							"properties": map[string]any{
								"inbounds": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/InboundSummary"}},
							},
							"required": []string{"inbounds"},
						}),
					}),
				},
			},
			"/api/v1/clients": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients"},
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
						"200": okJSON("Paginated client list", map[string]any{
							"type": "object",
							"properties": map[string]any{
								"clients": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Client"}},
								"total":   map[string]any{"type": "integer"},
								"limit":   map[string]any{"type": "integer"},
								"offset":  map[string]any{"type": "integer"},
							},
							"required": []string{"clients", "total"},
						}),
					}),
				},
				"post": map[string]any{
					"tags":        []string{"Clients"},
					"summary":     "Create a new VPN client",
					"operationId": "createClient",
					"x-scope":     ScopeClientsWrite,
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{
							"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/CreateClientRequest"}},
						},
					},
					"responses": withStd(map[string]any{
						"201": okJSON("Created client", map[string]any{
							"type": "object",
							"properties": map[string]any{
								"client":               map[string]any{"$ref": "#/components/schemas/Client"},
								"remote_binding":       map[string]any{"type": "string"},
								"remote_binding_error": map[string]any{"type": "string"},
							},
							"required": []string{"client"},
						}),
						"400": errResp("Invalid request payload"),
						"404": errResp("Target inbound not found"),
					}),
				},
			},
			"/api/v1/clients/by-name/{name}": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients"},
					"summary":     "Get client by exact name or email",
					"operationId": "getClientByName",
					"x-scope":     ScopeClientsRead,
					"parameters": []map[string]any{
						{"name": "name", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
					},
					"responses": withStd(map[string]any{
						"200": okJSON("Client record", map[string]any{
							"type":       "object",
							"properties": map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}},
							"required":   []string{"client"},
						}),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients"},
					"summary":     "Get client by ID",
					"operationId": "getClient",
					"x-scope":     ScopeClientsRead,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Client record", map[string]any{
							"type":       "object",
							"properties": map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}},
							"required":   []string{"client"},
						}),
						"404": errResp("Client not found"),
					}),
				},
				"patch": map[string]any{
					"tags":        []string{"Clients"},
					"summary":     "Update client limits, expiry, or status",
					"operationId": "updateClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{
							"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/UpdateClientRequest"}},
						},
					},
					"responses": withStd(map[string]any{
						"200": okJSON("Updated client", map[string]any{
							"type":       "object",
							"properties": map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}},
							"required":   []string{"client"},
						}),
						"400": errResp("Invalid update payload"),
						"404": errResp("Client not found"),
					}),
				},
				"delete": map[string]any{
					"tags":        []string{"Clients"},
					"summary":     "Delete a client",
					"operationId": "deleteClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Client deleted", map[string]any{
							"type":       "object",
							"properties": map[string]any{"status": map[string]any{"type": "string", "example": "deleted"}},
						}),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/reset-traffic": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Clients"},
					"summary":     "Reset client consumed traffic to zero",
					"operationId": "resetClientTraffic",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Traffic reset", map[string]any{
							"type":       "object",
							"properties": map[string]any{"status": map[string]any{"type": "string", "example": "reset"}},
						}),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/toggle": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Clients"},
					"summary":     "Toggle client enabled/disabled state",
					"operationId": "toggleClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("New enabled state", map[string]any{
							"type":       "object",
							"properties": map[string]any{"enabled": map[string]any{"type": "boolean"}},
						}),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/export": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients"},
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
					"tags":        []string{"Tunnels"},
					"summary":     "List Iran-to-Foreign tunnels with live latency and packet loss",
					"operationId": "listTunnels",
					"x-scope":     ScopeTunnelsRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Tunnel list", map[string]any{
							"type": "object",
							"properties": map[string]any{
								"tunnels": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Tunnel"}},
							},
							"required": []string{"tunnels"},
						}),
					}),
				},
			},
			"/api/v1/admins": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Admins"},
					"summary":     "List panel admins and resellers (Super-Admin keys only)",
					"operationId": "listAdmins",
					"x-scope":     ScopeAdminsWrite,
					"responses": withStd(map[string]any{
						"200": okJSON("Admin list", map[string]any{
							"type": "object",
							"properties": map[string]any{
								"admins": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Admin"}},
							},
							"required": []string{"admins"},
						}),
					}),
				},
				"post": map[string]any{
					"tags":        []string{"Admins"},
					"summary":     "Create a reseller admin account (Super-Admin keys only)",
					"operationId": "createAdmin",
					"x-scope":     ScopeAdminsWrite,
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{
							"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/CreateAdminRequest"}},
						},
					},
					"responses": withStd(map[string]any{
						"201": okJSON("Created reseller admin", map[string]any{
							"type":       "object",
							"properties": map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}},
							"required":   []string{"admin"},
						}),
						"400": errResp("Validation failed"),
						"409": errResp("Duplicate username or custom path"),
					}),
				},
			},
			"/api/v1/admins/{id}": map[string]any{
				"patch": map[string]any{
					"tags":        []string{"Admins"},
					"summary":     "Update reseller quotas, permissions, or status (Super-Admin keys only)",
					"operationId": "updateAdmin",
					"x-scope":     ScopeAdminsWrite,
					"parameters":  []map[string]any{idParam},
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{
							"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/UpdateAdminRequest"}},
						},
					},
					"responses": withStd(map[string]any{
						"200": okJSON("Updated reseller admin", map[string]any{
							"type":       "object",
							"properties": map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}},
							"required":   []string{"admin"},
						}),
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
			},
			"schemas": map[string]any{
				"ErrorResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"error":          map[string]any{"type": "string"},
						"code":           map[string]any{"type": "string"},
						"required_scope": map[string]any{"type": "string"},
					},
					"required": []string{"error", "code"},
				},
				"ClusterInfoResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"version":             map[string]any{"type": "string", "example": config.Version},
						"total_users":         map[string]any{"type": "integer"},
						"online_users":        map[string]any{"type": "integer"},
						"deleted_clients":     map[string]any{"type": "integer"},
						"total_traffic_bytes": map[string]any{"type": "integer", "format": "int64"},
						"nodes_total":         map[string]any{"type": "integer"},
						"nodes_online":        map[string]any{"type": "integer"},
						"node_panels_total":   map[string]any{"type": "integer"},
						"node_panels_online":  map[string]any{"type": "integer"},
						"tunnels": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"up":       map[string]any{"type": "integer"},
								"degraded": map[string]any{"type": "integer"},
								"down":     map[string]any{"type": "integer"},
							},
						},
						"servers": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					},
					"required": []string{"version", "total_users", "online_users", "total_traffic_bytes"},
				},
				"NodesListResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"node_mix":    map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"mixel":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"node_panels": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					},
					"required": []string{"node_mix", "mixel", "node_panels"},
				},
				"InboundSummary": map[string]any{
					"type": "object",
					"properties": map[string]any{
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
					},
					"required": []string{"id", "tag", "protocol", "node_id", "listen_port", "enabled"},
				},
				"Client": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":                  map[string]any{"type": "integer", "format": "int64"},
						"name":                map[string]any{"type": "string"},
						"admin_id":            map[string]any{"type": "integer", "format": "int64"},
						"inbound_id":          map[string]any{"type": "integer", "format": "int64"},
						"inbound_tag":         map[string]any{"type": "string"},
						"protocol":            map[string]any{"type": "string"},
						"node_id":             map[string]any{"type": "integer", "format": "int64"},
						"node_name":           map[string]any{"type": "string"},
						"sub_token":           map[string]any{"type": "string"},
						"sub_url":             map[string]any{"type": "string", "format": "uri"},
						"status":              map[string]any{"type": "string", "enum": []string{"active", "on_hold", "expired", "depleted", "disabled"}},
						"enabled":             map[string]any{"type": "boolean"},
						"online":              map[string]any{"type": "boolean"},
						"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
						"traffic_used_bytes":  map[string]any{"type": "integer", "format": "int64"},
						"remaining_bytes":     map[string]any{"type": "integer", "format": "int64"},
						"expiry_time":         map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
						"remaining_days":      map[string]any{"type": "integer", "format": "int64"},
						"on_hold":             map[string]any{"type": "boolean"},
						"on_hold_duration_sec": map[string]any{"type": "integer", "format": "int64"},
						"max_devices":         map[string]any{"type": "integer"},
						"created_at":          map[string]any{"type": "string", "format": "date-time"},
					},
					"required": []string{"id", "name", "inbound_id", "sub_url", "status", "enabled"},
				},
				"CreateClientRequest": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"inbound_id":           map[string]any{"type": "integer", "format": "int64", "example": 1},
						"name":                 map[string]any{"type": "string", "example": "tg_user_1042"},
						"traffic_limit_bytes":  map[string]any{"type": "integer", "format": "int64", "example": int64(53687091200), "description": "0 means unlimited"},
						"expiry_time":          map[string]any{"type": "string", "format": "date-time", "example": "2027-01-20T00:00:00Z"},
						"on_hold":              map[string]any{"type": "boolean", "default": false},
						"on_hold_duration_sec": map[string]any{"type": "integer", "format": "int64", "example": 2592000},
						"max_devices":          map[string]any{"type": "integer", "default": 1, "minimum": 1, "maximum": 10},
						"enabled":              map[string]any{"type": "boolean", "default": true},
						"remote_binding": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"node_panel_id":     map[string]any{"type": "integer", "format": "int64"},
								"remote_inbound_id": map[string]any{"type": "string"},
							},
						},
					},
					"required": []string{"inbound_id", "name"},
				},
				"UpdateClientRequest": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"name":                 map[string]any{"type": "string"},
						"traffic_limit_bytes":  map[string]any{"type": "integer", "format": "int64"},
						"expiry_time":          map[string]any{"type": "string", "format": "date-time"},
						"on_hold":              map[string]any{"type": "boolean"},
						"on_hold_duration_sec": map[string]any{"type": "integer", "format": "int64"},
						"max_devices":          map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
						"enabled":              map[string]any{"type": "boolean"},
					},
				},
				"ClientExportResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"client_id":    map[string]any{"type": "integer", "format": "int64"},
						"protocol":     map[string]any{"type": "string"},
						"sub_url":      map[string]any{"type": "string", "format": "uri"},
						"sub_page_url": map[string]any{"type": "string", "format": "uri"},
						"share_uris":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"conf_files":   map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"qr_payloads":  map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					},
					"required": []string{"client_id", "protocol", "sub_url", "share_uris", "conf_files", "qr_payloads"},
				},
				"Tunnel": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":              map[string]any{"type": "integer", "format": "int64"},
						"name":            map[string]any{"type": "string"},
						"iran_node_id":    map[string]any{"type": "integer", "format": "int64"},
						"foreign_node_id": map[string]any{"type": "integer", "format": "int64"},
						"mode":            map[string]any{"type": "string"},
						"listen_port":     map[string]any{"type": "integer"},
						"target_port":     map[string]any{"type": "integer"},
						"status":          map[string]any{"type": "string", "enum": []string{"up", "degraded", "down", "pending"}},
						"latency_ms":      map[string]any{"type": "number"},
						"packet_loss":     map[string]any{"type": "number"},
						"enabled":         map[string]any{"type": "boolean"},
					},
					"required": []string{"id", "name", "mode", "status", "latency_ms"},
				},
				"AdminPermissions": map[string]any{
					"type": "object",
					"properties": map[string]any{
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
					},
				},
				"Admin": map[string]any{
					"type": "object",
					"properties": map[string]any{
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
					},
					"required": []string{"id", "username", "role", "custom_path", "enabled"},
				},
				"CreateAdminRequest": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"username":            map[string]any{"type": "string", "example": "reseller_bot"},
						"password":            map[string]any{"type": "string", "example": "StrongResellerPass!23"},
						"custom_path":         map[string]any{"type": "string", "example": "/reseller-bot"},
						"permissions":         map[string]any{"$ref": "#/components/schemas/AdminPermissions"},
						"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64", "example": int64(1099511627776)},
						"max_clients":         map[string]any{"type": "integer", "format": "int64", "example": 100},
						"expires_at":          map[string]any{"type": "string", "format": "date-time"},
						"enabled":             map[string]any{"type": "boolean", "default": true},
					},
					"required": []string{"username", "password", "custom_path"},
				},
				"UpdateAdminRequest": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"custom_path":         map[string]any{"type": "string"},
						"permissions":         map[string]any{"$ref": "#/components/schemas/AdminPermissions"},
						"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
						"max_clients":         map[string]any{"type": "integer", "format": "int64"},
						"expires_at":          map[string]any{"type": "string", "format": "date-time"},
						"enabled":             map[string]any{"type": "boolean"},
						"password":            map[string]any{"type": "string"},
					},
				},
				"WebhookPayload": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"event":     map[string]any{"type": "string", "enum": events.AllTypes},
						"title":     map[string]any{"type": "string"},
						"message":   map[string]any{"type": "string"},
						"data":      map[string]any{"type": "object"},
						"timestamp": map[string]any{"type": "string", "format": "date-time"},
					},
					"required": []string{"event", "title", "message", "data", "timestamp"},
				},
			},
		},
	}
}
