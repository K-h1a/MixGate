# REST API & Webhooks Guide

MixGate ships a complete **OpenAPI 3.1** specification (`GET /api/v1/openapi.json`) and an interactive in-panel explorer under **API Docs** (`/api-docs`) covering both:

1. **Panel Administration API (`/api/*`)** — Used by the web panel and admin scripts under the secret base path. Authenticates with `mg_session` HttpOnly cookie + `X-CSRF-Token` header on mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`).
2. **Public Bot API v1 (`/api/v1/*`)** — Designed for Telegram sales bots, WHMCS/billing integrations, and external automation. Authenticates with `X-API-Key: mgapi_...` or `Authorization: Bearer mgapi_...`.

---

## Public Bot API v1 Authentication & Scopes

Create scoped API keys in **Settings -> Bot API Keys**. Each key carries:
- **Key Prefix (`mgapi_...`)** — Shown once at creation and stored hashed in the database.
- **Scopes** — Fine-grained permissions (`info:read`, `nodes:read`, `inbounds:read`, `clients:read`, `clients:write`, `tunnels:read`, `tunnels:write`, `admins:read`).
- **Rate Limit (`rate_limit_rpm`)** — Per-key token bucket limit (returns `429 Too Many Requests` when exceeded).
- **Reseller Quota Inheritance** — Keys issued by a reseller admin automatically enforce that reseller's allowed nodes, allowed inbounds, max users, traffic pool, and expiry limits.

### Core Bot API v1 Endpoints

| Method | Path | Scope | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/info` | `info:read` | Cluster summary, active users, version |
| `GET` | `/api/v1/nodes` | `nodes:read` | List VPN nodes & Iran relays |
| `GET` | `/api/v1/inbounds` | `inbounds:read` | List available inbounds |
| `GET` | `/api/v1/clients` | `clients:read` | List/filter clients |
| `POST` | `/api/v1/clients` | `clients:write` | Provision a new multi-inbound client |
| `GET` | `/api/v1/clients/{id}` | `clients:read` | Fetch client details & traffic usage |
| `PATCH` | `/api/v1/clients/{id}` | `clients:write` | Update quota, expiry, status, or inbounds |
| `DELETE` | `/api/v1/clients/{id}` | `clients:write` | Delete a client |
| `GET` | `/api/v1/clients/{id}/export` | `clients:read` | Live-derived configs & subscription URL |
| `POST` | `/api/v1/clients/{id}/reset-traffic` | `clients:write` | Reset client traffic counters to zero |
| `GET` | `/api/v1/tunnels` | `tunnels:read` | List multi-engine tunnels & live health |

### Quick Example (cURL)

```bash
curl -X POST "https://panel.example.com/api/v1/clients" \
  -H "X-API-Key: mgapi_your_secret_key" \
  -H "Content-Type: application/json" \
  -d '{
    "email_or_name": "alice_01",
    "inbound_ids": [1, 2],
    "traffic_limit_bytes": 53687091200,
    "on_hold": true,
    "on_hold_duration_days": 30,
    "max_devices": 2
  }'
```

---

## HMAC-SHA256 Signed Webhooks

Configure outgoing webhooks in **Settings -> Webhooks** to receive real-time push notifications for events such as client creation/expiry/depletion, node online/offline, tunnel status changes, and security bans.

Every webhook delivery includes:
- `X-MixGate-Event`: Event identifier (e.g. `client.depleted`, `tunnel.down`, `node.offline`).
- `X-MixGate-Signature`: `sha256=<hex_hmac>` computed over the **exact raw request body** using your webhook signing secret (`whsec_...`).

### Verification Example — Python (FastAPI)

```python
import hashlib
import hmac
from fastapi import FastAPI, Header, HTTPException, Request

WEBHOOK_SECRET = "whsec_your_signing_secret"
app = FastAPI()

@app.post("/mixgate/webhook")
async def mixgate_webhook(
    request: Request,
    x_mixgate_event: str = Header(...),
    x_mixgate_signature: str = Header(...),
):
    raw_body = await request.body()
    expected = "sha256=" + hmac.new(
        WEBHOOK_SECRET.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, x_mixgate_signature):
        raise HTTPException(status_code=401, detail="Invalid signature")
    payload = await request.json()
    return {"received": x_mixgate_event, "timestamp": payload.get("timestamp")}
```

### Verification Example — Node.js (Express)

```javascript
import crypto from "node:crypto";
import express from "express";

const WEBHOOK_SECRET = "whsec_your_signing_secret";
const app = express();

app.post("/mixgate/webhook", express.raw({ type: "application/json" }), (req, res) => {
  const signature = String(req.header("X-MixGate-Signature") || "");
  const event = String(req.header("X-MixGate-Event") || "");
  const expected =
    "sha256=" +
    crypto.createHmac("sha256", WEBHOOK_SECRET).update(req.body).digest("hex");

  const sigBuf = Buffer.from(signature);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return res.status(401).json({ error: "invalid signature" });
  }
  const payload = JSON.parse(req.body.toString("utf8"));
  return res.json({ received: event, timestamp: payload.timestamp });
});
```

### Verification Example — Go

```go
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
)

func webhookHandler(secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(expected), []byte(r.Header.Get("X-MixGate-Signature"))) {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}
```
