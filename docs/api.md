# REST API & Webhooks

MixGate serves an OpenAPI 3.1 specification at `GET /api/v1/openapi.json` and includes an interactive explorer in the web panel under **API Docs** (`/api-docs`).

There are two API surfaces:

1. **Panel API (`/api/*`):** Mounted under the admin's secret base path. Uses the `mg_session` `HttpOnly` cookie, plus an `X-CSRF-Token` header matching the `mg_csrf` cookie on `POST`, `PUT`, `PATCH`, and `DELETE` requests.
2. **Public Bot API v1 (`/api/v1/*`):** Mounted at the root path for sales bots, billing panels, and automation scripts. Authenticates with `X-API-Key: mgapi_...` or `Authorization: Bearer mgapi_...`.

## Bot API v1 Keys, Scopes & Limits

Create keys in **Settings -> Bot API Keys**. The plaintext key (`mgapi_...`) is displayed once at creation and stored hashed in the database.

- **Scopes:** `info:read`, `nodes:read`, `inbounds:read`, `clients:read`, `clients:write`, `tunnels:read`, `tunnels:write`, `admins:read`.
- **Rate limiting:** Configured per key via `rate_limit_rpm`. Exceeding the limit returns HTTP `429`.
- **Reseller isolation:** Keys created by a reseller admin inherit that admin's allowed nodes, allowed inbounds, max user count, traffic pool, and expiry caps.

### Common Bot API v1 Endpoints

| Method | Path | Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/info` | `info:read` | Cluster summary, active user count, panel version |
| `GET` | `/api/v1/nodes` | `nodes:read` | List VPN nodes and relay servers |
| `GET` | `/api/v1/inbounds` | `inbounds:read` | List inbounds visible to the key owner |
| `GET` | `/api/v1/clients` | `clients:read` | List or search clients |
| `POST` | `/api/v1/clients` | `clients:write` | Create a client |
| `GET` | `/api/v1/clients/{id}` | `clients:read` | Fetch client details and traffic usage |
| `PATCH` | `/api/v1/clients/{id}` | `clients:write` | Update limits, expiry, enabled state, or attached inbounds |
| `DELETE` | `/api/v1/clients/{id}` | `clients:write` | Delete a client |
| `GET` | `/api/v1/clients/{id}/export` | `clients:read` | Get live client configs and subscription URL |
| `POST` | `/api/v1/clients/{id}/reset-traffic` | `clients:write` | Reset client upload/download counters to zero |
| `GET` | `/api/v1/tunnels` | `tunnels:read` | List tunnels and live status |

### Example: Create a Client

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

## Webhooks

Configure outgoing webhooks in **Settings -> Webhooks** to receive HTTP `POST` notifications for client lifecycle events, node online/offline transitions, tunnel status changes, and security bans.

Each request includes the following headers:

- `X-MixGate-Event`: Event name (for example `client.depleted`, `tunnel.down`, `node.offline`).
- `X-MixGate-Event-ID`: Unique UUIDv4 delivery identifier for replay deduplication.
- `X-MixGate-Timestamp`: Unix timestamp (seconds, UTC) when the delivery was signed.
- `X-MixGate-Signature-256`: `sha256=<hex>`, computed as HMAC-SHA256 over the canonical string `<timestamp>.<event_id>.<raw_body>` using the webhook's signing secret (`whsec_...`).
- `X-MixGate-Signature`: Legacy `sha256=<hex>` HMAC-SHA256 over `<raw_body>` retained for backwards compatibility.

Always verify `X-MixGate-Signature-256` against `<timestamp>.<event_id>.<raw_body>` using a constant-time comparison, reject timestamps outside a `±5 minute` window, and reject replayed `X-MixGate-Event-ID` values before parsing JSON.

### Python (FastAPI)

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

### Node.js (Express)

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

### Go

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
