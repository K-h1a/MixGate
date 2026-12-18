package telegrambot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type apiResponse struct {
	OK          bool   `json:"ok"`
	Description string `json:"description"`
}

func endpoint(s Settings, method string) (string, error) {
	if strings.TrimSpace(s.BotToken) == "" {
		return "", fmt.Errorf("telegram bot token is not configured")
	}
	if len(s.ChatIDs) == 0 {
		return "", fmt.Errorf("no telegram chat ids configured")
	}
	base := strings.TrimRight(strings.TrimSpace(s.APIBaseURL), "/")
	if base == "" {
		base = DefaultAPIBaseURL
	}
	parsed, err := url.Parse(base)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("invalid telegram api base url")
	}
	return base + "/bot" + s.BotToken + "/" + method, nil
}

func decodeAPIResponse(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed apiResponse
	_ = json.Unmarshal(body, &parsed)
	if resp.StatusCode >= 300 || !parsed.OK {
		desc := parsed.Description
		if desc == "" {
			desc = strings.TrimSpace(string(body))
		}
		if len(desc) > 200 {
			desc = desc[:200]
		}
		return fmt.Errorf("telegram api status %d: %s", resp.StatusCode, desc)
	}
	return nil
}

func newHTTPClient() *http.Client {
	return &http.Client{Timeout: 60 * time.Second}
}

func sendMessage(ctx context.Context, hc *http.Client, s Settings, text string) error {
	target, err := endpoint(s, "sendMessage")
	if err != nil {
		return err
	}
	var firstErr error
	for _, chatID := range s.ChatIDs {
		payload, _ := json.Marshal(map[string]any{
			"chat_id":                  chatID,
			"text":                     text,
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("telegram request failed: %s", sanitizeError(err, s.BotToken))
			}
			continue
		}
		if err := decodeAPIResponse(resp); err != nil && firstErr == nil {
			firstErr = err
		}
		resp.Body.Close()
	}
	return firstErr
}

func sendDocument(ctx context.Context, hc *http.Client, s Settings, filename string, data []byte, caption string) error {
	target, err := endpoint(s, "sendDocument")
	if err != nil {
		return err
	}
	var firstErr error
	for _, chatID := range s.ChatIDs {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("chat_id", chatID)
		_ = mw.WriteField("caption", caption)
		_ = mw.WriteField("parse_mode", "HTML")
		part, err := mw.CreateFormFile("document", filename)
		if err != nil {
			return err
		}
		if _, err := part.Write(data); err != nil {
			return err
		}
		if err := mw.Close(); err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, &buf)
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := hc.Do(req)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("telegram request failed: %s", sanitizeError(err, s.BotToken))
			}
			continue
		}
		if err := decodeAPIResponse(resp); err != nil && firstErr == nil {
			firstErr = err
		}
		resp.Body.Close()
	}
	return firstErr
}

func sanitizeError(err error, token string) string {
	msg := err.Error()
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "***")
	}
	return msg
}
