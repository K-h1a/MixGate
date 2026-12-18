package publicapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
)

type WebhookPayload struct {
	Event     string         `json:"event"`
	Title     string         `json:"title"`
	Message   string         `json:"message"`
	Data      map[string]any `json:"data"`
	Timestamp string         `json:"timestamp"`
}

type webhookJob struct {
	hook    models.Webhook
	event   string
	summary string
	body    []byte
}

type WebhookDispatcher struct {
	store      *database.Store
	hc         *http.Client
	maxRetries int
	baseDelay  time.Duration
	queue      chan webhookJob
	wg         sync.WaitGroup
	stopOnce   sync.Once
	stopCh     chan struct{}
}

func NewWebhookDispatcher(store *database.Store, workers int) *WebhookDispatcher {
	if workers <= 0 {
		workers = 2
	}
	d := &WebhookDispatcher{
		store:      store,
		hc:         &http.Client{Timeout: 10 * time.Second},
		maxRetries: 3,
		baseDelay:  300 * time.Millisecond,
		queue:      make(chan webhookJob, 256),
		stopCh:     make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		d.wg.Add(1)
		go d.worker()
	}
	return d
}

func (d *WebhookDispatcher) SetRetryPolicy(maxRetries int, baseDelay time.Duration) {
	if maxRetries < 1 {
		maxRetries = 1
	}
	d.maxRetries = maxRetries
	d.baseDelay = baseDelay
}

func (d *WebhookDispatcher) Attach(bus *events.Bus) {
	if bus == nil {
		return
	}
	bus.Subscribe(func(e events.Event) {
		d.EnqueueEvent(e)
	})
}

func SignPayload(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (d *WebhookDispatcher) EnqueueEvent(e events.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	hooks, err := d.store.ListWebhooksForEvent(ctx, e.Type)
	cancel()
	if err != nil || len(hooks) == 0 {
		return
	}
	ts := e.At
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	payload := WebhookPayload{
		Event:     e.Type,
		Title:     e.Title,
		Message:   e.Message,
		Data:      e.Data,
		Timestamp: ts.UTC().Format(time.RFC3339),
	}
	if payload.Data == nil {
		payload.Data = map[string]any{}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	for _, hook := range hooks {
		job := webhookJob{
			hook:    hook,
			event:   e.Type,
			summary: fmt.Sprintf("%s -> %s", e.Type, hook.Name),
			body:    body,
		}
		select {
		case <-d.stopCh:
			return
		case d.queue <- job:
		default:
			go d.deliver(job)
		}
	}
}

func (d *WebhookDispatcher) SendTest(ctx context.Context, hook models.Webhook) (int, error) {
	payload := WebhookPayload{
		Event:     "webhook.test",
		Title:     "MixGate Webhook Test",
		Message:   "Test webhook delivery from MixGate Panel",
		Data:      map[string]any{"webhook_id": hook.ID, "webhook_name": hook.Name},
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	return d.deliverWithContext(ctx, webhookJob{
		hook:    hook,
		event:   "webhook.test",
		summary: fmt.Sprintf("webhook.test -> %s", hook.Name),
		body:    body,
	})
}

func (d *WebhookDispatcher) worker() {
	defer d.wg.Done()
	for {
		select {
		case <-d.stopCh:
			for {
				select {
				case job := <-d.queue:
					d.deliver(job)
				default:
					return
				}
			}
		case job := <-d.queue:
			d.deliver(job)
		}
	}
}

func (d *WebhookDispatcher) deliver(job webhookJob) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _ = d.deliverWithContext(ctx, job)
}

func (d *WebhookDispatcher) deliverWithContext(ctx context.Context, job webhookJob) (int, error) {
	sig := SignPayload(job.hook.Secret, job.body)
	var lastStatus int
	var lastErr error

	attempts := d.maxRetries
	if attempts < 1 {
		attempts = 1
	}

	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 && d.baseDelay > 0 {
			delay := d.baseDelay * time.Duration(1<<(attempt-1))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				lastErr = ctx.Err()
				break
			case <-timer.C:
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, job.hook.URL, bytes.NewReader(job.body))
		if err != nil {
			lastErr = err
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "MixGate-Webhook/0.6")
		req.Header.Set("X-MixGate-Event", job.event)
		req.Header.Set("X-MixGate-Signature", sig)

		resp, err := d.hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		lastStatus = resp.StatusCode

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			lastErr = nil
			break
		}
		lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			break
		}
	}

	recCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errStr := ""
	notifyStatus := models.NotifyStatusSent
	if lastErr != nil {
		errStr = lastErr.Error()
		notifyStatus = models.NotifyStatusFailed
	}
	_ = d.store.RecordWebhookDelivery(recCtx, job.hook.ID, lastStatus, errStr)
	_ = d.store.InsertNotificationLog(recCtx, models.NotifyChannelWebhook, job.event, notifyStatus, job.summary, errStr)
	return lastStatus, lastErr
}

func (d *WebhookDispatcher) Stop() {
	d.stopOnce.Do(func() {
		close(d.stopCh)
	})
	d.wg.Wait()
}
