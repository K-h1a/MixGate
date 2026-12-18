package panelpoller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"mixgate/internal/database"
	"mixgate/internal/integrations/mixgatefed"
	"mixgate/internal/integrations/threexui"
	"mixgate/internal/models"
)

type ProbeSnapshot struct {
	Status          string  `json:"status"`
	DetectedVersion string  `json:"detected_version"`
	APIGeneration   string  `json:"api_generation"`
	CPUUsage        float64 `json:"cpu_usage"`
	RAMUsage        float64 `json:"ram_usage"`
	OnlineClients   int     `json:"online_clients"`
	InboundCount    int     `json:"inbound_count"`
	LastError       string  `json:"last_error"`
}

func ProbePanel(ctx context.Context, panel *models.NodePanel, creds models.NodePanelCredentials) ProbeSnapshot {
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	if panel.PanelType == models.PanelTypeMixGate {
		return probeMixGate(probeCtx, panel, creds)
	}
	return probe3xUI(probeCtx, panel, creds)
}

func probeMixGate(ctx context.Context, panel *models.NodePanel, creds models.NodePanelCredentials) ProbeSnapshot {
	client, err := mixgatefed.NewClient(mixgatefed.Config{
		BaseURL:       panel.BaseURL,
		BasePath:      panel.BasePath,
		FederationKey: creds.Token,
		TLSMode:       panel.TLSMode,
		PinnedSHA256:  panel.PinnedSHA256,
		Timeout:       8 * time.Second,
	})
	if err != nil {
		return ProbeSnapshot{
			Status:    models.PanelStatusOffline,
			LastError: err.Error(),
		}
	}

	st, err := client.GetStatus(ctx)
	if err != nil {
		status := models.PanelStatusOffline
		var apiErr *mixgatefed.APIError
		if errors.As(err, &apiErr) && apiErr.IsAuthError() {
			status = models.PanelStatusAuthError
		}
		return ProbeSnapshot{
			Status:    status,
			LastError: err.Error(),
		}
	}

	return ProbeSnapshot{
		Status:          models.PanelStatusOnline,
		DetectedVersion: st.Version,
		APIGeneration:   models.APIGenAuto,
		CPUUsage:        st.CPUUsage,
		RAMUsage:        st.RAMUsage,
		OnlineClients:   st.OnlineClients,
		InboundCount:    st.InboundCount,
		LastError:       "",
	}
}

func probe3xUI(ctx context.Context, panel *models.NodePanel, creds models.NodePanelCredentials) ProbeSnapshot {
	client, err := threexui.NewClient(threexui.Config{
		BaseURL:       panel.BaseURL,
		BasePath:      panel.BasePath,
		PublicHost:    panel.PublicHost,
		AuthMode:      panel.AuthMode,
		BearerToken:   creds.Token,
		Username:      creds.Username,
		Password:      creds.Password,
		TOTPSecret:    creds.TOTPSecret,
		TLSMode:       panel.TLSMode,
		PinnedSHA256:  panel.PinnedSHA256,
		APIGeneration: panel.APIGeneration,
		Timeout:       8 * time.Second,
	})
	if err != nil {
		return ProbeSnapshot{
			Status:    models.PanelStatusOffline,
			LastError: err.Error(),
		}
	}

	inbounds, err := client.ListInboundsSlim(ctx)
	if err != nil {
		status := models.PanelStatusOffline
		var apiErr *threexui.APIError
		if errors.As(err, &apiErr) && apiErr.IsAuthError() {
			status = models.PanelStatusAuthError
		}
		return ProbeSnapshot{
			Status:    status,
			LastError: err.Error(),
		}
	}

	snap := ProbeSnapshot{
		Status:        models.PanelStatusOnline,
		InboundCount:  len(inbounds),
		APIGeneration: client.DetectedGeneration(),
	}

	if st, stErr := client.GetServerStatus(ctx); stErr == nil && st != nil {
		snap.CPUUsage = st.CPU
		snap.RAMUsage = st.RAMPercent()
		if st.Version != "" {
			snap.DetectedVersion = st.Version
		} else if st.Xray.Version != "" {
			snap.DetectedVersion = "xray " + st.Xray.Version
		}
	}

	if onlines, onErr := client.GetOnlineClients(ctx); onErr == nil {
		snap.OnlineClients = len(onlines)
	}

	if snap.APIGeneration == "" || snap.APIGeneration == threexui.GenAuto {
		if panel.AuthMode == models.PanelAuthBearer {
			snap.APIGeneration = threexui.GenV3Modern
		} else {
			snap.APIGeneration = client.DetectedGeneration()
		}
	}

	if snap.DetectedVersion == "" {
		if snap.APIGeneration == threexui.GenV3Modern {
			snap.DetectedVersion = "3x-ui v3.x"
		} else if snap.APIGeneration == threexui.GenV2Legacy {
			snap.DetectedVersion = "3x-ui v2.x"
		} else {
			snap.DetectedVersion = "3x-ui"
		}
	}

	return snap
}

type Poller struct {
	store    *database.Store
	interval time.Duration
	workers  int
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func New(store *database.Store, interval time.Duration) *Poller {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &Poller{
		store:    store,
		interval: interval,
		workers:  4,
		stopCh:   make(chan struct{}),
	}
}

func (p *Poller) Start() {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.PollOnce(context.Background())
		ticker := time.NewTicker(p.interval)
		defer ticker.Stop()
		for {
			select {
			case <-p.stopCh:
				return
			case <-ticker.C:
				p.PollOnce(context.Background())
			}
		}
	}()
}

func (p *Poller) Stop() {
	close(p.stopCh)
	p.wg.Wait()
}

func (p *Poller) PollOnce(ctx context.Context) {
	panels, err := p.store.ListNodePanels(ctx)
	if err != nil || len(panels) == 0 {
		return
	}

	jobs := make(chan models.NodePanel, len(panels))
	for _, panel := range panels {
		if panel.Enabled {
			jobs <- panel
		}
	}
	close(jobs)

	workerCount := p.workers
	if len(panels) < workerCount {
		workerCount = len(panels)
	}
	if workerCount < 1 {
		workerCount = 1
	}

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for panel := range jobs {
				creds, decErr := p.store.DecryptPanelCredentials(panel.CredentialsEnc)
				if decErr != nil {
					_ = p.store.UpdateNodePanelTelemetry(
						ctx,
						panel.ID,
						models.PanelStatusAuthError,
						"",
						"",
						0,
						0,
						0,
						0,
						fmt.Sprintf("decrypt credentials: %v", decErr),
					)
					continue
				}
				snap := ProbePanel(ctx, &panel, creds)
				genToPersist := ""
				if panel.APIGeneration == models.APIGenAuto && (snap.APIGeneration == models.APIGenV3Modern || snap.APIGeneration == models.APIGenV2Legacy) {
					genToPersist = snap.APIGeneration
				}
				_ = p.store.UpdateNodePanelTelemetry(
					ctx,
					panel.ID,
					snap.Status,
					snap.DetectedVersion,
					genToPersist,
					snap.CPUUsage,
					snap.RAMUsage,
					snap.OnlineClients,
					snap.InboundCount,
					snap.LastError,
				)
			}
		}()
	}
	wg.Wait()
}
