package migration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/nodeagent/xray"
)

type ConfigGeneratorFunc func(ctx context.Context, inb *models.Inbound, name string, maxDevices int) (string, error)

func Execute(
	ctx context.Context,
	store *database.Store,
	parsed *ParseResult,
	opts ExecuteOptions,
	genConfig ConfigGeneratorFunc,
) (*ExecuteReport, error) {
	if parsed == nil {
		return nil, errors.New("parsed migration payload is nil")
	}
	if opts.AdminID <= 0 {
		return nil, errors.New("admin_id is required")
	}

	mode := strings.ToLower(strings.TrimSpace(opts.ImportMode))
	if mode == "" {
		mode = ModeInboundsAndClients
	}
	policy := strings.ToLower(strings.TrimSpace(opts.ConflictPolicy))
	if policy == "" {
		policy = PolicySkip
	}

	report := &ExecuteReport{
		AffectedNodeIDs: make([]int64, 0),
		Errors:          make([]string, 0),
	}
	affectedNodeSet := make(map[int64]bool)

	var targetGroupID *int64
	if opts.GroupID != nil && *opts.GroupID > 0 {
		g, err := store.GetClientGroupByID(ctx, *opts.GroupID)
		if err != nil {
			return nil, fmt.Errorf("target group not found: %w", err)
		}
		gid := g.ID
		targetGroupID = &gid
		report.GroupID = &gid
		report.GroupName = g.Name
	} else if strings.TrimSpace(opts.CreateGroupName) != "" {
		gName := strings.TrimSpace(opts.CreateGroupName)
		if existingG, err := store.GetClientGroupByName(ctx, gName); err == nil {
			gid := existingG.ID
			targetGroupID = &gid
			report.GroupID = &gid
			report.GroupName = existingG.Name
		} else {
			gid, err := store.CreateClientGroup(ctx, &models.ClientGroup{
				Name:        gName,
				Color:       "#10b981",
				Description: fmt.Sprintf("Migrated from %s", parsed.SourcePanel),
			})
			if err != nil {
				return nil, fmt.Errorf("create migration group: %w", err)
			}
			targetGroupID = &gid
			report.GroupID = &gid
			report.GroupName = gName
		}
	}

	sourceToTargetInbounds := make(map[string][]*models.Inbound)
	targetInboundsList := make([]*models.Inbound, 0)

	if mode == ModeClientsOnly {
		if len(opts.TargetInboundIDs) == 0 {
			return nil, errors.New("target_inbound_ids are required in clients_only mode")
		}
		for _, inbID := range opts.TargetInboundIDs {
			inb, err := store.GetInboundByID(ctx, inbID)
			if err != nil {
				return nil, fmt.Errorf("target inbound %d not found", inbID)
			}
			targetInboundsList = append(targetInboundsList, inb)
			affectedNodeSet[inb.NodeID] = true
		}
	} else {
		if len(opts.TargetNodeIDs) == 0 {
			return nil, errors.New("at least one target node_id is required")
		}
		for _, nodeID := range opts.TargetNodeIDs {
			if _, err := store.GetNodeByID(ctx, nodeID); err != nil {
				return nil, fmt.Errorf("target node %d not found", nodeID)
			}
			existingNodeInbs, _ := store.ListInbounds(ctx, nodeID)
			existingByTag := make(map[string]*models.Inbound, len(existingNodeInbs))
			usedPorts := make(map[int]bool, len(existingNodeInbs))
			for i := range existingNodeInbs {
				inb := existingNodeInbs[i]
				existingByTag[strings.ToLower(inb.Tag)] = &inb
				usedPorts[inb.ListenPort] = true
			}

			for _, mInb := range parsed.Inbounds {
				if existing, exists := existingByTag[strings.ToLower(mInb.Tag)]; exists {
					sourceToTargetInbounds[mInb.SourceID] = append(sourceToTargetInbounds[mInb.SourceID], existing)
					targetInboundsList = append(targetInboundsList, existing)
					affectedNodeSet[nodeID] = true
					report.InboundsSkipped++
					continue
				}
				port := mInb.ListenPort
				if port <= 0 || port > 65535 {
					port = defaultPortForProto(mInb.Protocol, len(usedPorts)+1)
				}
				for usedPorts[port] {
					port++
					if port > 65000 {
						port = 20000
					}
				}
				usedPorts[port] = true

				tag := mInb.Tag
				if len(opts.TargetNodeIDs) > 1 {
					tag = fmt.Sprintf("%s-n%d", tag, nodeID)
				}
				inbID, err := store.CreateInbound(ctx, &models.Inbound{
					NodeID:       nodeID,
					Tag:          tag,
					Protocol:     mInb.Protocol,
					Engine:       mInb.Engine,
					ListenPort:   port,
					SettingsJSON: mInb.SettingsJSON,
					Enabled:      mInb.Enabled,
				})
				if err != nil {
					report.Errors = append(report.Errors, fmt.Sprintf("inbound %s on node %d: %v", tag, nodeID, err))
					continue
				}
				createdInb, err := store.GetInboundByID(ctx, inbID)
				if err != nil {
					continue
				}
				sourceToTargetInbounds[mInb.SourceID] = append(sourceToTargetInbounds[mInb.SourceID], createdInb)
				targetInboundsList = append(targetInboundsList, createdInb)
				affectedNodeSet[nodeID] = true
				report.InboundsCreated++
			}
		}

		if len(targetInboundsList) == 0 && len(opts.TargetInboundIDs) > 0 {
			for _, inbID := range opts.TargetInboundIDs {
				if inb, err := store.GetInboundByID(ctx, inbID); err == nil {
					targetInboundsList = append(targetInboundsList, inb)
					affectedNodeSet[inb.NodeID] = true
				}
			}
		}
	}

	if len(targetInboundsList) == 0 {
		return nil, errors.New("no target inbounds available to attach migrated clients")
	}

	for _, mc := range parsed.Clients {
		if strings.TrimSpace(mc.Username) == "" {
			continue
		}

		type resolvedBinding struct {
			inb        *models.Inbound
			configJSON string
		}
		bindings := make([]resolvedBinding, 0)
		seenInb := make(map[int64]bool)

		if mode == ModeClientsOnly {
			for _, targetInb := range targetInboundsList {
				var matchedSrc *MigratedClientInbound
				for i := range mc.Inbounds {
					if mc.Inbounds[i].Protocol == targetInb.Protocol {
						matchedSrc = &mc.Inbounds[i]
						break
					}
				}
				cfgJSON := resolveBindingConfig(ctx, targetInb, matchedSrc, mc.Username, mc.MaxDevices, genConfig)
				bindings = append(bindings, resolvedBinding{inb: targetInb, configJSON: cfgJSON})
				seenInb[targetInb.ID] = true
			}
		} else {
			for i := range mc.Inbounds {
				srcCI := &mc.Inbounds[i]
				targets := sourceToTargetInbounds[srcCI.SourceInboundID]
				for _, targetInb := range targets {
					if seenInb[targetInb.ID] {
						continue
					}
					cfgJSON := resolveBindingConfig(ctx, targetInb, srcCI, mc.Username, mc.MaxDevices, genConfig)
					bindings = append(bindings, resolvedBinding{inb: targetInb, configJSON: cfgJSON})
					seenInb[targetInb.ID] = true
				}
			}
			if len(bindings) == 0 {
				var firstSrc *MigratedClientInbound
				if len(mc.Inbounds) > 0 {
					firstSrc = &mc.Inbounds[0]
				}
				for _, targetInb := range targetInboundsList {
					cfgJSON := resolveBindingConfig(ctx, targetInb, firstSrc, mc.Username, mc.MaxDevices, genConfig)
					bindings = append(bindings, resolvedBinding{inb: targetInb, configJSON: cfgJSON})
					break
				}
			}
		}

		if len(bindings) == 0 {
			report.ClientsSkipped++
			continue
		}

		existingClient, existErr := store.GetClientByName(ctx, mc.Username, 0)
		if existErr == nil && existingClient != nil {
			switch policy {
			case PolicySkip:
				report.ClientsSkipped++
				continue
			case PolicyMerge:
				for _, b := range bindings {
					_, _ = store.UpsertClientInbound(ctx, &models.ClientInbound{
						ClientID:   existingClient.ID,
						InboundID:  b.inb.ID,
						ConfigJSON: b.configJSON,
						Enabled:    existingClient.Enabled,
					})
					affectedNodeSet[b.inb.NodeID] = true
				}
				if targetGroupID != nil && existingClient.GroupID == nil {
					existingClient.GroupID = targetGroupID
					_ = store.UpdateClient(ctx, existingClient)
				}
				report.ClientsMerged++
				continue
			case PolicyOverwrite:
				existingClient.InboundID = bindings[0].inb.ID
				existingClient.ConfigJSON = bindings[0].configJSON
				existingClient.TrafficLimitBytes = mc.TrafficLimitBytes
				existingClient.ExpiryTime = mc.ExpiryTime
				existingClient.OnHold = mc.OnHold
				existingClient.OnHoldDurationSec = mc.OnHoldDurationSec
				existingClient.Enabled = mc.Enabled
				if targetGroupID != nil {
					existingClient.GroupID = targetGroupID
				}
				if mc.Note != "" {
					existingClient.Note = mc.Note
				}
				if err := store.UpdateClient(ctx, existingClient); err != nil {
					report.Errors = append(report.Errors, fmt.Sprintf("overwrite client %s: %v", mc.Username, err))
					continue
				}
				for _, b := range bindings {
					_, _ = store.UpsertClientInbound(ctx, &models.ClientInbound{
						ClientID:   existingClient.ID,
						InboundID:  b.inb.ID,
						ConfigJSON: b.configJSON,
						Enabled:    mc.Enabled,
					})
					affectedNodeSet[b.inb.NodeID] = true
				}
				report.ClientsOverwritten++
				continue
			}
		}

		subTok := strings.TrimSpace(mc.SubToken)
		if subTok == "" {
			subTok, _ = crypto.RandomTokenHex(16)
		} else if _, dupErr := store.GetClientBySubToken(ctx, subTok); dupErr == nil {
			subTok, _ = crypto.RandomTokenHex(16)
		}

		maxDev := mc.MaxDevices
		if maxDev <= 0 {
			maxDev = 1
		}
		clientID, err := store.CreateClient(ctx, &models.Client{
			AdminID:           opts.AdminID,
			InboundID:         bindings[0].inb.ID,
			GroupID:           targetGroupID,
			Note:              mc.Note,
			EmailOrName:       mc.Username,
			SubToken:          subTok,
			ConfigJSON:        bindings[0].configJSON,
			TrafficLimitBytes: mc.TrafficLimitBytes,
			TrafficUsedBytes:  mc.TrafficUsedBytes,
			ExpiryTime:        mc.ExpiryTime,
			OnHold:            mc.OnHold,
			OnHoldDurationSec: mc.OnHoldDurationSec,
			MaxDevices:        maxDev,
			Enabled:           mc.Enabled,
		})
		if err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("create client %s: %v", mc.Username, err))
			continue
		}
		affectedNodeSet[bindings[0].inb.NodeID] = true

		for idx := 1; idx < len(bindings); idx++ {
			b := bindings[idx]
			if _, err := store.UpsertClientInbound(ctx, &models.ClientInbound{
				ClientID:   clientID,
				InboundID:  b.inb.ID,
				ConfigJSON: b.configJSON,
				Enabled:    mc.Enabled,
			}); err != nil {
				report.Errors = append(report.Errors, fmt.Sprintf("attach inbound %s for %s: %v", b.inb.Tag, mc.Username, err))
			} else {
				affectedNodeSet[b.inb.NodeID] = true
			}
		}
		report.ClientsImported++
	}

	for nid := range affectedNodeSet {
		report.AffectedNodeIDs = append(report.AffectedNodeIDs, nid)
	}
	return report, nil
}

func resolveBindingConfig(
	ctx context.Context,
	targetInb *models.Inbound,
	src *MigratedClientInbound,
	username string,
	maxDevices int,
	genConfig ConfigGeneratorFunc,
) string {
	if src != nil {
		switch targetInb.Protocol {
		case "vless", "vmess":
			uid := strings.TrimSpace(src.UUID)
			if uid != "" {
				inbSet, _ := xray.ParseInboundSettings([]byte(targetInb.SettingsJSON))
				flow := ""
				if targetInb.Protocol == "vless" {
					rawFlow := src.Flow
					if rawFlow == "" {
						rawFlow = inbSet.Flow
					}
					flow = xray.EffectiveFlowWithSecurity("vless", inbSet.Stream.Network, inbSet.Stream.Security, rawFlow)
				}
				raw, _ := json.Marshal(xray.ClientConfig{UUID: uid, Flow: flow})
				return string(raw)
			}
		case "trojan", "shadowsocks", "hysteria2":
			if strings.TrimSpace(src.Password) != "" {
				raw, _ := json.Marshal(xray.ClientConfig{Password: strings.TrimSpace(src.Password)})
				return string(raw)
			}
		}
	}
	if genConfig != nil {
		if cfg, err := genConfig(ctx, targetInb, username, maxDevices); err == nil && cfg != "" {
			return cfg
		}
	}
	if targetInb.Protocol == "vless" || targetInb.Protocol == "vmess" {
		raw, _ := json.Marshal(xray.ClientConfig{UUID: uuid.NewString()})
		return string(raw)
	}
	pwd, _ := crypto.RandomPassword(20)
	raw, _ := json.Marshal(xray.ClientConfig{Password: pwd})
	return string(raw)
}
