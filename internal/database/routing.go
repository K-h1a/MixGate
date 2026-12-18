package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"mixgate/internal/models"
)

const routingRuleSelectQuery = `
	SELECT
		r.id, r.node_id, n.name,
		r.inbound_id, i.tag, i.protocol, i.engine,
		r.outbound_id, COALESCE(o.tag, ''), COALESCE(o.protocol, ''),
		r.use_warp, r.warp_outbound_id, COALESCE(wo.tag, ''),
		r.warp_mode, r.warp_domains_json,
		r.ip_blacklist_json, r.ip_whitelist_json,
		r.whitelist_mode, r.block_private_ips,
		r.enabled, r.created_at, r.updated_at
	FROM routing_rules r
	JOIN nodes n ON n.id = r.node_id
	JOIN inbounds i ON i.id = r.inbound_id
	LEFT JOIN outbounds o ON o.id = r.outbound_id
	LEFT JOIN outbounds wo ON wo.id = r.warp_outbound_id
`

func (s *Store) UpsertRoutingRule(ctx context.Context, rule *models.RoutingRule) (*models.RoutingRule, error) {
	warpDomainsJSON, err := marshalStringSlice(rule.WARPDomains)
	if err != nil {
		return nil, err
	}
	blacklistJSON, err := marshalStringSlice(rule.IPBlacklist)
	if err != nil {
		return nil, err
	}
	whitelistJSON, err := marshalStringSlice(rule.IPWhitelist)
	if err != nil {
		return nil, err
	}

	warpMode := rule.WARPMode
	if warpMode == "" {
		warpMode = "all"
	}
	wlMode := rule.WhitelistMode
	if wlMode == "" {
		wlMode = "direct_bypass"
	}

	now := time.Now().UTC().Format(time.RFC3339)

	existing, err := s.GetRoutingRuleByInboundID(ctx, rule.InboundID)
	if err == nil && existing != nil {
		rule.ID = existing.ID
		return s.UpdateRoutingRule(ctx, rule)
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO routing_rules (
			node_id, inbound_id, outbound_id, use_warp, warp_outbound_id,
			warp_mode, warp_domains_json, ip_blacklist_json, ip_whitelist_json,
			whitelist_mode, block_private_ips, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		rule.NodeID, rule.InboundID, nullableInt64(rule.OutboundID),
		boolToInt(rule.UseWARP), nullableInt64(rule.WARPOutboundID),
		warpMode, warpDomainsJSON, blacklistJSON, whitelistJSON,
		wlMode, boolToInt(rule.BlockPrivateIPs), boolToInt(rule.Enabled),
		now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert routing rule: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetRoutingRuleByID(ctx, id)
}

func (s *Store) GetRoutingRuleByID(ctx context.Context, id int64) (*models.RoutingRule, error) {
	row := s.db.QueryRowContext(ctx, routingRuleSelectQuery+" WHERE r.id = ?", id)
	return scanRoutingRule(row)
}

func (s *Store) GetRoutingRuleByInboundID(ctx context.Context, inboundID int64) (*models.RoutingRule, error) {
	row := s.db.QueryRowContext(ctx, routingRuleSelectQuery+" WHERE r.inbound_id = ?", inboundID)
	return scanRoutingRule(row)
}

func (s *Store) ListRoutingRules(ctx context.Context, nodeID int64, inboundID int64) ([]models.RoutingRule, error) {
	q := routingRuleSelectQuery
	conds := make([]string, 0, 2)
	args := make([]any, 0, 2)
	if nodeID > 0 {
		conds = append(conds, "r.node_id = ?")
		args = append(args, nodeID)
	}
	if inboundID > 0 {
		conds = append(conds, "r.inbound_id = ?")
		args = append(args, inboundID)
	}
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY r.id ASC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list routing rules: %w", err)
	}
	defer rows.Close()

	list := make([]models.RoutingRule, 0)
	for rows.Next() {
		item, err := scanRoutingRule(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *item)
	}
	return list, rows.Err()
}

func (s *Store) UpdateRoutingRule(ctx context.Context, rule *models.RoutingRule) (*models.RoutingRule, error) {
	warpDomainsJSON, err := marshalStringSlice(rule.WARPDomains)
	if err != nil {
		return nil, err
	}
	blacklistJSON, err := marshalStringSlice(rule.IPBlacklist)
	if err != nil {
		return nil, err
	}
	whitelistJSON, err := marshalStringSlice(rule.IPWhitelist)
	if err != nil {
		return nil, err
	}

	warpMode := rule.WARPMode
	if warpMode == "" {
		warpMode = "all"
	}
	wlMode := rule.WhitelistMode
	if wlMode == "" {
		wlMode = "direct_bypass"
	}

	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		UPDATE routing_rules
		SET node_id = ?, inbound_id = ?, outbound_id = ?, use_warp = ?, warp_outbound_id = ?,
			warp_mode = ?, warp_domains_json = ?, ip_blacklist_json = ?, ip_whitelist_json = ?,
			whitelist_mode = ?, block_private_ips = ?, enabled = ?, updated_at = ?
		WHERE id = ?
	`,
		rule.NodeID, rule.InboundID, nullableInt64(rule.OutboundID),
		boolToInt(rule.UseWARP), nullableInt64(rule.WARPOutboundID),
		warpMode, warpDomainsJSON, blacklistJSON, whitelistJSON,
		wlMode, boolToInt(rule.BlockPrivateIPs), boolToInt(rule.Enabled),
		now, rule.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("update routing rule: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrNotFound
	}
	return s.GetRoutingRuleByID(ctx, rule.ID)
}

func (s *Store) DeleteRoutingRule(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM routing_rules WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete routing rule: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanRoutingRule(scanner rowScanner) (*models.RoutingRule, error) {
	var r models.RoutingRule
	var outboundID sql.NullInt64
	var warpOutboundID sql.NullInt64
	var useWarpInt int
	var blockPrivateInt int
	var enabledInt int
	var warpDomainsRaw string
	var blacklistRaw string
	var whitelistRaw string
	var createdRaw string
	var updatedRaw string

	err := scanner.Scan(
		&r.ID, &r.NodeID, &r.NodeName,
		&r.InboundID, &r.InboundTag, &r.InboundProtocol, &r.InboundEngine,
		&outboundID, &r.OutboundTag, &r.OutboundProtocol,
		&useWarpInt, &warpOutboundID, &r.WARPOutboundTag,
		&r.WARPMode, &warpDomainsRaw,
		&blacklistRaw, &whitelistRaw,
		&r.WhitelistMode, &blockPrivateInt,
		&enabledInt, &createdRaw, &updatedRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan routing rule: %w", err)
	}

	if outboundID.Valid {
		v := outboundID.Int64
		r.OutboundID = &v
	}
	if warpOutboundID.Valid {
		v := warpOutboundID.Int64
		r.WARPOutboundID = &v
	}
	r.UseWARP = useWarpInt == 1
	r.BlockPrivateIPs = blockPrivateInt == 1
	r.Enabled = enabledInt == 1
	r.WARPDomains = unmarshalStringSlice(warpDomainsRaw)
	r.IPBlacklist = unmarshalStringSlice(blacklistRaw)
	r.IPWhitelist = unmarshalStringSlice(whitelistRaw)
	r.CreatedAt = parseSQLiteTime(createdRaw)
	r.UpdatedAt = parseSQLiteTime(updatedRaw)

	return &r, nil
}

func nullableInt64(p *int64) any {
	if p == nil || *p <= 0 {
		return nil
	}
	return *p
}

func marshalStringSlice(items []string) (string, error) {
	if items == nil {
		items = []string{}
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "[]", err
	}
	return string(raw), nil
}

func unmarshalStringSlice(raw string) []string {
	var out []string
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}
