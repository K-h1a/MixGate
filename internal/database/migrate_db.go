package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

var TopologicalTables = []string{
	"settings",
	"admins",
	"nodes",
	"enrollment_tokens",
	"node_panels",
	"federation_keys",
	"client_groups",
	"inbounds",
	"inbound_hosts",
	"outbounds",
	"routing_rules",
	"tunnels",
	"clients",
	"client_inbounds",
	"remote_client_bindings",
	"traffic_history",
	"audit_logs",
	"api_keys",
	"webhooks",
	"notification_logs",
}

var tablesWithSerialID = map[string]bool{
	"admins":                 true,
	"nodes":                  true,
	"enrollment_tokens":      true,
	"node_panels":            true,
	"federation_keys":        true,
	"client_groups":          true,
	"inbounds":               true,
	"outbounds":              true,
	"routing_rules":          true,
	"tunnels":                true,
	"clients":                true,
	"client_inbounds":        true,
	"remote_client_bindings": true,
	"traffic_history":        true,
	"audit_logs":             true,
	"api_keys":               true,
	"webhooks":               true,
	"notification_logs":      true,
}

type MigrationReport struct {
	FromEngine string           `json:"from_engine"`
	ToEngine   string           `json:"to_engine"`
	Tables     map[string]int64 `json:"tables"`
	TotalRows  int64            `json:"total_rows"`
}

func MigrateDatabase(ctx context.Context, src, dst *Store) (*MigrationReport, error) {
	if src == nil || dst == nil {
		return nil, fmt.Errorf("source and destination stores are required")
	}
	report := &MigrationReport{
		FromEngine: src.Engine(),
		ToEngine:   dst.Engine(),
		Tables:     make(map[string]int64, len(TopologicalTables)),
	}

	tableSharedCols := make(map[string][]string, len(TopologicalTables))
	for _, tbl := range TopologicalTables {
		srcCols, err := storeTableColumns(ctx, src, tbl)
		if err != nil {
			return nil, fmt.Errorf("inspect source columns %s: %w", tbl, err)
		}
		dstCols, err := storeTableColumns(ctx, dst, tbl)
		if err != nil {
			return nil, fmt.Errorf("inspect target columns %s: %w", tbl, err)
		}
		tableSharedCols[tbl] = intersectColumns(srcCols, dstCols)
	}

	tx, err := dst.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin target migration tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for i := len(TopologicalTables) - 1; i >= 0; i-- {
		tbl := TopologicalTables[i]
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+quoteIdent(tbl)); err != nil {
			return nil, fmt.Errorf("clear target table %s: %w", tbl, err)
		}
	}

	for _, tbl := range TopologicalTables {
		shared := tableSharedCols[tbl]
		if len(shared) == 0 {
			report.Tables[tbl] = 0
			continue
		}

		quotedCols := make([]string, len(shared))
		placeholders := make([]string, len(shared))
		for i, c := range shared {
			quotedCols[i] = quoteIdent(c)
			placeholders[i] = "?"
		}

		selectQ := fmt.Sprintf("SELECT %s FROM %s", strings.Join(quotedCols, ", "), quoteIdent(tbl))
		rows, err := src.db.QueryContext(ctx, selectQ)
		if err != nil {
			return nil, fmt.Errorf("read source table %s: %w", tbl, err)
		}

		insertQ := TranslateQuery(dst.Engine(), fmt.Sprintf(
			"INSERT INTO %s (%s) VALUES (%s)",
			quoteIdent(tbl),
			strings.Join(quotedCols, ", "),
			strings.Join(placeholders, ", "),
		))

		var copied int64
		for rows.Next() {
			rawVals := make([]any, len(shared))
			scanPtrs := make([]any, len(shared))
			for i := range rawVals {
				scanPtrs[i] = &rawVals[i]
			}
			if err := rows.Scan(scanPtrs...); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("scan source row %s: %w", tbl, err)
			}
			for i, v := range rawVals {
				if b, ok := v.([]byte); ok {
					rawVals[i] = string(b)
				}
			}
			if _, err := tx.ExecContext(ctx, insertQ, rawVals...); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("insert target row %s: %w", tbl, err)
			}
			copied++
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("iterate source table %s: %w", tbl, err)
		}
		_ = rows.Close()

		var dstCount int64
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(1) FROM "+quoteIdent(tbl)).Scan(&dstCount); err != nil {
			return nil, fmt.Errorf("verify row count %s: %w", tbl, err)
		}
		if dstCount != copied {
			return nil, fmt.Errorf("row count mismatch on %s: copied %d got %d", tbl, copied, dstCount)
		}

		if dst.Engine() == EnginePostgres && tablesWithSerialID[tbl] {
			seqStmt := fmt.Sprintf(
				"SELECT setval(pg_get_serial_sequence('%s', 'id'), COALESCE((SELECT MAX(id) FROM %s), 1), (SELECT COUNT(1) > 0 FROM %s))",
				tbl, quoteIdent(tbl), quoteIdent(tbl),
			)
			if _, err := tx.ExecContext(ctx, seqStmt); err != nil {
				return nil, fmt.Errorf("reset postgres sequence for %s: %w", tbl, err)
			}
		}

		report.Tables[tbl] = copied
		report.TotalRows += copied
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit database migration: %w", err)
	}
	return report, nil
}

func storeTableColumns(ctx context.Context, s *Store, table string) ([]string, error) {
	if s.Engine() == EnginePostgres {
		rows, err := s.db.QueryContext(ctx, `
			SELECT column_name
			FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1
			ORDER BY ordinal_position ASC
		`, table)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		cols := make([]string, 0)
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return nil, err
			}
			cols = append(cols, name)
		}
		return cols, rows.Err()
	}

	rows, err := s.db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", quoteIdent(table)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := make([]string, 0)
	for rows.Next() {
		var cid, notNull, pk int
		var colName, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols = append(cols, colName)
	}
	return cols, rows.Err()
}

func intersectColumns(a, b []string) []string {
	setB := make(map[string]bool, len(b))
	for _, c := range b {
		setB[c] = true
	}
	out := make([]string, 0, len(a))
	for _, c := range a {
		if setB[c] {
			out = append(out, c)
		}
	}
	return out
}
