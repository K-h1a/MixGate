package database

import (
	"context"
	"database/sql"
	"regexp"
	"strconv"
	"strings"
)

const (
	EngineSQLite   = "sqlite"
	EnginePostgres = "postgres"
)

var (
	reAutoInc        = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b`)
	reDefaultCurTS   = regexp.MustCompile(`(?i)\bDEFAULT\s+CURRENT_TIMESTAMP\b`)
	reDateTimeType   = regexp.MustCompile(`(?i)\bDATETIME\b`)
	reRealType       = regexp.MustCompile(`(?i)\bREAL\b`)
	reInsertOrIgnore = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+IGNORE\s+INTO\b`)
	reInsertOrRepl   = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+REPLACE\s+INTO\b`)
	rePragmaStmt     = regexp.MustCompile(`(?i)^\s*PRAGMA\b`)
)

func NormalizeEngine(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "postgres", "postgresql", "pg":
		return EnginePostgres
	default:
		return EngineSQLite
	}
}

func TranslatePlaceholdersToPostgres(query string) string {
	var b strings.Builder
	b.Grow(len(query) + 16)
	idx := 1
	inSingle := false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if ch == '\'' {
			b.WriteByte(ch)
			if inSingle && i+1 < len(query) && query[i+1] == '\'' {
				b.WriteByte(query[i+1])
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if ch == '?' && !inSingle {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func TranslateQuery(engine, query string) string {
	if NormalizeEngine(engine) != EnginePostgres {
		return query
	}
	q := query
	if reInsertOrIgnore.MatchString(q) {
		q = reInsertOrIgnore.ReplaceAllString(q, "INSERT INTO")
		trimmed := strings.TrimRight(strings.TrimSpace(q), ";")
		if !strings.Contains(strings.ToUpper(trimmed), "ON CONFLICT") {
			q = trimmed + " ON CONFLICT DO NOTHING"
		}
	}
	if reInsertOrRepl.MatchString(q) {
		q = reInsertOrRepl.ReplaceAllString(q, "INSERT INTO")
	}
	return TranslatePlaceholdersToPostgres(q)
}

func SplitSQLStatements(raw string) []string {
	var stmts []string
	var cur strings.Builder
	inSingle := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == '\'' {
			cur.WriteByte(ch)
			if inSingle && i+1 < len(raw) && raw[i+1] == '\'' {
				cur.WriteByte(raw[i+1])
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if ch == ';' && !inSingle {
			s := strings.TrimSpace(cur.String())
			if s != "" {
				stmts = append(stmts, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if rest := strings.TrimSpace(cur.String()); rest != "" {
		stmts = append(stmts, rest)
	}
	return stmts
}

func TranslateDDLToPostgres(raw string) []string {
	rawStmts := SplitSQLStatements(raw)
	out := make([]string, 0, len(rawStmts))
	for _, stmt := range rawStmts {
		s := strings.TrimSpace(stmt)
		if s == "" || rePragmaStmt.MatchString(s) {
			continue
		}
		s = reAutoInc.ReplaceAllString(s, "BIGSERIAL PRIMARY KEY")
		s = reDefaultCurTS.ReplaceAllString(s, `DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))`)
		s = reDateTimeType.ReplaceAllString(s, "TEXT")
		s = reRealType.ReplaceAllString(s, "DOUBLE PRECISION")
		if reInsertOrIgnore.MatchString(s) {
			s = reInsertOrIgnore.ReplaceAllString(s, "INSERT INTO")
			if !strings.Contains(strings.ToUpper(s), "ON CONFLICT") {
				s = s + " ON CONFLICT DO NOTHING"
			}
		}
		out = append(out, s)
	}
	return out
}

func (s *Store) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, TranslateQuery(s.engine, query), args...)
}

func (s *Store) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return s.db.QueryContext(ctx, TranslateQuery(s.engine, query), args...)
}

func (s *Store) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return s.db.QueryRowContext(ctx, TranslateQuery(s.engine, query), args...)
}

func (s *Store) insertID(ctx context.Context, query string, args ...any) (int64, error) {
	if s.engine == EnginePostgres {
		q := strings.TrimRight(strings.TrimSpace(TranslateQuery(s.engine, query)), ";")
		if !strings.Contains(strings.ToUpper(q), "RETURNING") {
			q += " RETURNING id"
		}
		var id int64
		if err := s.db.QueryRowContext(ctx, q, args...).Scan(&id); err != nil {
			return 0, err
		}
		return id, nil
	}
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) txExec(ctx context.Context, tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	return tx.ExecContext(ctx, TranslateQuery(s.engine, query), args...)
}

func (s *Store) txQueryRow(ctx context.Context, tx *sql.Tx, query string, args ...any) *sql.Row {
	return tx.QueryRowContext(ctx, TranslateQuery(s.engine, query), args...)
}
