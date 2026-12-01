package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// CopyDatabase writes a consistent copy of the database at src to dst with
// VACUUM INTO on a read-only connection: the live database (and a server
// using it) is not changed. Used by the upgrade preflight, which migrates
// and checks the copy with the new release before anything is installed.
func CopyDatabase(ctx context.Context, src, dst string) error {
	db, err := sql.Open("sqlite", "file:"+src+"?mode=ro&_pragma=busy_timeout(10000)")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", dst); err != nil {
		return fmt.Errorf("copying the database: %w", err)
	}
	return nil
}

// SchemaObjects returns name → SQL of every table, index and trigger of the
// database at path (opened read-only), to count what migrations changed.
func SchemaObjects(ctx context.Context, path string) (map[string]string, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT type || ' ' || name, COALESCE(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// IntegrityCheck runs SQLite's integrity_check and foreign_key_check on the
// database at path (read-only): problems is empty when the file is sound;
// fkViolations counts rows whose references point nowhere.
func IntegrityCheck(ctx context.Context, path string) (problems []string, fkViolations int, err error) {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return nil, 0, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if !strings.EqualFold(r, "ok") {
			problems = append(problems, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	fk, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return problems, 0, err
	}
	defer fk.Close()
	for fk.Next() {
		fkViolations++
	}
	return problems, fkViolations, fk.Err()
}
