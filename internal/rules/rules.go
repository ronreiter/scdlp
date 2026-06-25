// Package rules is the SQLite-backed allow/deny rule store.
package rules

import (
	"database/sql"
	_ "embed"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

type FileKeyKind string

const (
	FKPath     FileKeyKind = "path"
	FKCategory FileKeyKind = "category"
	// FKAny is a global file key: the rule applies to every protected file,
	// regardless of path or category. Used by signer (codesign) rules so a
	// single approval covers all secrets.
	FKAny FileKeyKind = "any"
)

type IdentityKind string

const (
	IKChain   IdentityKind = "chain"
	IKExeOnly IdentityKind = "exe-only"
	// IKCodesign matches on the code-signing team of the leaf executable
	// (identity_key is "TEAM:<TeamIdentifier>"). It survives binary updates —
	// the team id is constant even as the binary's path and hash change.
	IKCodesign IdentityKind = "codesign"
)

type Verdict string

const (
	VerdictAllow Verdict = "allow"
	VerdictDeny  Verdict = "deny"
)

type Rule struct {
	ID           int64
	FileKey      string
	FileKeyKind  FileKeyKind
	IdentityKey  string
	IdentityKind IdentityKind
	Verdict      Verdict
	CreatedAt    int64
	CreatedBy    string
	ExpiresAt    *int64
	Note         string
}

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

// migrate upgrades a legacy rules table whose CHECK constraints predate the
// 'any' file kind and 'codesign' identity kind. SQLite can't ALTER a CHECK, so
// the table is rebuilt without the now-redundant kind constraints (the Go enums
// are the source of truth). Existing rows are preserved.
func migrate(db *sql.DB) error {
	var ddl string
	err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='rules'`).Scan(&ddl)
	if err != nil {
		return err
	}
	if !strings.Contains(ddl, "identity_kind IN") {
		return nil // already constraint-free (current schema)
	}
	_, err = db.Exec(`
		ALTER TABLE rules RENAME TO rules_legacy;
		CREATE TABLE rules (
		    id              INTEGER PRIMARY KEY,
		    file_key        TEXT NOT NULL,
		    file_key_kind   TEXT NOT NULL,
		    identity_key    TEXT NOT NULL,
		    identity_kind   TEXT NOT NULL,
		    verdict         TEXT NOT NULL CHECK (verdict IN ('allow','deny')),
		    created_at      INTEGER NOT NULL,
		    created_by      TEXT NOT NULL,
		    expires_at      INTEGER,
		    note            TEXT
		);
		INSERT INTO rules SELECT * FROM rules_legacy;
		DROP TABLE rules_legacy;
		CREATE UNIQUE INDEX IF NOT EXISTS rules_lookup_idx
		    ON rules (file_key, file_key_kind, identity_key, identity_kind);`)
	return err
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Insert(r Rule) (int64, error) {
	if r.CreatedAt == 0 {
		r.CreatedAt = time.Now().Unix()
	}
	res, err := s.db.Exec(`
		INSERT INTO rules (file_key, file_key_kind, identity_key, identity_kind,
		                   verdict, created_at, created_by, expires_at, note)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.FileKey, string(r.FileKeyKind), r.IdentityKey, string(r.IdentityKind),
		string(r.Verdict), r.CreatedAt, r.CreatedBy, r.ExpiresAt, r.Note,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

type LookupKey struct {
	PathKey     string
	CategoryKey string
	ChainKey    string
	ExeKey      string
	SignerKey   string // "TEAM:<id>" of the leaf exe, for codesign rules ("" if unsigned)
	Now         int64
}

func (s *Store) Lookup(k LookupKey) (*Rule, error) {
	// A 'codesign' rule with file_key_kind 'any' is global: it matches every
	// file. Most-specific wins: path beats category beats any; chain beats
	// exe-only beats codesign. An empty SignerKey can never match a stored
	// signer key (every signer rule has a non-empty "TEAM:" key).
	row := s.db.QueryRow(`
		SELECT id, file_key, file_key_kind, identity_key, identity_kind,
		       verdict, created_at, created_by, expires_at, COALESCE(note,'')
		  FROM rules
		 WHERE ((file_key_kind = 'path'     AND file_key = ?)
		     OR (file_key_kind = 'category' AND file_key = ?)
		     OR (file_key_kind = 'any'))
		   AND ((identity_kind = 'chain'    AND identity_key = ?)
		     OR (identity_kind = 'exe-only' AND identity_key = ?)
		     OR (identity_kind = 'codesign' AND identity_key = ? AND ? <> ''))
		   AND (expires_at IS NULL OR expires_at > ?)
		 ORDER BY
		   CASE file_key_kind WHEN 'path' THEN 0 WHEN 'category' THEN 1 ELSE 2 END,
		   CASE identity_kind WHEN 'chain' THEN 0 WHEN 'exe-only' THEN 1 ELSE 2 END
		 LIMIT 1`,
		k.PathKey, k.CategoryKey, k.ChainKey, k.ExeKey, k.SignerKey, k.SignerKey, k.Now,
	)
	var r Rule
	var exp sql.NullInt64
	err := row.Scan(&r.ID, &r.FileKey, &r.FileKeyKind, &r.IdentityKey, &r.IdentityKind,
		&r.Verdict, &r.CreatedAt, &r.CreatedBy, &exp, &r.Note)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if exp.Valid {
		v := exp.Int64
		r.ExpiresAt = &v
	}
	return &r, nil
}

type ListFilter struct {
	Verdict Verdict
}

func (s *Store) List(f ListFilter) ([]Rule, error) {
	q := `SELECT id, file_key, file_key_kind, identity_key, identity_kind,
	             verdict, created_at, created_by, expires_at, COALESCE(note,'')
	        FROM rules`
	args := []any{}
	if f.Verdict != "" {
		q += ` WHERE verdict = ?`
		args = append(args, string(f.Verdict))
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var r Rule
		var exp sql.NullInt64
		if err := rows.Scan(&r.ID, &r.FileKey, &r.FileKeyKind, &r.IdentityKey, &r.IdentityKind,
			&r.Verdict, &r.CreatedAt, &r.CreatedBy, &exp, &r.Note); err != nil {
			return nil, err
		}
		if exp.Valid {
			v := exp.Int64
			r.ExpiresAt = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) Revoke(id int64) error {
	_, err := s.db.Exec(`DELETE FROM rules WHERE id = ?`, id)
	return err
}
