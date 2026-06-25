package rules

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// TestMigrate_LegacyCheckConstraint seeds a DB with the pre-signer schema (which
// CHECK-constrained the kind columns) plus a row, then Opens it and confirms the
// constraint is dropped (a codesign rule inserts) and the old row survives.
func TestMigrate_LegacyCheckConstraint(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "rules.db")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`
		CREATE TABLE rules (
		    id INTEGER PRIMARY KEY,
		    file_key TEXT NOT NULL,
		    file_key_kind TEXT NOT NULL CHECK (file_key_kind IN ('path','category')),
		    identity_key TEXT NOT NULL,
		    identity_kind TEXT NOT NULL CHECK (identity_kind IN ('chain','exe-only')),
		    verdict TEXT NOT NULL CHECK (verdict IN ('allow','deny')),
		    created_at INTEGER NOT NULL, created_by TEXT NOT NULL,
		    expires_at INTEGER, note TEXT);
		INSERT INTO rules (file_key, file_key_kind, identity_key, identity_kind, verdict, created_at, created_by)
		    VALUES ('/x/.env','path','chainOld','chain','allow',1,'user');`)
	if err != nil {
		t.Fatal(err)
	}
	raw.Close()

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open (migrate) failed: %v", err)
	}
	defer s.Close()

	// New kinds now insert without tripping the old CHECK.
	if _, err := s.Insert(Rule{
		FileKey: "*", FileKeyKind: FKAny,
		IdentityKey: "TEAM:Q6L2SF6YDW", IdentityKind: IKCodesign,
		Verdict: VerdictAllow, CreatedBy: "prompt",
	}); err != nil {
		t.Fatalf("codesign insert should succeed after migration: %v", err)
	}
	// The legacy row survived the rebuild.
	got, err := s.Lookup(LookupKey{PathKey: "/x/.env", ChainKey: "chainOld", Now: time.Now().Unix()})
	if err != nil || got == nil || got.Verdict != VerdictAllow {
		t.Fatalf("legacy row must survive migration, got %+v err=%v", got, err)
	}
}

func openTest(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "rules.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestStore_InsertAndLookup_Path(t *testing.T) {
	s := openTest(t)
	r := Rule{
		FileKey: "/Users/alice/.aws/credentials", FileKeyKind: FKPath,
		IdentityKey: "abc", IdentityKind: IKChain,
		Verdict: VerdictAllow, CreatedBy: "user-prompt",
	}
	if _, err := s.Insert(r); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	got, err := s.Lookup(LookupKey{
		PathKey: "/Users/alice/.aws/credentials", CategoryKey: "aws-credentials",
		ChainKey: "abc", ExeKey: "EXE:xyz", Now: time.Now().Unix(),
	})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if got == nil || got.Verdict != VerdictAllow {
		t.Fatalf("expected allow rule, got %+v", got)
	}
}

func TestStore_Lookup_PathBeatsCategory(t *testing.T) {
	s := openTest(t)
	if _, err := s.Insert(Rule{
		FileKey: "aws-credentials", FileKeyKind: FKCategory,
		IdentityKey: "abc", IdentityKind: IKChain,
		Verdict: VerdictDeny, CreatedBy: "user",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Insert(Rule{
		FileKey: "/Users/alice/.aws/credentials", FileKeyKind: FKPath,
		IdentityKey: "abc", IdentityKind: IKChain,
		Verdict: VerdictAllow, CreatedBy: "user",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Lookup(LookupKey{
		PathKey: "/Users/alice/.aws/credentials", CategoryKey: "aws-credentials",
		ChainKey: "abc", ExeKey: "EXE:zzz", Now: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Verdict != VerdictAllow || got.FileKeyKind != FKPath {
		t.Fatalf("path-specific allow should win, got %+v", got)
	}
}

func TestStore_Lookup_ExpiredIgnored(t *testing.T) {
	s := openTest(t)
	exp := time.Now().Add(-time.Hour).Unix()
	if _, err := s.Insert(Rule{
		FileKey: "aws-credentials", FileKeyKind: FKCategory,
		IdentityKey: "abc", IdentityKind: IKChain,
		Verdict: VerdictAllow, ExpiresAt: &exp, CreatedBy: "user",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Lookup(LookupKey{
		CategoryKey: "aws-credentials", ChainKey: "abc",
		Now: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("expired rule must not match, got %+v", got)
	}
}

func TestStore_Lookup_GlobalSigner_MatchesAnyFile(t *testing.T) {
	s := openTest(t)
	// One global signer allow — should cover any path/category.
	if _, err := s.Insert(Rule{
		FileKey: "*", FileKeyKind: FKAny,
		IdentityKey: "TEAM:Q6L2SF6YDW", IdentityKind: IKCodesign,
		Verdict: VerdictAllow, CreatedBy: "prompt", Note: "Anthropic PBC",
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, cat string }{
		{"/Users/a/.aws/credentials", "aws-credentials"},
		{"/Users/a/proj/.env", "dotenv"},
		{"/Users/a/.ssh/id_ed25519", "ssh-key"},
	} {
		got, err := s.Lookup(LookupKey{
			PathKey: tc.path, CategoryKey: tc.cat,
			ChainKey: "nomatch", ExeKey: "EXE:nomatch",
			SignerKey: "TEAM:Q6L2SF6YDW", Now: time.Now().Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.Verdict != VerdictAllow || got.IdentityKind != IKCodesign {
			t.Fatalf("signer rule should match %s, got %+v", tc.path, got)
		}
	}
}

func TestStore_Lookup_Signer_EmptyKeyNeverMatches(t *testing.T) {
	s := openTest(t)
	if _, err := s.Insert(Rule{
		FileKey: "*", FileKeyKind: FKAny,
		IdentityKey: "TEAM:Q6L2SF6YDW", IdentityKind: IKCodesign,
		Verdict: VerdictAllow, CreatedBy: "prompt",
	}); err != nil {
		t.Fatal(err)
	}
	// An unsigned binary presents an empty SignerKey: it must not match.
	got, err := s.Lookup(LookupKey{
		PathKey: "/Users/a/proj/.env", CategoryKey: "dotenv",
		ChainKey: "x", ExeKey: "EXE:y", SignerKey: "", Now: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("empty signer key must not match a signer rule, got %+v", got)
	}
}

func TestStore_Lookup_SpecificBeatsGlobalSigner(t *testing.T) {
	s := openTest(t)
	// Global signer ALLOW + a path/chain DENY for the same access.
	if _, err := s.Insert(Rule{
		FileKey: "*", FileKeyKind: FKAny,
		IdentityKey: "TEAM:Q6L2SF6YDW", IdentityKind: IKCodesign,
		Verdict: VerdictAllow, CreatedBy: "prompt",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Insert(Rule{
		FileKey: "/Users/a/proj/.env", FileKeyKind: FKPath,
		IdentityKey: "chainX", IdentityKind: IKChain,
		Verdict: VerdictDeny, CreatedBy: "prompt",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Lookup(LookupKey{
		PathKey: "/Users/a/proj/.env", CategoryKey: "dotenv",
		ChainKey: "chainX", ExeKey: "EXE:z",
		SignerKey: "TEAM:Q6L2SF6YDW", Now: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Verdict != VerdictDeny || got.FileKeyKind != FKPath {
		t.Fatalf("specific path/chain rule must win over global signer, got %+v", got)
	}
}

func TestStore_ListAndRevoke(t *testing.T) {
	s := openTest(t)
	id, err := s.Insert(Rule{
		FileKey: "aws-credentials", FileKeyKind: FKCategory,
		IdentityKey: "abc", IdentityKind: IKChain,
		Verdict: VerdictAllow, CreatedBy: "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	all, err := s.List(ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].ID != id {
		t.Fatalf("List returned %+v", all)
	}
	if err := s.Revoke(id); err != nil {
		t.Fatal(err)
	}
	all, _ = s.List(ListFilter{})
	if len(all) != 0 {
		t.Fatalf("expected no rules after revoke, got %d", len(all))
	}
}
