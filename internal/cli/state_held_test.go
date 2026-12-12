// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/audit"
	"github.com/heliopsy/scrim/internal/auditlog"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/state/sqlite"
)

// holdState opens the SQLite state at path and keeps it open, holding its
// process lock the way a running daemon does, until the test ends.
func holdState(t *testing.T, path string) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(context.Background(), path, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// TestAuditLogWhileDaemonHoldsState covers "Read-only commands work while
// the daemon runs": `scrim audit log` reads the SQLite state a running
// daemon holds instead of failing on its lock.
func TestAuditLogWhileDaemonHoldsState(t *testing.T) {
	env := isolatedEnv(t)
	s := holdState(t, strings.TrimPrefix(env[4], "SCRIM_STATE_SQLITE_PATH="))
	err := s.Update(context.Background(), func(tx state.Tx) error {
		return tx.AppendAudit(context.Background(), &audit.Entry{Action: "decision", Agent: policy.Agent{ID: "held-agent"},
			Effect: policy.Ask, Time: time.Now().UTC(), RequestID: "held-1"})
	})
	if err != nil {
		t.Fatal(err)
	}
	e, out, errb := newEnv(env...)
	if code := Run(context.Background(), e, []string{"audit", "log", "-o", "json"}); code != 0 {
		t.Fatalf("audit log with the daemon holding the state: exit %d: %s", code, errb.String())
	}
	var p auditlog.Page
	if err := json.Unmarshal(out.Bytes(), &p); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(p.Entries) != 1 || p.Entries[0].RequestID != "held-1" {
		t.Fatalf("entries = %+v", p.Entries)
	}
}

// TestCatalogWhileDaemonHoldsState covers "Read-only commands work while the
// daemon runs": the catalog commands read store listings and labels without
// the state backend, so a running daemon holding the SQLite state neither
// fails them nor makes bulk entries silently disappear.
func TestCatalogWhileDaemonHoldsState(t *testing.T) {
	env := isolatedEnv(t)
	holdState(t, strings.TrimPrefix(env[4], "SCRIM_STATE_SQLITE_PATH="))
	t.Setenv("SCRIMHLD_PROD_TOKEN", "hld-"+strings.Repeat("v", 20))
	p := filepath.Join(t.TempDir(), "config.yaml")
	body := "apiVersion: " + config.APIVersion + "\nkind: Config\n" + `stores:
  hldenv:
    kind: env
    prefix: SCRIMHLD_
catalog:
  entries:
    tok:
      ref: hldenv://SCRIMHLD_PROD_TOKEN
      hosts: [api.example.test]
    bulk:
      prefix: hldenv://SCRIMHLD_PROD_TOKEN/*
      template: SCRIM_HLD_{NAME}
      hosts: [api.example.test]
`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	e, out, errb := newEnv(env...)
	if code := Run(context.Background(), e, []string{"--config", p, "catalog", "show"}); code != 0 {
		t.Fatalf("catalog show: exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "bulk/SCRIMHLD_PROD_TOKEN") {
		t.Fatalf("bulk entry missing from catalog show while the daemon holds the state:\n%s\nstderr:\n%s", out.String(), errb.String())
	}

	e, out, errb = newEnv(env...)
	if code := Run(context.Background(), e, []string{"--config", p, "catalog", "labels", "tok"}); code != 0 {
		t.Fatalf("catalog labels: exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "env.variable") {
		t.Fatalf("labels:\n%s", out.String())
	}
}

// TestAuditLogRefusesOtherSchemaWhileHeld covers "Audit log against another
// schema version": a held file migrated past this binary's schema is
// refused with both versions named.
func TestAuditLogRefusesOtherSchemaWhileHeld(t *testing.T) {
	env := isolatedEnv(t)
	path := strings.TrimPrefix(env[4], "SCRIM_STATE_SQLITE_PATH=")
	holdState(t, path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, 'future', '2026-01-01')`); err != nil {
		t.Fatal(err)
	}
	e, _, errb := newEnv(env...)
	if code := Run(context.Background(), e, []string{"audit", "log"}); code != 1 || !strings.Contains(errb.String(), "schema version 9999") {
		t.Fatalf("audit log against a newer schema: exit %d: %s", code, errb.String())
	}
}
