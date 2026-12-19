package postgres

import (
	"testing"

	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/caller"
)

func TestAutomaticCallerAndCredentialShareRollback(t *testing.T) {
	s := auditFixture(t)
	g, c := genericGrant(t, s, caller.APIKey)
	x := genericSecret(&g, store.SecretAccess, g.ExpiresAt)
	if _, err := s.pool.Exec(t.Context(), `ALTER TABLE csar_audit_outbox ADD CONSTRAINT reject_grant CHECK(convert_from(payload,'UTF8')::jsonb->>'action'<>'credentials.grant.create')`); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateCredentialGrant(t.Context(), &g, []store.CredentialSecret{x}, c); err == nil {
		t.Fatal("accepted unaudited grant")
	}
	var n int
	if err := s.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM registered_callers WHERE id=$1)+(SELECT count(*) FROM credential_grants WHERE id=$2)+(SELECT count(*) FROM credential_secrets WHERE grant_id=$2)`, c.ID, g.ID).Scan(&n); err != nil || n != 0 {
		t.Fatal("partial enrollment", err)
	}
	if _, err := s.pool.Exec(t.Context(), `ALTER TABLE csar_audit_outbox DROP CONSTRAINT reject_grant`); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateCredentialGrant(t.Context(), &g, []store.CredentialSecret{x}, c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeCaller(t.Context(), g.OwnerID, c.ID); err != nil {
		t.Fatal(err)
	}
	assertMissingSecret(t, s, x)
}
