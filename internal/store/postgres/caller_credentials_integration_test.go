package postgres

import (
	"testing"

	"github.com/google/uuid"
	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/caller"
)

func TestCredentialBindingRotationAndRevoke(t *testing.T) {
	s := auditFixture(t)
	g, c := genericGrant(t, s, caller.APIKey)
	if err := s.CreateCaller(t.Context(), c, 20); err != nil {
		t.Fatal(err)
	}
	other, _ := genericGrant(t, s, caller.APIKey)
	other.CallerID = c.ID
	if err := s.CreateCredentialGrant(t.Context(), &other, []store.CredentialSecret{genericSecret(&other, store.SecretAccess, other.ExpiresAt)}, nil); err == nil {
		t.Fatal("foreign caller")
	}
	var keys []store.CredentialSecret
	for range 2 {
		key := g
		key.ID = uuid.New()
		x := genericSecret(&key, store.SecretAccess, key.ExpiresAt)
		if err := s.CreateCredentialGrant(t.Context(), &key, []store.CredentialSecret{x}, nil); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, x)
	}
	if _, err := s.pool.Exec(t.Context(), `ALTER TABLE csar_audit_outbox ADD CONSTRAINT reject_revoke CHECK(convert_from(payload,'UTF8')::jsonb->>'action'<>'credentials.caller.revoke')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeCaller(t.Context(), g.OwnerID, c.ID); err == nil {
		t.Fatal("unaudited revoke")
	}
	for _, x := range keys {
		st, err := s.FindCredentialSecret(t.Context(), x.TokenHash, x.Purpose, 1)
		if err != nil || st.Grant.CallerID != c.ID || st.Grant.OwnerID != g.OwnerID {
			t.Fatal("binding lost", err)
		}
	}
	if _, err := s.pool.Exec(t.Context(), `ALTER TABLE csar_audit_outbox DROP CONSTRAINT reject_revoke`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeCaller(t.Context(), g.OwnerID, c.ID); err != nil {
		t.Fatal(err)
	}
	for _, x := range keys {
		assertMissingSecret(t, s, x)
	}
}
