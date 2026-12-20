package postgres

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/caller"
)

func prepareCallerApproval(t *testing.T, s *Store, base store.CredentialGrant, client string) (store.CredentialGrant, *store.Caller, store.CredentialAuthorizationRequest, store.CredentialSecret) {
	t.Helper()
	g := base
	g.ID = uuid.New()
	g.CreatedAt = time.Time{}
	g.LastUsedAt = nil
	g.RevokedAt = nil
	c := &store.Caller{ID: uuid.New(), OwnerID: g.OwnerID, Kind: caller.Agent, Label: "Same name"}
	g.CallerID = c.ID
	g.ClientBinding = &store.CredentialClientBinding{Version: 1, ClientID: client, RedirectURI: "https://client.example.test/callback", RefreshAllowed: true, PKCEChallenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	now := time.Now().UTC()
	r := store.CredentialAuthorizationRequest{ID: uuid.NewString(), SchemaVersion: 1, BrowserHash: genericHash(), ClientBinding: *g.ClientBinding, ProfileID: g.Constraints.ProfileID, ProfileRevision: g.Constraints.ProfileRevision, Audience: g.Constraints.Audience, Scopes: g.Constraints.Scopes, Namespaces: g.Constraints.Namespaces, State: "state", CreatedAt: now, ExpiresAt: now.Add(4 * time.Minute)}
	if err := s.BeginCredentialAuthorization(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	code := genericSecret(&g, store.SecretCode, now.Add(3*time.Minute))
	return g, c, r, code
}

func TestOAuthCallerConcurrentReuseAndIsolation(t *testing.T) {
	s := auditFixture(t)
	base, _ := genericGrant(t, s, caller.OAuthAccess)
	type job struct {
		g store.CredentialGrant
		c *store.Caller
		r store.CredentialAuthorizationRequest
		x store.CredentialSecret
	}
	var jobs []job
	for range 4 {
		g, c, r, x := prepareCallerApproval(t, s, base, "https://client.example.test/id")
		jobs = append(jobs, job{g, c, r, x})
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(jobs))
	for i := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j := &jobs[i]
			errs <- s.ApproveCredentialAuthorization(t.Context(), j.r.ID, j.r.BrowserHash, &j.g, j.x, j.c)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	id := jobs[0].g.CallerID
	for _, j := range jobs {
		if j.g.CallerID != id {
			t.Fatal("concurrent approval created duplicate")
		}
	}
	for _, otherOwner := range []bool{false, true} {
		b := base
		client := "https://other.example.test/id"
		if otherOwner {
			b, _ = genericGrant(t, s, caller.OAuthAccess)
			client = "https://client.example.test/id"
		}
		g, c, r, x := prepareCallerApproval(t, s, b, client)
		if err := s.ApproveCredentialAuthorization(t.Context(), r.ID, r.BrowserHash, &g, x, c); err != nil {
			t.Fatal(err)
		}
		if g.CallerID == id {
			t.Fatal("name merged different owner/client")
		}
	}
	if _, err := s.RevokeCaller(t.Context(), base.OwnerID, id); err != nil {
		t.Fatal(err)
	}
	g, c, r, x := prepareCallerApproval(t, s, base, "https://client.example.test/id")
	if err := s.ApproveCredentialAuthorization(t.Context(), r.ID, r.BrowserHash, &g, x, c); err != nil {
		t.Fatal(err)
	}
	if g.CallerID == id {
		t.Fatal("revoked identity resurrected")
	}
	for _, j := range jobs {
		assertMissingSecret(t, s, j.x)
	}
}

func callerGrantSnapshot(t *testing.T, s *Store) string {
	t.Helper()
	var data []byte
	if err := s.pool.QueryRow(t.Context(), `SELECT jsonb_build_object('grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY id) FROM credential_grants g),'secrets',(SELECT jsonb_agg(to_jsonb(x) ORDER BY id) FROM credential_secrets x),'bindings',(SELECT jsonb_agg(to_jsonb(b)) FROM registered_caller_credentials b))`).Scan(&data); err != nil {
		t.Fatal(err)
	}
	var normalized any
	if err := json.Unmarshal(data, &normalized); err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestOAuthCallerReconciliationArchivesOnlyProvenIdleAndPreservesAccess(t *testing.T) {
	s := auditFixture(t)
	base, _ := genericGrant(t, s, caller.OAuthAccess)
	var ids []uuid.UUID
	for i := range 3 {
		g, c, _, x := prepareCallerApproval(t, s, base, "https://client.example.test/id")
		// Reproduce pre-fix independent registrations without using new approval.
		if err := s.CreateCredentialGrant(t.Context(), &g, []store.CredentialSecret{x}, c); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			if err := s.RevokeCredentialGrant(t.Context(), g.OwnerID, g.ID); err != nil {
				t.Fatal(err)
			}
		}
		ids = append(ids, c.ID)
	}
	api, c := genericGrant(t, s, caller.APIKey)
	createGeneric(t, s, &api, c)
	if err := s.RevokeCredentialGrant(t.Context(), api.OwnerID, api.ID); err != nil {
		t.Fatal(err)
	}
	standalone := &store.Caller{ID: uuid.New(), OwnerID: base.OwnerID, Kind: caller.Agent, Label: "Same name"}
	if err := s.CreateCaller(t.Context(), standalone, 20); err != nil {
		t.Fatal(err)
	}
	// Registration itself already archives idle OAuth rows. Restore pre-fix state for preview.
	if _, err := s.pool.Exec(t.Context(), `UPDATE registered_callers SET archived_at=NULL`); err != nil {
		t.Fatal(err)
	}
	before := callerGrantSnapshot(t, s)
	if _, n, err := s.ReconcileCallers(t.Context(), false); err != nil || n != 3 {
		t.Fatal("preview", n, err)
	}
	var n int
	if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM registered_callers WHERE archived_at IS NOT NULL`).Scan(&n); err != nil || n != 0 {
		t.Fatal("preview committed", n, err)
	}
	if _, n, err := s.ReconcileCallers(t.Context(), true); err != nil || n != 3 {
		t.Fatal("apply", n, err)
	}
	if before != callerGrantSnapshot(t, s) {
		t.Fatal("reconciliation changed grant/secret/binding")
	}
	if _, n, err := s.ReconcileCallers(t.Context(), true); err != nil || n != 0 {
		t.Fatal("not idempotent", n, err)
	}
	g, fresh, r, x := prepareCallerApproval(t, s, base, "https://client.example.test/id")
	if err := s.ApproveCredentialAuthorization(t.Context(), r.ID, r.BrowserHash, &g, x, fresh); err != nil {
		t.Fatal(err)
	}
	if g.CallerID != ids[2] {
		t.Fatal("did not prefer existing live identity")
	}
	if err := s.RevokeCredentialGrant(t.Context(), g.OwnerID, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeCaller(t.Context(), base.OwnerID, ids[2]); err != nil {
		t.Fatal(err)
	}
	// Revoked canonical identities cannot be adopted. An unrevoked archived historical
	// caller may be reused, but none of its old grants become usable.
	g, fresh, r, x = prepareCallerApproval(t, s, base, "https://client.example.test/id")
	if err := s.ApproveCredentialAuthorization(t.Context(), r.ID, r.BrowserHash, &g, x, fresh); err != nil {
		t.Fatal(err)
	}
	if g.CallerID == ids[2] {
		t.Fatal("restored revoked caller")
	}
}

func TestOAuthCallerMappingAndArchiveRollbackOnAuditFailure(t *testing.T) {
	s := auditFixture(t)
	base, _ := genericGrant(t, s, caller.OAuthAccess)
	g, c, r, x := prepareCallerApproval(t, s, base, "https://client.example.test/id")
	if _, err := s.pool.Exec(t.Context(), `ALTER TABLE csar_audit_outbox ADD CONSTRAINT reject_oauth CHECK(convert_from(payload,'UTF8')::jsonb->>'action'<>'credentials.grant.create')`); err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveCredentialAuthorization(t.Context(), r.ID, r.BrowserHash, &g, x, c); err == nil {
		t.Fatal("accepted unaudited approval")
	}
	var n int
	if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM registered_callers`).Scan(&n); err != nil || n != 0 {
		t.Fatal(fmt.Sprint("mapping survived rollback ", n), err)
	}
	if _, err := s.pool.Exec(t.Context(), `ALTER TABLE csar_audit_outbox DROP CONSTRAINT reject_oauth`); err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveCredentialAuthorization(t.Context(), r.ID, r.BrowserHash, &g, x, c); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeCredentialGrant(t.Context(), g.OwnerID, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(t.Context(), `ALTER TABLE csar_audit_outbox ADD CONSTRAINT reject_archive CHECK(convert_from(payload,'UTF8')::jsonb->>'action'<>'credentials.caller.archive')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ReconcileCallers(t.Context(), true); err == nil {
		t.Fatal("archive without audit")
	}
	if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM registered_callers WHERE archived_at IS NOT NULL`).Scan(&n); err != nil || n != 0 {
		t.Fatal("archive survived rollback", n, err)
	}
}

func TestCallerArchiveGraceAndHistoricalBinding(t *testing.T) {
	s := auditFixture(t)
	base, _ := genericGrant(t, s, caller.APIKey)
	var ids []uuid.UUID
	for range 3 {
		c := &store.Caller{ID: uuid.New(), OwnerID: base.OwnerID, Kind: caller.Application, Label: "Standalone"}
		if err := s.CreateCaller(t.Context(), c, 20); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	if _, err := s.pool.Exec(t.Context(), `UPDATE registered_callers SET created_at=clock_timestamp()-interval '25 hours' WHERE id=ANY($1)`, ids[:2]); err != nil {
		t.Fatal(err)
	}
	// Preserve historical PAT bindings even when they are not current generic grants.
	if _, err := s.pool.Exec(t.Context(), `INSERT INTO registered_caller_credentials(credential_kind,credential_id,caller_id,owner_user_id) VALUES('api_key',$1,$2,$3)`, uuid.NewString(), ids[1], base.OwnerID); err != nil {
		t.Fatal(err)
	}
	if _, n, err := s.ReconcileCallers(t.Context(), true); err != nil || n != 1 {
		t.Fatal("grace or binding ignored", n, err)
	}
	items, err := s.ListActiveCallers(t.Context(), base.OwnerID)
	if err != nil || len(items) != 2 {
		t.Fatal("registry", len(items), err)
	}
	// A previously archived standalone registration can still be selected explicitly.
	g := base
	g.CallerID = ids[0]
	createGeneric(t, s, &g, nil)
	if got, err := s.ListActiveCallers(t.Context(), base.OwnerID); err != nil || len(got) != 3 {
		t.Fatal("explicit restoration", len(got), err)
	}
}

func TestOAuthCallerDoesNotAdoptMixedClientHistory(t *testing.T) {
	s := auditFixture(t)
	base, _ := genericGrant(t, s, caller.OAuthAccess)
	first, c, _, code := prepareCallerApproval(t, s, base, "https://client.example.test/id")
	if err := s.CreateCredentialGrant(t.Context(), &first, []store.CredentialSecret{code}, c); err != nil {
		t.Fatal(err)
	}
	other, _, _, code := prepareCallerApproval(t, s, base, "https://other.example.test/id")
	other.CallerID = c.ID
	if err := s.CreateCredentialGrant(t.Context(), &other, []store.CredentialSecret{code}, nil); err != nil {
		t.Fatal(err)
	}
	next, fresh, r, code := prepareCallerApproval(t, s, base, "https://client.example.test/id")
	if err := s.ApproveCredentialAuthorization(t.Context(), r.ID, r.BrowserHash, &next, code, fresh); err != nil {
		t.Fatal(err)
	}
	if next.CallerID == c.ID {
		t.Fatal("adopted identity shared across clients")
	}
	before := callerGrantSnapshot(t, s)
	if _, _, err := s.ReconcileCallers(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if before != callerGrantSnapshot(t, s) {
		t.Fatal("changed earlier authority")
	}
}
