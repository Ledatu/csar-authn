package postgres

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/ledatu/csar-authn/internal/store"
)

// Uses auditFixture's unique schema and strict localhost csar_audit_test guard.
func TestAPICredentialScopesMigrationAndLifecycle(t *testing.T) {
	s := auditFixture(t)
	ctx := context.Background()
	owner, err := s.CreateUser(ctx, &store.User{DisplayName: "scope migration"})
	if err != nil {
		t.Fatal(err)
	}
	// Recreate the immediately preceding schema to prove existing keys are not broadened.
	if _, err = s.pool.Exec(ctx, `DROP VIEW credential_key_history; ALTER TABLE seller_api_credentials DROP COLUMN scopes`); err != nil {
		t.Fatal(err)
	}
	oldID := uuid.New()
	oldHash := strings.Repeat("b", 64)
	if _, err = s.pool.Exec(ctx, `INSERT INTO seller_api_credentials (id,owner_user_id,seller_id,label,token_hash,token_prefix,expires_at) VALUES ($1,$2,'seller','legacy',$3,'legacy-prefix',now()+interval '1 hour')`, oldID, owner.ID, oldHash); err != nil {
		t.Fatal(err)
	}
	var migrationSQL string
	for _, migration := range migrations {
		if migration.Name == "021_seller_api_credential_scopes" {
			migrationSQL = migration.Up
		}
	}
	if migrationSQL == "" {
		t.Fatal("scope migration missing")
	}
	for range 2 {
		if _, err = s.pool.Exec(ctx, migrationSQL); err != nil {
			t.Fatalf("scope migration is not idempotent: %v", err)
		}
	}
	var scopes []string
	if err := s.pool.QueryRow(ctx, `SELECT scopes FROM seller_api_credentials WHERE id=$1`, oldID).Scan(&scopes); err != nil || !reflect.DeepEqual(scopes, []string{"adverts:read"}) {
		t.Fatal("migration changed existing scope", err)
	}
}

func TestAdvertisingScopeMigrationDoesNotBroadenIssuedKeys(t *testing.T) {
	s := auditFixture(t)
	ctx := context.Background()
	owner, err := s.CreateUser(ctx, &store.User{DisplayName: "advertising consent"})
	if err != nil {
		t.Fatal(err)
	}
	insert := func(scopes []string) uuid.UUID {
		id := uuid.New()
		if _, err := s.pool.Exec(ctx, `INSERT INTO seller_api_credentials(id,owner_user_id,seller_id,label,token_hash,token_prefix,expires_at,scopes) VALUES($1,$2,'prior','prior',$3,'prior',now()+interval '1 hour',$4)`, id, owner.ID, genericHash(), scopes); err != nil {
			t.Fatal(err)
		}
		return id
	}
	keys := map[uuid.UUID][]string{}
	for _, scopes := range [][]string{{"adverts:read"}, {"analytics:read"}, {"adverts:read", "analytics:read"}} {
		keys[insert(scopes)] = scopes
	}
	// Restore 021's constraint, then exercise the additive 022 migration twice.
	if _, err := s.pool.Exec(ctx, `ALTER TABLE seller_api_credentials DROP CONSTRAINT seller_api_credentials_scopes_check`); err != nil {
		t.Fatal(err)
	}
	var next string
	for _, migration := range migrations {
		if migration.Name == "021_seller_api_credential_scopes" {
			if _, err := s.pool.Exec(ctx, migration.Up); err != nil {
				t.Fatal(err)
			}
		}
		if migration.Name == "022_seller_api_advertising_scope" {
			next = migration.Up
		}
	}
	if next == "" {
		t.Fatal("advertising scope migration missing")
	}
	for range 2 {
		if _, err := s.pool.Exec(ctx, next); err != nil {
			t.Fatal(err)
		}
	}
	keyID := insert([]string{"advertising:read"})
	keys[keyID] = []string{"advertising:read"}
	all := []string{"adverts:read", "analytics:read", "advertising:read"}
	keys[insert(all)] = all
	for id, want := range keys {
		var got []string
		if err := s.pool.QueryRow(ctx, `SELECT scopes FROM seller_api_credentials WHERE id=$1`, id).Scan(&got); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("migration changed consent", err)
		}
	}
	for _, bad := range []string{`'{}'::text[]`, `ARRAY['advertising:write']`, `ARRAY['advertising:read','advertising:read']`, `ARRAY['analytics:read','advertising:read','analytics:read']`, `ARRAY[NULL]::text[]`} {
		if _, err := s.pool.Exec(ctx, `UPDATE seller_api_credentials SET scopes=`+bad+` WHERE id=$1`, keyID); err == nil {
			t.Fatalf("invalid scope array accepted: %s", bad)
		}
	}
	// Default still excludes both newer scopes, including for old application writers.
	var defaultScopes []string
	if err := s.pool.QueryRow(ctx, `INSERT INTO seller_api_credentials(id,owner_user_id,seller_id,label,token_hash,token_prefix,expires_at) VALUES($1,$2,'seller','old writer',$3,'old',now()+interval '1 hour') RETURNING scopes`, uuid.New(), owner.ID, strings.Repeat("j", 64)).Scan(&defaultScopes); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(defaultScopes, []string{"adverts:read"}) {
		t.Fatalf("default broadened: %v", defaultScopes)
	}
}
