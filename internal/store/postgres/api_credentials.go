package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/pgutil"
)

var _ store.APICredentialStore = (*Store)(nil)

func (s *Store) CreateAPICredential(ctx context.Context, key *store.APICredential, maxActive int) error {
	if key.Scopes == nil {
		key.Scopes = []string{store.APIKeyScopeAdvertsRead}
	}
	if err := store.ValidateAPICredentialScopes(key.Scopes); err != nil {
		return fmt.Errorf("invalid API credential scopes: %w", err)
	}
	if (key.CallerID != nil || key.NewCaller != nil) && s.outbox == nil {
		return store.ErrCallerAuditRequired
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin API credential creation: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // rollback after a successful commit is harmless

	// Serialize issuance per owner to enforce the active-key cap across replicas.
	var owner uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, key.OwnerID).Scan(&owner); err != nil {
		return fmt.Errorf("lock API credential owner: %w", err)
	}
	if err := checkAPICapacityTx(ctx, tx, key.OwnerID, maxActive); err != nil {
		return err
	}

	if err := tx.QueryRow(ctx, `INSERT INTO seller_api_credentials
(id, owner_user_id, seller_id, label, token_hash, token_prefix, expires_at, scopes)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING created_at`,
		key.ID, key.OwnerID, key.SellerID, key.Label, key.TokenHash, key.Prefix, key.ExpiresAt, key.Scopes,
	).Scan(&key.CreatedAt); err != nil {
		return fmt.Errorf("insert API credential: %w", err)
	}
	key.CallerID, err = s.bindCredentialCallerTx(ctx, tx, key.OwnerID, key.CallerID, key.NewCaller, caller.APIKey, key.ID.String())
	if err != nil {
		return err
	}
	if err := s.enqueueAPIKey(ctx, tx, "api_key.create", key, key.OwnerID.String()); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit API credential: %w", err)
	}
	return nil
}

func (s *Store) ListAPICredentials(ctx context.Context, ownerID uuid.UUID) ([]store.APICredential, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, owner_user_id, seller_id, label,
token_prefix, created_at, expires_at, last_used_at, revoked_at, scopes,
(SELECT b.caller_id FROM registered_caller_credentials b WHERE b.credential_kind='api_key' AND b.credential_id=k.id::text AND b.owner_user_id=k.owner_user_id)
FROM seller_api_credentials k WHERE owner_user_id = $1
AND NOT EXISTS (SELECT 1 FROM credential_grants g WHERE g.id=k.id AND g.imported AND g.owner_user_id=k.owner_user_id)
ORDER BY created_at DESC LIMIT 100`, ownerID)
	if err != nil {
		return nil, fmt.Errorf("list API credentials: %w", err)
	}
	defer rows.Close()
	items := make([]store.APICredential, 0)
	for rows.Next() {
		var item store.APICredential
		if err := rows.Scan(&item.ID, &item.OwnerID, &item.SellerID, &item.Label,
			&item.Prefix, &item.CreatedAt, &item.ExpiresAt, &item.LastUsedAt, &item.RevokedAt, &item.Scopes, &item.CallerID); err != nil {
			return nil, fmt.Errorf("scan API credential: %w", err)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) RevokeAPICredential(ctx context.Context, ownerID, keyID uuid.UUID) (*store.APICredential, error) {
	var key store.APICredential
	err := pgutil.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockCredentialOwnerTx(ctx, tx, ownerID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE credential_grants SET revoked_at=clock_timestamp() WHERE id=$1 AND owner_user_id=$2 AND imported AND revoked_at IS NULL`, keyID, ownerID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `UPDATE seller_api_credentials SET revoked_at = now()
WHERE id = $1 AND owner_user_id = $2 AND revoked_at IS NULL
RETURNING id, seller_id`, keyID, ownerID).Scan(&key.ID, &key.SellerID)
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("revoke API credential: %w", err)
		}
		return s.enqueueAPIKey(ctx, tx, "api_key.revoke", &key, ownerID.String())
	})
	if err != nil {
		return nil, err
	}
	return &key, nil
}

func (s *Store) FindAPICredentialByHash(ctx context.Context, hash string) (*store.APICredential, error) {
	var item store.APICredential
	err := s.pool.QueryRow(ctx, `SELECT id, owner_user_id, seller_id, label,
token_prefix, created_at, expires_at, last_used_at, revoked_at, scopes,
(SELECT b.caller_id FROM registered_caller_credentials b WHERE b.credential_kind='api_key' AND b.credential_id=k.id::text AND b.owner_user_id=k.owner_user_id)
FROM seller_api_credentials k WHERE token_hash = $1 AND revoked_at IS NULL
AND expires_at > now()
AND NOT EXISTS (SELECT 1 FROM credential_grants g WHERE g.id=k.id AND g.imported AND (g.revoked_at IS NOT NULL OR g.owner_user_id<>k.owner_user_id OR g.expires_at<=clock_timestamp()))`, hash).Scan(&item.ID, &item.OwnerID, &item.SellerID,
		&item.Label, &item.Prefix, &item.CreatedAt, &item.ExpiresAt,
		&item.LastUsedAt, &item.RevokedAt, &item.Scopes, &item.CallerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("find API credential: %w", err)
	}
	_, err = s.pool.Exec(ctx, `UPDATE seller_api_credentials SET last_used_at = now()
WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 hour')`, item.ID)
	if err != nil {
		return nil, fmt.Errorf("touch API credential: %w", err)
	}
	return &item, nil
}
