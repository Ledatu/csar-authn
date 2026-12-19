package postgres

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/ledatu/csar-core/pgutil"

	"github.com/ledatu/csar-authn/internal/store"
)

// identityImportLockKey serializes identity import apply runs across authn replicas.
const identityImportLockKey int64 = 0x6c65676163797573

// TryIdentityImportLock holds a dedicated PostgreSQL session across the
// multi-transaction apply. Its configured endpoint must provide session pooling.
func (s *Store) TryIdentityImportLock(ctx context.Context) (release func(), ok bool, err error) {
	if s.identityImportConnConfig == nil {
		return nil, false, fmt.Errorf("identity import requires a session-safe lock_database_dsn")
	}
	acquireCtx, cancelAcquire := context.WithTimeout(ctx, 5*time.Second)
	defer cancelAcquire()
	conn, err := pgx.ConnectConfig(acquireCtx, s.identityImportConnConfig.Copy())
	if err != nil {
		return nil, false, fmt.Errorf("connecting identity import lock: %w", err)
	}
	var once sync.Once
	closeSession := func() {
		once.Do(func() {
			// Terminating the dedicated client releases the lock; session poolers must
			// DISCARD ALL before assigning its backend to a different client.
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := conn.Close(closeCtx); err != nil {
				s.logger.Warn("closing identity import lock session", "error", err)
			}
		})
	}
	if err := conn.QueryRow(acquireCtx, `SELECT pg_try_advisory_lock($1)`, identityImportLockKey).Scan(&ok); err != nil {
		closeSession()
		return nil, false, fmt.Errorf("taking identity import lock: %w", err)
	}
	if !ok {
		closeSession()
		return nil, false, nil
	}
	return closeSession, true, nil
}

// A provider collision rolls back the entire imported identity.
// Contacts and login authority are never copied from the source.
func (s *Store) createUserWithLinksTx(ctx context.Context, tx pgx.Tx, u *store.User, accounts []store.OAuthAccount) (*store.User, error) {
	created := *u
	created.ID = uuid.New()
	now := time.Now()
	created.CreatedAt, created.UpdatedAt = now, now
	if _, err := tx.Exec(ctx,
		`INSERT INTO users (id, display_name, created_at, updated_at)
		 VALUES ($1, $2, $3, $4)`,
		created.ID, created.DisplayName, created.CreatedAt, created.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("creating imported user: %w", err)
	}
	for i := range accounts {
		if err := s.insertOAuthAccountTx(ctx, tx, &accounts[i], created.ID); err != nil {
			if pgutil.IsDuplicateKey(err) {
				return nil, store.ErrProviderAlreadyLinked
			}
			return nil, err
		}
	}
	return &created, nil
}
