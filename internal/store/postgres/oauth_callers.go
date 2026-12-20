package postgres

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/pgutil"
)

// Live grants and historical credential bindings are never archived. Empty
// explicit registrations have a grace period so creation and first use can span requests.
const idleCallerSQL = `(EXISTS(SELECT 1 FROM credential_grants g WHERE g.caller_id=c.id) OR c.created_at<clock_timestamp()-interval '24 hours')
 AND NOT EXISTS(SELECT 1 FROM credential_grants g WHERE g.caller_id=c.id AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp())
 AND NOT EXISTS(SELECT 1 FROM registered_caller_credentials b WHERE b.caller_id=c.id)`

// Only exclusive, recorded OAuth relationships establish a candidate. Labels,
// redirect hosts and incomplete historical bindings never establish equivalence.
const exclusiveOAuthCallerSQL = `SELECT c.id,c.owner_user_id,c.caller_kind,c.label,c.created_at FROM registered_callers c
 WHERE c.owner_user_id=$1 AND c.revoked_at IS NULL
 AND EXISTS(SELECT 1 FROM credential_grants g WHERE g.caller_id=c.id AND g.credential_kind='oauth_access' AND g.client_binding->>'client_id'=$2)
 AND NOT EXISTS(SELECT 1 FROM credential_grants g WHERE g.caller_id=c.id AND
 (g.credential_kind<>'oauth_access' OR g.client_binding->>'client_id' IS DISTINCT FROM $2))
 AND NOT EXISTS(SELECT 1 FROM registered_caller_credentials b WHERE b.caller_id=c.id)
 AND c.oauth_client_id IS NULL
 ORDER BY EXISTS(SELECT 1 FROM credential_grants g WHERE g.caller_id=c.id AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()) DESC,c.created_at,c.id LIMIT 1 FOR UPDATE`

func scanOAuthCaller(row pgx.Row) (*store.Caller, error) {
	var c store.Caller
	err := row.Scan(&c.ID, &c.OwnerID, &c.Kind, &c.Label, &c.CreatedAt)
	return &c, err
}

// The owner row is locked before resolving, archiving or registering a caller.
// A new approval always creates its own grant and never changes earlier grants.
func (s *Store) reuseOAuthCallerTx(ctx context.Context, tx pgx.Tx, g *store.CredentialGrant, fresh *store.Caller, restore bool) (*store.Caller, error) {
	if fresh.OwnerID != g.OwnerID || fresh.ID != g.CallerID {
		return nil, store.ErrCallerBinding
	}
	if err := fresh.ValidateRegistration(); err != nil {
		return nil, err
	}
	client := g.ClientBinding.ClientID
	c, err := scanOAuthCaller(tx.QueryRow(ctx, `SELECT id,owner_user_id,caller_kind,label,created_at FROM registered_callers WHERE owner_user_id=$1 AND oauth_client_id=$2 AND revoked_at IS NULL FOR UPDATE`, g.OwnerID, client))
	if errors.Is(err, pgx.ErrNoRows) {
		c, err = scanOAuthCaller(tx.QueryRow(ctx, exclusiveOAuthCallerSQL, g.OwnerID, client))
		if errors.Is(err, pgx.ErrNoRows) {
			return fresh, nil
		}
		if err != nil {
			return nil, err
		}
		if _, err = tx.Exec(ctx, `UPDATE registered_callers SET oauth_client_id=$2 WHERE id=$1`, c.ID, client); err != nil {
			return nil, err
		}
		if err = s.enqueueCaller(ctx, tx, "credentials.caller.oauth_link", c); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if restore {
		if err = s.restoreCallerTx(ctx, tx, c); err != nil {
			return nil, err
		}
	}
	g.CallerID = c.ID
	return nil, nil
}

func (s *Store) restoreCallerTx(ctx context.Context, tx pgx.Tx, c *store.Caller) error {
	var archived bool
	if err := tx.QueryRow(ctx, `SELECT archived_at IS NOT NULL FROM registered_callers WHERE id=$1`, c.ID).Scan(&archived); err != nil {
		return err
	}
	if !archived {
		return nil
	}
	if _, err := s.archiveIdleCallersTx(ctx, tx, c.OwnerID); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM registered_callers WHERE owner_user_id=$1 AND revoked_at IS NULL AND archived_at IS NULL`, c.OwnerID).Scan(&count); err != nil {
		return err
	}
	if count >= store.DefaultCallerLimit {
		return store.ErrCallerLimit
	}
	if _, err := tx.Exec(ctx, `UPDATE registered_callers SET archived_at=NULL WHERE id=$1`, c.ID); err != nil {
		return err
	}
	return s.enqueueCaller(ctx, tx, "credentials.caller.restore", c)
}

func (s *Store) archiveIdleCallersTx(ctx context.Context, tx pgx.Tx, owner uuid.UUID) (int, error) {
	rows, err := tx.Query(ctx, `UPDATE registered_callers c SET archived_at=clock_timestamp()
 WHERE owner_user_id=$1 AND revoked_at IS NULL AND archived_at IS NULL AND (`+idleCallerSQL+`)
 RETURNING id,owner_user_id,caller_kind,label,created_at`, owner)
	if err != nil {
		return 0, err
	}
	var archived []store.Caller
	for rows.Next() {
		var c store.Caller
		if err = rows.Scan(&c.ID, &c.OwnerID, &c.Kind, &c.Label, &c.CreatedAt); err != nil {
			rows.Close()
			return 0, err
		}
		archived = append(archived, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	for i := range archived {
		if err = s.enqueueCaller(ctx, tx, "credentials.caller.archive", &archived[i]); err != nil {
			return 0, err
		}
	}
	return len(archived), nil
}

// ReconcileCallers preserves grant, secret and credential-binding rows.
// Preview executes the same owner-locked work and rolls back each transaction.
func (s *Store) ReconcileCallers(ctx context.Context, apply bool) (int, int, error) {
	if s.outbox == nil {
		return 0, 0, store.ErrCallerAuditRequired
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT owner_user_id FROM registered_callers WHERE revoked_at IS NULL ORDER BY owner_user_id`)
	if err != nil {
		return 0, 0, err
	}
	var owners []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return 0, 0, err
		}
		owners = append(owners, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, 0, err
	}
	archived, processed := 0, 0
	preview := errors.New("preview rollback")
	for _, owner := range owners {
		n := 0
		err = pgutil.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
			if e := lockCredentialOwnerTx(ctx, tx, owner); e != nil {
				return e
			}
			clients, e := tx.Query(ctx, `SELECT DISTINCT g.client_binding->>'client_id' FROM credential_grants g JOIN registered_callers c ON c.id=g.caller_id WHERE g.owner_user_id=$1 AND c.revoked_at IS NULL AND g.client_binding->>'client_id' IS NOT NULL ORDER BY 1`, owner)
			if e != nil {
				return e
			}
			var ids []string
			for clients.Next() {
				var id string
				if e = clients.Scan(&id); e != nil {
					clients.Close()
					return e
				}
				ids = append(ids, id)
			}
			e = clients.Err()
			clients.Close()
			if e != nil {
				return e
			}
			for _, client := range ids {
				fresh := &store.Caller{ID: uuid.New(), OwnerID: owner, Kind: caller.Application, Label: "OAuth"}
				g := &store.CredentialGrant{OwnerID: owner, CallerID: fresh.ID, ClientBinding: &store.CredentialClientBinding{ClientID: client}}
				if _, e = s.reuseOAuthCallerTx(ctx, tx, g, fresh, false); e != nil {
					return e
				}
			}
			n, e = s.archiveIdleCallersTx(ctx, tx, owner)
			if e != nil {
				return e
			}
			if !apply {
				return preview
			}
			return nil
		})
		if err != nil && !errors.Is(err, preview) {
			return processed, archived, err
		}
		archived += n
		processed++
	}
	return processed, archived, nil
}
