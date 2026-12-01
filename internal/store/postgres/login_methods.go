package postgres

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ledatu/csar-authn/internal/store"
)

// requireNonTelegramLogin checks the post-deletion state. Callers must lock the
// user's row before deleting, and roll back the transaction when this fails.
func requireNonTelegramLogin(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	var remaining bool
	if err := tx.QueryRow(ctx, `SELECT
		EXISTS(SELECT 1 FROM oauth_accounts WHERE user_id = $1 AND provider <> 'telegram') OR
		EXISTS(SELECT 1 FROM passkeys WHERE user_id = $1)`, userID).Scan(&remaining); err != nil {
		return fmt.Errorf("checking remaining non-Telegram login methods: %w", err)
	}
	if !remaining {
		return store.ErrLastLoginMethod
	}
	return nil
}
