package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/ledatu/csar-authn/internal/store"
)

func createImportedUser(ctx context.Context, s *Store, u *store.User, links []store.OAuthAccount) (*store.User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	created, err := s.createUserWithLinksTx(ctx, tx, u, links)
	if err != nil {
		return nil, err
	}
	return created, tx.Commit(ctx)
}

func TestImportUserProviderCollisionPG(t *testing.T) {
	s := auditFixture(t)
	ctx := t.Context()
	tg := "tg-" + uuid.NewString()
	first := store.OAuthAccount{Provider: "telegram", ProviderUserID: tg}
	created, err := createImportedUser(ctx, s, &store.User{DisplayName: "Anna", Email: "ignored@example.test"}, []store.OAuthAccount{first})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetUserByID(ctx, created.ID)
	if err != nil || got.DisplayName != "Anna" || got.Email != "" {
		t.Fatalf("imported contact: %v", err)
	}
	other := store.OAuthAccount{Provider: "yandex", ProviderUserID: "ya-" + uuid.NewString()}
	if _, err := createImportedUser(ctx, s, &store.User{DisplayName: "Other"}, []store.OAuthAccount{other, first}); !errors.Is(err, store.ErrProviderAlreadyLinked) {
		t.Fatalf("taken link: %v", err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM oauth_accounts WHERE provider=$1 AND provider_user_id=$2", other.Provider, other.ProviderUserID).Scan(&n); err != nil || n != 0 {
		t.Fatal("partial link left behind", n, err)
	}
}
