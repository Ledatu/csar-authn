package postgres

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-authn/internal/store/mock"
)

func removalStore(t *testing.T, backend string) store.Store {
	t.Helper()
	if backend == "mock" {
		return mock.New()
	}
	dsn := os.Getenv("AUTHN_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("isolated localhost csar_authn_test database not configured")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if (cfg.ConnConfig.Host != "127.0.0.1" && cfg.ConnConfig.Host != "localhost") || cfg.ConnConfig.Database != "csar_authn_test" || len(cfg.ConnConfig.Fallbacks) > 0 {
		t.Fatal("only isolated localhost csar_authn_test accepted")
	}
	ctx := context.Background()
	admin, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	ident := pgx.Identifier{"login_removal_" + strings.ReplaceAll(uuid.NewString(), "-", "")}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+ident); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = ident
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, err := admin.Exec(ctx, "DROP SCHEMA "+ident+" CASCADE")
		admin.Close()
		if err != nil {
			t.Error(err)
		}
	})
	s := &Store{pool: pool, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

func seedRemovalUser(t *testing.T, s store.Store, providers []string, passkeys int) (uuid.UUID, []uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	u, err := s.CreateUser(ctx, &store.User{Email: "first@example.com", DisplayName: "Removal fixture"})
	if err != nil {
		t.Fatal(err)
	}
	for i, provider := range providers {
		id := uuid.NewString()
		if provider == store.EmailProvider {
			id = "first@example.com"
			if i > 0 && slices.Contains(providers[:i], store.EmailProvider) {
				id = "second@example.com"
			}
		}
		if err := s.CreateOAuthAccount(ctx, &store.OAuthAccount{Provider: provider, ProviderUserID: id, UserID: u.ID, EmailVerified: provider == store.EmailProvider}); err != nil {
			t.Fatal(err)
		}
	}
	var ids []uuid.UUID
	for range passkeys {
		key := &store.Passkey{ID: uuid.New(), UserID: u.ID, Label: "Test passkey", CredentialID: []byte(uuid.NewString())}
		if err := s.CreatePasskey(ctx, key); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, key.ID)
	}
	return u.ID, ids
}

func TestRemovalRetainsNonTelegramLogin(t *testing.T) {
	cases := []struct {
		name      string
		providers []string
		passkeys  int
		operation string
		argument  string
		want      error
		remaining int
	}{
		{"email with Telegram", []string{"telegram", "email"}, 0, "email", "FIRST@EXAMPLE.COM", store.ErrLastLoginMethod, 2},
		{"Yandex with Telegram", []string{"telegram", "yandex"}, 0, "provider", "yandex", store.ErrLastLoginMethod, 2},
		{"passkey with Telegram", []string{"telegram"}, 1, "passkey", "", store.ErrLastLoginMethod, 2},
		{"sole email", []string{"email"}, 0, "email", "first@example.com", store.ErrLastLoginMethod, 1},
		{"sole passkey", nil, 1, "passkey", "", store.ErrLastLoginMethod, 1},
		{"sole Telegram", []string{"telegram"}, 0, "provider", "telegram", store.ErrLastLoginMethod, 1},
		{"multiple Telegram identities", []string{"telegram", "telegram"}, 0, "provider", "telegram", store.ErrLastLoginMethod, 2},
		{"remove Telegram", []string{"telegram", "email"}, 0, "provider", "telegram", nil, 1},
		{"remove all Telegram identities", []string{"telegram", "telegram", "yandex"}, 0, "provider", "telegram", nil, 1},
		{"keep second email", []string{"telegram", "email", "email"}, 0, "email", "FIRST@EXAMPLE.COM", nil, 2},
		{"keep Yandex", []string{"telegram", "email", "yandex"}, 0, "email", "first@example.com", nil, 2},
		{"keep passkey", []string{"telegram", "email"}, 1, "email", "first@example.com", nil, 2},
		{"keep email after passkey removal", []string{"telegram", "email"}, 1, "passkey", "", nil, 2},
		{"keep another passkey", []string{"telegram"}, 2, "passkey", "", nil, 2},
		{"provider-wide email removal", []string{"telegram", "email", "email"}, 0, "provider", "email", store.ErrLastLoginMethod, 3},
		{"provider-wide Yandex removal", []string{"telegram", "yandex", "yandex"}, 0, "provider", "yandex", store.ErrLastLoginMethod, 3},
		{"provider-wide removal with alternative", []string{"telegram", "email", "email", "yandex"}, 0, "provider", "email", nil, 2},
		{"missing email", []string{"telegram", "email"}, 0, "email", "missing@example.com", store.ErrNotFound, 2},
		{"missing provider", []string{"telegram", "email"}, 0, "provider", "missing", store.ErrNotFound, 2},
		{"missing passkey", []string{"telegram", "email"}, 0, "passkey", "", store.ErrNotFound, 2},
	}
	for _, backend := range []string{"mock", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					s := removalStore(t, backend)
					id, keys := seedRemovalUser(t, s, tc.providers, tc.passkeys)
					ctx := context.Background()
					before, err := s.GetOAuthAccountsByUserID(ctx, id)
					if err != nil {
						t.Fatal(err)
					}
					switch tc.operation {
					case "email":
						err = s.DeleteEmailOAuthAccount(ctx, id, tc.argument)
					case "provider":
						err = s.DeleteOAuthAccount(ctx, tc.argument, id)
					case "passkey":
						key := uuid.New()
						if len(keys) > 0 {
							key = keys[0]
						}
						err = s.DeletePasskey(ctx, key, id)
					}
					if !errors.Is(err, tc.want) {
						t.Fatalf("removal error = %v, want %v", err, tc.want)
					}
					after, err := s.GetOAuthAccountsByUserID(ctx, id)
					if err != nil {
						t.Fatal(err)
					}
					remainingKeys, err := s.ListPasskeysByUserID(ctx, id)
					if err != nil {
						t.Fatal(err)
					}
					if len(after)+len(remainingKeys) != tc.remaining {
						t.Fatalf("remaining login methods = %d, want %d", len(after)+len(remainingKeys), tc.remaining)
					}
					if tc.want != nil {
						for _, account := range before {
							if _, err := s.GetOAuthAccount(ctx, account.Provider, account.ProviderUserID); err != nil {
								t.Fatalf("blocked removal lost identity: %v", err)
							}
						}
						u, err := s.GetUserByID(ctx, id)
						if err != nil || u.Email != "first@example.com" {
							t.Fatalf("blocked removal changed profile: %+v, %v", u, err)
						}
					} else if tc.operation == "email" && slices.Contains(tc.providers, "email") {
						if _, err := s.GetOAuthAccount(ctx, "email", strings.ToLower(tc.argument)); !errors.Is(err, store.ErrNotFound) {
							t.Fatalf("removed email still linked: %v", err)
						}
					}
				})
			}
		})
	}
}

func TestConcurrentRemovalsRetainNonTelegramLogin(t *testing.T) {
	for _, backend := range []string{"mock", "postgres"} {
		for _, other := range []string{"email", "yandex", "passkey"} {
			t.Run(backend+"/"+other, func(t *testing.T) {
				s := removalStore(t, backend)
				providers := []string{"telegram", "email"}
				keyCount := 0
				if other == "passkey" {
					keyCount = 1
				} else {
					providers = append(providers, other)
				}
				id, keys := seedRemovalUser(t, s, providers, keyCount)
				ctx := context.Background()
				start := make(chan struct{})
				results := make(chan error, 2)
				go func() {
					<-start
					results <- s.DeleteEmailOAuthAccount(ctx, id, "first@example.com")
				}()
				go func() {
					<-start
					switch other {
					case "email":
						results <- s.DeleteEmailOAuthAccount(ctx, id, "second@example.com")
					case "yandex":
						results <- s.DeleteOAuthAccount(ctx, "yandex", id)
					case "passkey":
						results <- s.DeletePasskey(ctx, keys[0], id)
					}
				}()
				close(start)
				first, second := <-results, <-results
				oneRemoved := first == nil && errors.Is(second, store.ErrLastLoginMethod)
				otherRemoved := second == nil && errors.Is(first, store.ErrLastLoginMethod)
				if !oneRemoved && !otherRemoved {
					t.Fatalf("want one success and one policy rejection; got %v / %v", first, second)
				}
				accounts, err := s.GetOAuthAccountsByUserID(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				remainingKeys, err := s.ListPasskeysByUserID(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				independent := len(remainingKeys)
				for _, account := range accounts {
					if account.Provider != "telegram" {
						independent++
					}
				}
				if independent != 1 {
					t.Fatalf("concurrent removal left %d non-Telegram methods, want 1", independent)
				}
			})
		}
	}
}

func TestRemovalCannotAffectAnotherUsersMethods(t *testing.T) {
	for _, backend := range []string{"mock", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			s := removalStore(t, backend)
			owner, keys := seedRemovalUser(t, s, []string{"telegram", "email"}, 1)
			ctx := context.Background()
			other, err := s.CreateUser(ctx, &store.User{Email: "other@example.com"})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteEmailOAuthAccount(ctx, other.ID, "first@example.com"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("foreign email removal: %v", err)
			}
			if err := s.DeletePasskey(ctx, keys[0], other.ID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("foreign passkey removal: %v", err)
			}
			if err := s.DeleteOAuthAccount(ctx, "email", other.ID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("foreign provider removal: %v", err)
			}
			accounts, err := s.GetOAuthAccountsByUserID(ctx, owner)
			if err != nil || len(accounts) != 2 {
				t.Fatalf("owner identities changed: %d / %v", len(accounts), err)
			}
			remainingKeys, err := s.ListPasskeysByUserID(ctx, owner)
			if err != nil || len(remainingKeys) != 1 {
				t.Fatalf("owner passkeys changed: %d / %v", len(remainingKeys), err)
			}
		})
	}
}
