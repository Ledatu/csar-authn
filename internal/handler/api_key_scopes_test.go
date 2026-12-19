package handler

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ledatu/csar-authn/internal/session"
	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-authn/internal/store/mock"
)

type apiCredentialTestStore struct {
	*mock.Store
	key *store.APICredential
}

func (s *apiCredentialTestStore) ListAPICredentials(_ context.Context, owner uuid.UUID) ([]store.APICredential, error) {
	if s.key != nil && s.key.OwnerID == owner {
		return []store.APICredential{*s.key}, nil
	}
	return []store.APICredential{}, nil
}
func (s *apiCredentialTestStore) RevokeAPICredential(_ context.Context, owner, id uuid.UUID) (*store.APICredential, error) {
	if s.key == nil || s.key.OwnerID != owner || s.key.ID != id {
		return nil, store.ErrNotFound
	}
	now := time.Now()
	s.key.RevokedAt = &now
	return s.key, nil
}
func (s *apiCredentialTestStore) FindAPICredentialByHash(_ context.Context, hash string) (*store.APICredential, error) {
	if s.key == nil || s.key.TokenHash != hash || s.key.RevokedAt != nil || !s.key.ExpiresAt.After(time.Now()) {
		return nil, store.ErrNotFound
	}
	return s.key, nil
}
func apiKeyScopeHarness(t *testing.T) (*testHarness, *apiCredentialTestStore, *http.Cookie) {
	t.Helper()
	th := newTestHarness(t)
	th.handler.mutationOrigins = []string{"https://console.example.test"}
	st := &apiCredentialTestStore{Store: th.store}
	th.handler.store = st
	th.store.SeedUser(&store.User{ID: testUserID})
	th.handler.sessMgr = session.NewSessionManager(st, slog.Default(), time.Hour, time.Hour, time.Minute)
	sess, err := th.handler.sessMgr.Create(context.Background(), testUserID, "test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return th, st, &http.Cookie{Name: "session", Value: sess.ID}
}
func TestAPIKeyIntrospectionUsesStoredScopes(t *testing.T) {
	for _, scopes := range [][]string{{"adverts:read"}, {"analytics:read"}, {"advertising:read"}, {"adverts:read", "analytics:read"}, {"adverts:read", "analytics:read", "advertising:read"}, nil, {"unknown"}} {
		t.Run(strings.Join(scopes, "+"), func(t *testing.T) {
			th, st, _ := apiKeyScopeHarness(t)
			raw := apiKeyScopedPrefix + strings.Repeat("a", 43)
			digest := sha256.Sum256([]byte(raw))
			st.key = &store.APICredential{ID: uuid.New(), OwnerID: testUserID, SellerID: "seller", Scopes: scopes, TokenHash: hex.EncodeToString(digest[:]), ExpiresAt: time.Now().Add(time.Hour)}
			invoke := func() *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPost, "/internal/api-keys/introspect", strings.NewReader(`{"token":"`+raw+`"}`))
				peer := &x509.Certificate{Subject: pkix.Name{CommonName: "csar-client"}}
				r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer, {Raw: []byte("general service CA")}}}}
				w := httptest.NewRecorder()
				th.handler.handleIntrospectAPIKey(w, r)
				return w
			}
			w := invoke()
			if store.ValidateAPICredentialScopes(scopes) != nil {
				if w.Code != 503 {
					t.Fatalf("invalid stored authority returned %d", w.Code)
				}
				return
			}
			var response struct {
				Active   bool     `json:"active"`
				Scopes   []string `json:"scopes"`
				SellerID string   `json:"seller_id"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if w.Code != 200 || !response.Active || !reflect.DeepEqual(response.Scopes, scopes) || response.SellerID != "seller" {
				t.Fatalf("authority changed: %s", w.Body.String())
			}
			revoked := time.Now()
			st.key.RevokedAt = &revoked
			if w = invoke(); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"active":false}` {
				t.Fatalf("revoked key accepted: %s", w.Body.String())
			}
			st.key.RevokedAt = nil
			st.key.ExpiresAt = time.Now().Add(-time.Second)
			if w = invoke(); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"active":false}` {
				t.Fatalf("expired key accepted: %s", w.Body.String())
			}
		})
	}
}
