package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/caller"
)

type callerHTTPStore struct {
	*callerTestStore
	row *store.Caller
	err error
}

func (s *callerHTTPStore) CreateCaller(_ context.Context, c *store.Caller, _ int) error {
	if s.err != nil {
		return s.err
	}
	copyCaller := *c
	s.row = &copyCaller
	return nil
}
func (s *callerHTTPStore) ListActiveCallers(_ context.Context, owner uuid.UUID) ([]store.Caller, error) {
	if s.row != nil && s.row.OwnerID == owner && s.row.RevokedAt == nil {
		return []store.Caller{*s.row}, nil
	}
	return []store.Caller{}, nil
}
func (s *callerHTTPStore) RevokeCaller(_ context.Context, owner, id uuid.UUID) (*store.Caller, error) {
	if s.row == nil || s.row.ID != id || s.row.OwnerID != owner {
		return nil, store.ErrNotFound
	}
	now := time.Now()
	s.row.RevokedAt = &now
	return s.row, nil
}
func TestDirectOwnerRegistersCaller(t *testing.T) {
	th, keyStore, cookie := callerOwnerHarness(t)
	st := &callerHTTPStore{callerTestStore: keyStore}
	th.handler.store = st
	request := func(path, body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.AddCookie(cookie)
		r.Header.Set("Origin", "https://console.example.test")
		return r
	}
	w := httptest.NewRecorder()
	th.handler.handleCreateCaller(w, request("/auth/me/callers", `{"caller_kind":"agent","label":"worker"}`))
	if w.Code != 201 || st.row == nil || st.row.OwnerID != testUserID {
		t.Fatal("owner registration failed", w.Code)
	}
}
func TestCallerRegistrationRejectsUntrustedAuthority(t *testing.T) {
	for _, body := range []string{`{"caller_kind":"human","label":"worker"}`, `{"caller_kind":"service","label":"worker"}`,
		`{"caller_kind":"agent","label":"worker","owner_subject":"foreign"}`} {
		th, keys, cookie := callerOwnerHarness(t)
		st := &callerHTTPStore{callerTestStore: keys}
		th.handler.store = st
		r := httptest.NewRequest(http.MethodPost, "/auth/me/callers", strings.NewReader(body))
		r.AddCookie(cookie)
		r.Header.Set("Origin", "https://console.example.test")
		w := httptest.NewRecorder()
		th.handler.handleCreateCaller(w, r)
		if w.Code != 400 || st.row != nil {
			t.Fatal("untrusted owner/kind persisted", w.Code)
		}
	}
}

func TestSessionIdentityKeepsOwnerAndEffectiveSubjectSeparate(t *testing.T) {
	owner, effective := uuid.New(), uuid.New()
	sess := &store.Session{ID: "secret-bearer-cookie", UserID: effective, ImpersonatorUserID: &owner}
	id := sessionIdentity(sess, &store.User{ID: effective})
	if err := id.Validate(); err != nil || id.CallerKind != caller.Human || id.CallerID != owner.String() || id.EffectiveSubject != effective.String() || id.CredentialID != "" {
		t.Fatal("session identity lost provenance or exposed cookie", err)
	}
}
