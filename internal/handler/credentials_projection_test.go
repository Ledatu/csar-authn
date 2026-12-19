package handler

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/authnconfig"
)

func TestCredentialConsentProjectionPagesAndMixedCapacityPG(t *testing.T) {
	f := newCredentialFixture(t)
	f.u.cfg.Profiles[0].ManualIssuance = &authnconfig.CredentialManualIssuance{Family: "connection", MaxTTL: authnconfig.NewDuration(time.Hour)}
	for range 6 {
		f.issue(t)
	}
	legacy := &store.APICredential{ID: uuid.New(), OwnerID: f.owner.ID, SellerID: uuid.NewString(), Label: "Existing API", Scopes: []string{store.APIKeyScopeAdvertsRead}, TokenHash: hashValue("fixture-key"), Prefix: "aurum_sk_fixture", ExpiresAt: time.Now().Add(time.Hour)}
	if err := f.st.CreateAPICredential(t.Context(), legacy, 5); err != nil {
		t.Fatal(err)
	}
	seen := map[uuid.UUID]bool{}
	for _, query := range []string{"?view=consent&kind=oauth_access&limit=5", "?view=consent&kind=oauth_access&limit=5&offset=5"} {
		w := f.send(t, "GET", "/auth/me/credentials"+query, nil, f.u.list, true)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "token_hash") || strings.Contains(w.Body.String(), "pkce") || strings.Contains(w.Body.String(), "Bearer") {
			t.Fatal("secret data in owner projection")
		}
		var out struct {
			Version     int               `json:"version"`
			ConsentOnly bool              `json:"consent_only"`
			Items       []consentListItem `json:"items"`
			Next        *int              `json:"next_offset"`
			Capacity    map[string]struct {
				Active int `json:"active"`
				Limit  int `json:"limit"`
			} `json:"capacity"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.Version != 1 || !out.ConsentOnly || out.Capacity["api_key"].Active != 1 || out.Capacity["api_key"].Limit != 5 || out.Capacity["oauth_access"].Active != 6 || out.Capacity["oauth_access"].Limit != 100 {
			t.Fatal("mixed-family caps lost", w.Body)
		}
		if strings.Contains(query, "offset=5") {
			if len(out.Items) != 1 || out.Next != nil {
				t.Fatal("wrong final page")
			}
		} else if len(out.Items) != 5 || out.Next == nil || *out.Next != 5 {
			t.Fatal("wrong first page")
		}
		for _, item := range out.Items {
			if seen[item.ID] || item.CallerLabel == "" || item.CallerKind != "agent" || item.Constraints.ProfileID != "workspace" || len(item.Constraints.Selection.Resources) != 1 {
				t.Fatal("missing/repeated metadata", item)
			}
			seen[item.ID] = true
		}
	}
	if len(seen) != 6 {
		t.Fatal("lost consent snapshot")
	}
	// Summary clients retain their original bounded contract.
	w := f.send(t, "GET", "/auth/me/credentials", nil, f.u.list, true)
	if w.Code != 200 || strings.Contains(w.Body.String(), `"constraints"`) {
		t.Fatal("default summary changed")
	}
}
func TestCredentialConsentProjectionRejectsAmbiguousQueriesPG(t *testing.T) {
	f := newCredentialFixture(t)
	f.issue(t)
	for _, query := range []string{"?view=wrong", "?view=", "?view=consent&view=consent", "?view=consent&limit=6", "?view=consent&limit=-1", "?view=consent&offset=106", "?view=consent&kind=unknown", "?view=consent&profiles=workspace,workspace", "?view=consent&profile_id=workspace"} {
		w := f.send(t, "GET", "/auth/me/credentials"+query, nil, f.u.list, true)
		if w.Code != 400 {
			t.Fatal("unsafe query accepted", query, w.Code)
		}
	}
	w := f.send(t, "GET", "/auth/me/credentials?view=consent&profiles=other", nil, f.u.list, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatal("foreign profile leaked")
	}
	req := httptest.NewRequest("GET", "/auth/me/credentials?view=consent", nil)
	w = httptest.NewRecorder()
	f.u.list(w, req)
	if w.Code != 401 {
		t.Fatal("owner session missing")
	}
}

func TestInactiveCredentialHistoryPG(t *testing.T) {
	f := newCredentialFixture(t)
	db, err := pgx.Connect(t.Context(), f.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	_, err = db.Exec(t.Context(), `INSERT INTO seller_api_credentials(id,owner_user_id,seller_id,label,token_hash,token_prefix,created_at,expires_at,revoked_at,scopes)
 SELECT gen_random_uuid(),$1,'north','Archived '||i,repeat(i::text,64),'never-return',now()-i*interval '1 day',
 CASE WHEN i=2 THEN now()-interval '1 hour' ELSE now()+interval '1 hour' END,
 CASE WHEN i=1 THEN now() END,ARRAY['adverts:read'] FROM generate_series(1,3) i`, f.owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	const path = "/auth/me/credentials?view=history&kind=api_key"
	for i, q := range []string{"&offset=0&limit=1", "&offset=1&limit=1", "&offset=2&limit=1"} {
		w := f.send(t, "GET", path+q, nil, f.u.list, true)
		var out struct {
			Items []store.CredentialKeyHistory `json:"items"`
		}
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &out) != nil || strings.Contains(w.Body.String(), "never-return") || strings.Contains(w.Body.String(), "hash") {
			t.Fatal("unsafe history", w.Code)
		}
		if i == 2 {
			if len(out.Items) != 0 {
				t.Fatal("active record leaked")
			}
			continue
		}
		if len(out.Items) != 1 || out.Items[0].ResourceID != "north" || (out.Items[0].RevokedAt != nil) != (i == 0) || (out.Items[0].ExpiresAt.Before(time.Now())) != (i == 1) {
			t.Fatal("incorrect history")
		}
	}
	if rows, err := f.st.ListCredentialHistory(t.Context(), uuid.New(), 0, 1); err != nil || len(rows) != 0 {
		t.Fatal("foreign history")
	}
	for _, q := range []string{"&limit=0", "&limit=101", "&offset=-1", "&offset=99&limit=2", "&view=consent", "&kind=oauth_access", "&owner=foreign"} {
		if w := f.send(t, "GET", path+q, nil, f.u.list, true); w.Code != 400 {
			t.Fatal(q, w.Code)
		}
	}
}
