package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ledatu/csar-authn/internal/store"
)

func TestMeReturnsAccountCreationTime(t *testing.T) {
	for _, created := range []time.Time{{}, time.Date(2026, 12, 27, 19, 0, 1, 123000000, time.FixedZone("MSK", 3*3600))} {
		h, st, mgr := newSessionsHandler(t, nil)
		st.SeedUser(&store.User{ID: sessionsTestUserID, CreatedAt: created})
		sess, err := mgr.Create(context.Background(), sessionsTestUserID, "ua", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
		r.AddCookie(&http.Cookie{Name: "session", Value: sess.ID})
		w := httptest.NewRecorder()
		h.handleMe(w, r)
		var body struct {
			CreatedAt *string `json:"created_at"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatalf("invalid profile, HTTP %d", w.Code)
		}
		if created.IsZero() {
			if body.CreatedAt != nil {
				t.Fatal("unknown date must be omitted")
			}
		} else if body.CreatedAt == nil || *body.CreatedAt != created.UTC().Format(time.RFC3339Nano) {
			t.Fatal("expected account creation timestamp in UTC")
		}
	}
}
