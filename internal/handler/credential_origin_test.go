package handler

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ledatu/csar-authn/internal/config"
	"github.com/ledatu/csar-core/authnconfig"
)

func TestOwnerMutationOrigins(t *testing.T) {
	const origin = "https://console.example.test:3010"
	for _, enabled := range []bool{false, true} {
		cfg := &config.Config{Credentials: &authnconfig.CredentialConfig{Enabled: enabled, MutationOrigins: []string{origin}}}
		h := New(nil, nil, nil, nil, nil, nil, nil, nil, nil, slog.Default(), cfg)
		cfg.Credentials.MutationOrigins[0] = "https://different.example.test"
		for _, origins := range [][]string{nil, {""}, {"null"}, {origin, origin}, {origin, "https://other.example.test"}, {"https://different.example.test"}, {"https://console.example.test"}, {"https://console.example.test:3011"}, {"https://seller.aurum-sky.net"}, {origin}} {
			r := httptest.NewRequest(http.MethodPost, "/auth/me/callers", nil)
			r.Header["Origin"] = origins
			w := httptest.NewRecorder()
			want := len(origins) == 1 && origins[0] == origin
			if h.checkOwnerMutationOrigin(w, r) != want || (!want && w.Code != 403) {
				t.Fatal("origin mismatch", origins)
			}
			if mutationOriginAllowed(r, nil) {
				t.Fatal("missing policy allowed")
			}
		}
	}
}
func TestCallerAndKeyMutationsRequireOneOrigin(t *testing.T) {
	th, _, cookie := apiKeyScopeHarness(t)
	for _, fn := range []http.HandlerFunc{th.handler.handleCreateCaller, th.handler.handleRevokeCaller, th.handler.handleRevokeAPIKey} {
		r := httptest.NewRequest("DELETE", "/", nil)
		r.AddCookie(cookie)
		for range 2 {
			r.Header.Add("Origin", "https://console.example.test")
		}
		w := httptest.NewRecorder()
		fn(w, r)
		if w.Code != 403 {
			t.Fatalf("duplicate origin: %d", w.Code)
		}
	}
}
