package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/gatewayctx"
	"github.com/ledatu/csar-core/httpx/clientx"
	"golang.org/x/time/rate"
)

func TestPublicOAuthFailureAuditAnonymousSafeAndCorrelated(t *testing.T) {
	h, _, _ := newSessionsHandler(t, nil)
	u := &credentialIssuer{h: h, auditFailures: rate.NewLimiter(10, 10)}
	fake := &caller.Identity{Version: 1, CallerKind: caller.Agent, CallerID: "forged", OwnerSubject: "victim", EffectiveSubject: "victim", CredentialKind: caller.APIKey, Assurance: caller.Verified}
	ctx := gatewayctx.NewContext(context.Background(), &gatewayctx.Identity{Subject: "victim", Caller: fake, Origin: &gatewayctx.Origin{Caller: fake, OperationID: uuid.NewString(), ExpiresAt: time.Now().Add(time.Hour)}})
	r := httptest.NewRequest("GET", "/oauth/credentials/authorize?client_id=https%3A%2F%2Fclient.example%2Fid&state=state-secret&code_challenge=pkce-secret&redirect_uri=https%3A%2F%2Fother.example%2Fcallback", nil).WithContext(ctx)
	id := uuid.NewString()
	r.Header.Set("X-Request-ID", id)
	r.Header.Set("Authorization", "Bearer bearer-secret")
	r.AddCookie(&http.Cookie{Name: "session", Value: "cookie-secret"})
	w := httptest.NewRecorder()
	u.auditPublicOAuth("authorization", func(w http.ResponseWriter, r *http.Request) {
		publicClientError(w, r, clientFailure(errOAuthClientMetadata, "metadata_redirect", 0))
	})(w, r)
	events := h.auditRecorder.(*mockAuditRecorder).Events()
	if len(events) != 1 || events[0].Actor != "anonymous" || events[0].Caller != nil || events[0].OriginCaller != nil || events[0].OperationID != "" || events[0].RequestID != id || w.Header().Get("X-Request-ID") != id || w.Code != 400 {
		t.Fatal("unsafe/missing failure audit", events, w.Code)
	}
	raw, err := json.Marshal(events[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"victim", "forged", "state-secret", "pkce-secret", "bearer-secret", "cookie-secret", "https://client.example/id", "other.example"} {
		if strings.Contains(string(raw), bad) {
			t.Fatal("audit disclosed request material", bad)
		}
	}
	if !strings.Contains(string(raw), "metadata_redirect") || !strings.Contains(string(raw), hashValue("https://client.example/id")) {
		t.Fatal("safe diagnostics missing")
	}
}
func TestPublicOAuthFailureAuditBoundedAndSuccessSilent(t *testing.T) {
	h, _, _ := newSessionsHandler(t, nil)
	u := &credentialIssuer{h: h, auditFailures: rate.NewLimiter(0, 2)}
	fn := u.auditPublicOAuth("authorization", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(400) })
	for range 4 {
		w := httptest.NewRecorder()
		fn(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != 400 {
			t.Fatal("audit admission changed response")
		}
	}
	if n := len(h.auditRecorder.(*mockAuditRecorder).Events()); n != 2 {
		t.Fatal("unbounded audit", n)
	}
	u.auditPublicOAuth("authorization", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(303) })(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if n := len(h.auditRecorder.(*mockAuditRecorder).Events()); n != 2 {
		t.Fatal("success audited as failure", n)
	}
}
func TestOAuthMetadataFailureClasses(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		media, body string
		err         error
		reason      string
	}{
		{name: "redirect", err: clientx.ErrPublicRedirect, reason: "metadata_redirect"},
		{name: "private destination", err: clientx.ErrNonPublicDestination, reason: "metadata_destination_rejected"},
		{name: "timeout", err: context.DeadlineExceeded, reason: "metadata_fetch_unavailable"},
		{name: "forbidden", status: 403, media: "text/html", body: "private-diagnostic", reason: "metadata_http_status"},
		{name: "upstream", status: 503, media: "application/json", body: "private-diagnostic", reason: "metadata_http_unavailable"},
		{name: "content", status: 200, media: "text/html", body: "private-diagnostic", reason: "metadata_content_type"},
		{name: "json", status: 200, media: "application/json", body: "private-diagnostic", reason: "metadata_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := publicClientFixture(t, &http.Client{Transport: credentialRoundTrip(func(*http.Request) (*http.Response, error) {
				if tc.err != nil {
					return nil, tc.err
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": []string{tc.media}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})})
			_, err := d.fetch(t.Context(), "test-cache", "https://client.example/id")
			var detail *oauthClientFailure
			if !errors.As(err, &detail) || detail.reason != tc.reason || detail.status != tc.status {
				t.Fatalf("unexpected classification: %v", err)
			}
		})
	}
}

func TestPublicOAuthFailureAuditSharedBudgetDoesNotChangeResponse(t *testing.T) {
	h, _, _ := newSessionsHandler(t, nil)
	d, _ := publicClientFixture(t, &http.Client{})
	r := httptest.NewRequest("GET", "/", nil)
	for range 300 {
		if err := d.admit(t.Context(), "mcp.audit.failure", requestPeer(r), 600, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	u := &credentialIssuer{h: h, clients: d, auditFailures: rate.NewLimiter(rate.Inf, 1)}
	w := httptest.NewRecorder()
	u.auditPublicOAuth("authorization", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(400) })(w, r)
	if w.Code != 400 || len(h.auditRecorder.(*mockAuditRecorder).Events()) != 0 {
		t.Fatal("audit budget changed HTTP policy or emitted beyond bound")
	}
	if err := d.admit(t.Context(), "mcp.authorization", requestPeer(r), 600, time.Minute); err != nil {
		t.Fatal("audit budget consumed authorization quota", err)
	}
}
