package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/felixge/httpsnoop"
	"github.com/google/uuid"
	"github.com/ledatu/csar-core/audit"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/gatewayctx"
	"github.com/ledatu/csar-core/usagebudget"
)

type oauthFailureKey struct{}
type oauthFailureDetail struct {
	Reason         string
	UpstreamStatus int
}
type oauthClientFailure struct {
	cause  error
	reason string
	status int
}

func (e *oauthClientFailure) Error() string { return "OAuth client failure: " + e.reason }
func (e *oauthClientFailure) Unwrap() error { return e.cause }
func clientFailure(cause error, reason string, status int) error {
	return &oauthClientFailure{cause: cause, reason: reason, status: status}
}
func noteOAuthFailure(r *http.Request, reason string, status int) {
	if detail, ok := r.Context().Value(oauthFailureKey{}).(*oauthFailureDetail); ok {
		detail.Reason = reason
		if status < 100 || status > 599 {
			status = 0
		}
		detail.UpstreamStatus = status
	}
}
func noteOAuthClientError(r *http.Request, err error) {
	var detail *oauthClientFailure
	var limited *usagebudget.Exceeded
	switch {
	case errors.As(err, &detail):
		noteOAuthFailure(r, detail.reason, detail.status)
	case errors.As(err, &limited):
		noteOAuthFailure(r, "admission_limited", 0)
	default:
		noteOAuthFailure(r, "client_unavailable", 0)
	}
}

// The event describes an unauthenticated attempt, never an asserted account.
// Local and existing shared Redis admission bound audit amplification separately
// from request admission. Suppression never changes the OAuth response.
func (u *credentialIssuer) auditPublicOAuth(stage string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requestID, err := uuid.Parse(r.Header.Get("X-Request-ID"))
		if err != nil || requestID == uuid.Nil {
			requestID = uuid.New()
		}
		r.Header.Set("X-Request-ID", requestID.String())
		w.Header().Set("X-Request-ID", requestID.String())
		detail := &oauthFailureDetail{Reason: "request_rejected"}
		r = r.WithContext(context.WithValue(r.Context(), oauthFailureKey{}, detail))
		metrics := httpsnoop.CaptureMetricsFn(w, func(writer http.ResponseWriter) { next(writer, r) })
		if metrics.Code < 400 || u.h.auditRecorder == nil || u.auditFailures == nil || !u.auditFailures.Allow() {
			return
		}
		if u.clients != nil && u.clients.admit(r.Context(), "mcp.audit.failure", requestPeer(r), 600, time.Minute) != nil {
			return
		}
		metadata := struct {
			Stage          string `json:"stage"`
			Reason         string `json:"reason"`
			Status         int    `json:"http_status"`
			UpstreamStatus int    `json:"upstream_status,omitempty"`
			ClientHash     string `json:"client_id_sha256,omitempty"`
		}{Stage: stage, Reason: detail.Reason, Status: metrics.Code, UpstreamStatus: detail.UpstreamStatus}
		if len(r.URL.RawQuery) <= 4096 {
			if q, err := url.ParseQuery(r.URL.RawQuery); err == nil && len(q["client_id"]) == 1 && q.Get("client_id") != "" && caller.ValidClientID(q.Get("client_id")) {
				metadata.ClientHash = hashValue(q.Get("client_id"))
			}
		}
		raw, err := json.Marshal(metadata)
		if err != nil {
			return
		}
		// Retain correlation only. Transport/session headers cannot attribute a
		// failed pre-login request to a human, agent, owner or delegated operation.
		ctx := gatewayctx.NewContext(r.Context(), &gatewayctx.Identity{RequestID: requestID.String()})
		u.h.recordAuditEvent(r.WithContext(ctx), &audit.Event{Actor: "anonymous", Action: "credentials.oauth." + stage + "_failed", TargetType: "oauth_endpoint", TargetID: stage, ScopeType: "platform", Metadata: raw})
	}
}
