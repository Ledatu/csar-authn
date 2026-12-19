package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/audit"
	"github.com/ledatu/csar-core/caller"
	csarerrors "github.com/ledatu/csar-core/errors"
	"github.com/ledatu/csar-core/httpx"
)

const apiKeyPrefix = "aurum_pat_"

// Legacy introspectors require the exact v1 length and must reject scoped v2
// keys instead of assuming their historical, hardcoded adverts:read authority.
const apiKeyScopedPrefix = "aurum_pat_v2_"

func (h *Handler) apiKeyStore() store.APICredentialStore {
	keys, _ := h.store.(store.APICredentialStore)
	return keys
}

func (h *Handler) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	user, ok := h.directCredentialOwner(w, r)
	if !ok {
		return
	}
	keys := h.apiKeyStore()
	if keys == nil {
		httpx.WriteError(w, csarerrors.Unavailable("API keys unavailable"))
		return
	}
	items, err := keys.ListAPICredentials(r.Context(), user.ID)
	if err != nil {
		httpx.WriteError(w, csarerrors.Internal(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "max_active": store.CredentialAPIKeyLimit})
}

func validAPIKeyFormat(token string) bool {
	return strings.HasPrefix(token, apiKeyPrefix) && len(token) == len(apiKeyPrefix)+43 ||
		strings.HasPrefix(token, apiKeyScopedPrefix) && len(token) == len(apiKeyScopedPrefix)+43
}

func (h *Handler) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	if !h.checkOwnerMutationOrigin(w, r) {
		return
	}
	user, ok := h.directCredentialOwner(w, r)
	if !ok {
		return
	}
	keyID, err := uuid.Parse(r.PathValue("key_id"))
	if err != nil {
		httpx.WriteError(w, csarerrors.Validation("invalid key_id"))
		return
	}
	keys := h.apiKeyStore()
	if keys == nil {
		httpx.WriteError(w, csarerrors.Unavailable("API keys unavailable"))
		return
	}
	key, err := keys.RevokeAPICredential(r.Context(), user.ID, keyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteError(w, csarerrors.NotFound("API key not found"))
			return
		}
		httpx.WriteError(w, csarerrors.Internal(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
	h.recordAPIKeyAudit(r, user.ID.String(), "api_key.revoke", key)
}

func (h *Handler) handleIntrospectAPIKey(w http.ResponseWriter, r *http.Request) {
	// This endpoint has no public CSAR route and the authn server requires
	// mTLS. In particular, it never accepts a personal key as caller auth.
	if !h.verifiedServiceRouter(r.TLS) {
		httpx.WriteError(w, csarerrors.Forbidden("mTLS required"))
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil ||
		!validAPIKeyFormat(body.Token) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	keys := h.apiKeyStore()
	if keys == nil {
		httpx.WriteError(w, csarerrors.Unavailable("API keys unavailable"))
		return
	}

	key, err := keys.FindAPICredentialByHash(r.Context(), hashValue(body.Token))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	if err != nil {
		httpx.WriteError(w, csarerrors.Internal(err))
		return
	}
	if key == nil || store.ValidateAPICredentialScopes(key.Scopes) != nil {
		httpx.WriteError(w, csarerrors.Unavailable("API key scope data unavailable"))
		return
	}
	if key.CallerID != nil {
		if _, ok := h.store.(store.CallerCredentialStore); !ok {
			httpx.WriteError(w, csarerrors.Unavailable("caller binding unavailable"))
			return
		}
	}
	identity, err := h.credentialIdentity(r.Context(), key.OwnerID, caller.APIKey, key.ID.String())
	if errors.Is(err, errCallerRevoked) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	if err != nil {
		httpx.WriteError(w, csarerrors.Unavailable("caller binding unavailable"))
		return
	}
	if key.CallerID != nil && identity.CallerID != key.CallerID.String() {
		httpx.WriteError(w, csarerrors.Unavailable("caller binding unavailable"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"identity": identity,
		"active":   true, "subject": key.OwnerID.String(), "credential_id": key.ID.String(),
		"seller_id": key.SellerID, "scopes": key.Scopes,
		"expires_at": key.ExpiresAt,
	})
}

func (h *Handler) recordAPIKeyAudit(r *http.Request, actor, action string, key *store.APICredential) {
	if h.auditRecorder == nil || h.transactionalAudit(action) {
		return
	}
	h.recordAuditEvent(r, &audit.Event{
		Actor: actor, Action: action, TargetType: "api_key", TargetID: key.ID.String(),
		ScopeType: "tenant", ScopeID: "wildberries:" + key.SellerID,
	})
}
