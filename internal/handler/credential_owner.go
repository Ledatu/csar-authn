package handler

import (
	"net/http"
	"slices"

	"github.com/ledatu/csar-authn/internal/store"
	csarerrors "github.com/ledatu/csar-core/errors"
	"github.com/ledatu/csar-core/gatewayctx"
	"github.com/ledatu/csar-core/httpx"
)

func mutationOriginAllowed(r *http.Request, origins []string) bool {
	values := r.Header.Values("Origin")
	return len(values) == 1 && values[0] != "" && slices.Contains(origins, values[0])
}

func (h *Handler) checkOwnerMutationOrigin(w http.ResponseWriter, r *http.Request) bool {
	if !mutationOriginAllowed(r, h.mutationOrigins) {
		httpx.WriteError(w, csarerrors.Forbidden("untrusted request origin"))
		return false
	}
	return true
}

func (h *Handler) directCredentialOwner(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	// Owner-issued credentials require the owner’s direct browser session.
	if len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values(gatewayctx.HeaderCsarAuthorization)) != 0 {
		httpx.WriteError(w, csarerrors.Unauthorized("session required"))
		return nil, false
	}
	sess, user, ok := h.authenticateRequest(w, r)
	if !ok || sess == nil {
		if ok {
			httpx.WriteError(w, csarerrors.Unauthorized("session required"))
		}
		return nil, false
	}
	if sess.ImpersonatorUserID != nil {
		httpx.WriteError(w, csarerrors.Forbidden("credentials require the owner session"))
		return nil, false
	}
	return user, true
}
