package store

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/httpx"
)

const CredentialSchemaVersion = 1
const CredentialFormatVersion = 1
const CredentialAPIKeyLimit = 5
const CredentialOAuthLimit = 100
const MaxCredentialJSONBytes = 128 << 10

var (
	ErrAPICredentialLimit        = errors.New("active API credential limit reached")
	ErrCredentialConnectionLimit = errors.New("active connection credential limit reached")
	ErrCredentialInvalid         = errors.New("invalid credential state or binding")
	ErrCredentialRequestLimit    = errors.New("credential authorization capacity reached")
	ErrCredentialReplay          = errors.New("credential replay; family revoked")
)

type SecretPurpose string

const (
	SecretAccess    SecretPurpose = "access"
	SecretCode      SecretPurpose = "authorization_code"
	SecretRefresh   SecretPurpose = "refresh"
	SecretExchange  SecretPurpose = "exchange"
	SecretDiscovery SecretPurpose = "discovery"
	SecretResource  SecretPurpose = "resource"
)

// CredentialGrant is the sole owner/caller/consent/deadline authority. These are
// storage values, not public DTOs. New families never create legacy binding rows.
type CredentialGrant struct {
	Imported              bool
	ID, OwnerID, CallerID uuid.UUID
	SchemaVersion         int
	Kind                  caller.CredentialKind
	Constraints           authntokens.GrantConstraints
	ClientBinding         *CredentialClientBinding
	Label                 string
	CreatedAt, ExpiresAt  time.Time
	RevokedAt, LastUsedAt *time.Time
}

type CredentialClientBinding struct {
	ClientName     string `json:"client_name,omitempty"`
	Resource       string `json:"resource,omitempty"`
	Version        int    `json:"version"`
	ClientID       string `json:"client_id"`
	RedirectURI    string `json:"redirect_uri"`
	RefreshAllowed bool   `json:"refresh_allowed"`
	PKCEChallenge  string `json:"pkce_challenge"`
}

type CredentialSecret struct {
	ID, GrantID          uuid.UUID
	Purpose              SecretPurpose
	FormatVersion        int
	TokenHash            string
	CreatedAt, ExpiresAt time.Time
	SpentAt              *time.Time
	Resource             *authntokens.ResourceRef
	ParentID             *uuid.UUID
}

type CredentialState struct {
	CallerKind caller.Kind
	Grant      CredentialGrant
	Secret     CredentialSecret
}

// CredentialUse carries exact expected authority, not authority supplied by an
// untrusted caller. The issuer authenticates the request before constructing it.
// A resource proof must present its exact resource; no wildcard/namespace fallback.
type CredentialUse struct {
	Hash                                 string
	Purpose                              SecretPurpose
	FormatVersion                        int
	OwnerID, CallerID                    uuid.UUID
	ProfileID                            string
	ProfileRevision                      uint64
	Audience                             string
	Resource                             *authntokens.ResourceRef
	ClientID, RedirectURI, PKCEChallenge string
}

type CredentialAuthorizationRequest struct {
	ID                   string
	SchemaVersion        int
	BrowserHash          string
	ClientBinding        CredentialClientBinding
	ProfileID            string
	ProfileRevision      uint64
	Audience             string
	Scopes, Namespaces   []string
	State                string
	CreatedAt, ExpiresAt time.Time
	ConsumedAt           *time.Time
}

// GenericCredentialStore is opt-in; adding it does not activate generic issuers.
// Approval requires a live direct owner session at the issuer boundary (U07).
// All credential mutations require the existing transactional audit outbox.
type GenericCredentialStore interface {
	GenericCredentialsReady() bool
	FindCredentialRefresh(context.Context, string) (CredentialState, error)
	IssueCredentialResource(context.Context, uuid.UUID, uuid.UUID, CredentialSecret) error
	GetCredentialGrant(context.Context, uuid.UUID, uuid.UUID) (CredentialGrant, error)
	ListCredentialGrants(context.Context, uuid.UUID) ([]CredentialGrant, error)
	CreateCredentialGrant(context.Context, *CredentialGrant, []CredentialSecret, *Caller) error
	FindCredentialSecret(context.Context, string, SecretPurpose, int) (CredentialState, error)
	ExchangeCredentialSecret(context.Context, CredentialUse, []CredentialSecret) (CredentialState, error)
	UseCredentialAccess(context.Context, CredentialUse, string, authntokens.ResourceRef) (CredentialState, error)
	RevokeCredentialGrant(context.Context, uuid.UUID, uuid.UUID) error
	BeginCredentialAuthorization(context.Context, CredentialAuthorizationRequest) error
	CredentialAuthorization(context.Context, string, string) (CredentialAuthorizationRequest, error)
	ApproveCredentialAuthorization(context.Context, string, string, *CredentialGrant, CredentialSecret, *Caller) error
	DenyCredentialAuthorization(context.Context, string, string, uuid.UUID) (CredentialAuthorizationRequest, error)
}

func ValidCredentialHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// DecodeCredentialJSON reuses the shared strict decoder, including nested unknown
// fields/case aliases, and preserves uint64 profile revisions without float casts.
func DecodeCredentialJSON(raw []byte, value any) error {
	if len(raw) == 0 || len(raw) > MaxCredentialJSONBytes {
		return ErrCredentialInvalid
	}
	r := &http.Request{Body: io.NopCloser(bytes.NewReader(raw))}
	if httpx.ReadStrictJSON(r, value) != nil {
		return ErrCredentialInvalid
	}
	return nil
}

func (b *CredentialClientBinding) Validate() error {
	if b == nil || (b.Version != 1 && b.Version != 2) || !boundedCredentialText(b.ClientID, 2048, false) || !boundedCredentialText(b.RedirectURI, 2048, false) || len(b.PKCEChallenge) != 43 {
		return ErrCredentialInvalid
	}
	if b.Version == 1 && (b.ClientName != "" || b.Resource != "") || b.Version == 2 && (!boundedCredentialText(b.ClientName, 320, false) || utf8.RuneCountInString(b.ClientName) > 80 || !authntokens.ValidAudience(b.Resource)) {
		return ErrCredentialInvalid
	}
	u, e := url.Parse(b.RedirectURI)
	if e != nil || u.Scheme == "" || u.Fragment != "" || u.User != nil {
		return ErrCredentialInvalid
	}
	for _, c := range b.PKCEChallenge {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return ErrCredentialInvalid
		}
	}
	return nil
}
func boundedCredentialText(s string, max int, empty bool) bool {
	return (empty || s != "") && len(s) <= max && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}
func (g *CredentialGrant) Validate() error {
	if g == nil || g.ID == uuid.Nil || g.OwnerID == uuid.Nil || (!g.Imported && g.CallerID == uuid.Nil) || g.SchemaVersion != CredentialSchemaVersion || g.Constraints.Validate() != nil || !boundedCredentialText(g.Label, 320, true) || g.CreatedAt.IsZero() || !g.ExpiresAt.After(g.CreatedAt) {
		return ErrCredentialInvalid
	}
	if g.Imported && (g.Kind != caller.APIKey || g.Constraints.Selection.Mode != authntokens.Selected || len(g.Constraints.Selection.Resources) != 1 || len(g.Constraints.Namespaces) != 1) {
		return ErrCredentialInvalid
	}
	if g.Kind != caller.APIKey && g.Kind != caller.OAuthAccess {
		return ErrCredentialInvalid
	}
	if g.ClientBinding != nil && (g.Kind != caller.OAuthAccess || g.ClientBinding.Validate() != nil) {
		return ErrCredentialInvalid
	}
	return nil
}
func (s *CredentialSecret) Validate(g *CredentialGrant) error {
	if s == nil || g == nil || s.ID == uuid.Nil || s.GrantID != g.ID || s.FormatVersion != CredentialFormatVersion || !ValidCredentialHash(s.TokenHash) || s.CreatedAt.IsZero() || s.CreatedAt.Before(g.CreatedAt) || !s.ExpiresAt.After(s.CreatedAt) || s.ExpiresAt.After(g.ExpiresAt) || s.ParentID != nil && (*s.ParentID == uuid.Nil || *s.ParentID == s.ID) {
		return ErrCredentialInvalid
	}
	if g.Imported && (s.Purpose != SecretAccess || s.ParentID != nil || !s.ExpiresAt.Equal(g.ExpiresAt)) {
		return ErrCredentialInvalid
	}
	switch s.Purpose {
	case SecretAccess, SecretExchange, SecretDiscovery:
		if s.Resource != nil {
			return ErrCredentialInvalid
		}
	case SecretCode, SecretRefresh:
		if g.ClientBinding == nil || s.Resource != nil || s.Purpose == SecretRefresh && !g.ClientBinding.RefreshAllowed {
			return ErrCredentialInvalid
		}
	case SecretResource:
		if s.Resource == nil || s.Resource.Validate() != nil || !slices.Contains(g.Constraints.Namespaces, s.Resource.Namespace) || g.Constraints.Selection.Mode == authntokens.Selected && !slices.Contains(g.Constraints.Selection.Resources, *s.Resource) {
			return ErrCredentialInvalid
		}
	default:
		return ErrCredentialInvalid
	}
	return nil
}
func (r *CredentialAuthorizationRequest) Validate() error {
	if r == nil || r.SchemaVersion != 1 || !authntokens.ValidProfileID(r.ID) || !ValidCredentialHash(r.BrowserHash) || r.ClientBinding.Validate() != nil || !authntokens.ValidProfileID(r.ProfileID) || r.ProfileRevision == 0 || !authntokens.ValidAudience(r.Audience) || !authntokens.ValidScopes(r.Scopes) || !authntokens.ValidNamespaces(r.Namespaces) || !boundedCredentialText(r.State, 2048, true) || r.CreatedAt.IsZero() || !r.ExpiresAt.After(r.CreatedAt) || r.ExpiresAt.Sub(r.CreatedAt) > 5*time.Minute {
		return ErrCredentialInvalid
	}
	return nil
}

// CredentialCapacity is a read-only admission hint. Mutations still check the
// same mixed legacy/generic ceilings under the owner lock.
type CredentialCapacity struct{ APIKeys, Connections int }
type CredentialCapacityReader interface {
	CredentialCapacity(context.Context, uuid.UUID) (CredentialCapacity, error)
}

// CredentialKeyHistory contains inactive metadata only. It cannot authorize a request.
type CredentialKeyHistory struct {
	ID         uuid.UUID  `json:"id"`
	ResourceID string     `json:"resource_id"`
	Label      string     `json:"label"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

const CredentialHistoryLimit = 100

type CredentialHistoryReader interface {
	ListCredentialHistory(context.Context, uuid.UUID, int, int) ([]CredentialKeyHistory, error)
}
