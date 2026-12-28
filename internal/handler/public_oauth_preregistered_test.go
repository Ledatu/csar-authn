package handler

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ledatu/csar-core/authnconfig"
)

const claudeClientID = "https://claude.ai/oauth/mcp-oauth-client-metadata"
const claudeCallback = "https://claude.ai/api/mcp/auth_callback"

func claudeRegistration() authnconfig.CredentialOAuthClient {
	return authnconfig.CredentialOAuthClient{ClientID: claudeClientID, ClientName: "Claude", RedirectURIs: []string{claudeCallback}, GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, AuthMethod: "none"}
}
func TestPreRegisteredOAuthExactIdentityAndOwnedMetadata(t *testing.T) {
	var calls atomic.Int32
	d, _ := publicClientFixture(t, &http.Client{Transport: credentialRoundTrip(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 404, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("not found"))}, nil
	})})
	u := &credentialIssuer{cfg: authnconfig.CredentialConfig{PublicOAuth: &authnconfig.CredentialPublicOAuth{PreRegisteredClients: []authnconfig.CredentialOAuthClient{claudeRegistration()}}}, clients: d}
	if err := u.loadPreRegisteredClients(); err != nil {
		t.Fatal(err)
	}
	c, err := u.resolvePublicClient(httptest.NewRequest("GET", "/", nil), claudeClientID)
	if err != nil || c.ClientID != claudeClientID || calls.Load() != 0 || !publicOAuthRedirectAllowed(c, claudeCallback) {
		t.Fatal("pre-registration did not bypass fetch safely", err)
	}
	c.RedirectURIs[0] = "https://attacker.example/callback"
	c.GrantTypes[0] = "client_credentials"
	again, err := u.resolvePublicClient(httptest.NewRequest("GET", "/", nil), claudeClientID)
	if err != nil || again.RedirectURIs[0] != claudeCallback || again.GrantTypes[0] != "authorization_code" {
		t.Fatal("registry returned mutable metadata")
	}
	for _, bad := range []string{claudeClientID + "/", strings.Replace(claudeClientID, "claude.ai", "claude.ai.attacker.example", 1), strings.Replace(claudeClientID, "/oauth/", "/OAuth/", 1)} {
		if _, err := u.resolvePublicClient(httptest.NewRequest("GET", "/", nil), bad); err == nil {
			t.Fatal("non-exact client admitted", bad)
		}
	}
	if calls.Load() != 3 {
		t.Fatal("other clients stopped using protected fetch", calls.Load())
	}
	if publicOAuthRedirectAllowed(again, claudeCallback+"?extra=1") || publicOAuthRedirectAllowed(again, claudeCallback+"/") || publicOAuthRedirectAllowed(again, "https://attacker.example/callback") {
		t.Fatal("callback binding widened")
	}
	// Removal cannot retain an old registry snapshot.
	u.cfg.PublicOAuth.PreRegisteredClients = nil
	if err := u.loadPreRegisteredClients(); err != nil {
		t.Fatal(err)
	}
	if _, err := u.resolvePublicClient(httptest.NewRequest("GET", "/", nil), claudeClientID); err == nil {
		t.Fatal("removed registration retained")
	}
}
func TestPreRegisteredOAuthRejectsUnsafeStartupMetadata(t *testing.T) {
	for name, change := range map[string]func(*authnconfig.CredentialOAuthClient){
		"root identifier":   func(c *authnconfig.CredentialOAuthClient) { c.ClientID = "https://claude.ai/" },
		"query identifier":  func(c *authnconfig.CredentialOAuthClient) { c.ClientID += "?token=secret" },
		"traversal":         func(c *authnconfig.CredentialOAuthClient) { c.ClientID = "https://claude.ai/a/../client" },
		"secret auth":       func(c *authnconfig.CredentialOAuthClient) { c.AuthMethod = "client_secret_basic" },
		"wildcard callback": func(c *authnconfig.CredentialOAuthClient) { c.RedirectURIs = []string{"https://*.claude.ai/callback"} },
		"missing callback":  func(c *authnconfig.CredentialOAuthClient) { c.RedirectURIs = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := claudeRegistration()
			change(&c)
			u := &credentialIssuer{cfg: authnconfig.CredentialConfig{PublicOAuth: &authnconfig.CredentialPublicOAuth{PreRegisteredClients: []authnconfig.CredentialOAuthClient{c}}}}
			if u.loadPreRegisteredClients() == nil {
				t.Fatal("unsafe registration accepted")
			}
		})
	}
	c := claudeRegistration()
	u := &credentialIssuer{cfg: authnconfig.CredentialConfig{PublicOAuth: &authnconfig.CredentialPublicOAuth{PreRegisteredClients: []authnconfig.CredentialOAuthClient{c, c}}}}
	if u.loadPreRegisteredClients() == nil {
		t.Fatal("duplicate accepted")
	}
}
func TestPreRegisteredOAuthFullConsentTokenAndRefreshPG(t *testing.T) {
	f := newPublicCredentialFixture(t)
	runPreRegisteredConsentPG(t, f, authnconfig.CredentialOAuthClient{ClientID: f.clientID, ClientName: "Self-declared app", RedirectURIs: []string{"http://127.0.0.1:4000/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, AuthMethod: "none"})
}

func TestPreRegisteredWebOAuthWithUILocalesPG(t *testing.T) {
	f := newPublicCredentialFixture(t)
	f.clientID = "https://client.example.test/web.json"
	f.callbackURI = "https://client.example.test/oauth/callback"
	f.uiLocales = "ru-RU en"
	runPreRegisteredConsentPG(t, f, authnconfig.CredentialOAuthClient{
		ClientID: f.clientID, ClientName: "Self-declared app", ApplicationType: "web",
		RedirectURIs: []string{f.callback()}, GrantTypes: []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"}, AuthMethod: "none",
	})
}

func runPreRegisteredConsentPG(t *testing.T, f *publicCredentialFixture, entry authnconfig.CredentialOAuthClient) {
	t.Helper()
	f.u.cfg.PublicOAuth.PreRegisteredClients = []authnconfig.CredentialOAuthClient{entry}
	if err := f.u.loadPreRegisteredClients(); err != nil {
		t.Fatal(err)
	}
	f.u.clients.http = &http.Client{Transport: credentialRoundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("pre-registration performed network fetch")
		return nil, context.Canceled
	})}
	runPublicOAuthConsentTokenAndRefreshPG(t, f)
}
