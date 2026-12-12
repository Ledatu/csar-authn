package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ledatu/csar-core/authnconfig"
)

func codexRegistration() authnconfig.CredentialOAuthClient {
	return authnconfig.CredentialOAuthClient{ClientID: "https://chatgpt.com/oauth/codex/client.json", ClientName: "Codex", ApplicationType: "native", RedirectURIs: []string{"http://127.0.0.1/callback", "http://localhost/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, AuthMethod: "none"}
}

func TestPreRegisteredNativeCodexMetadata(t *testing.T) {
	entry := codexRegistration()
	u := &credentialIssuer{cfg: authnconfig.CredentialConfig{PublicOAuth: &authnconfig.CredentialPublicOAuth{PreRegisteredClients: []authnconfig.CredentialOAuthClient{entry}}}}
	if err := u.loadPreRegisteredClients(); err != nil {
		t.Fatal(err)
	}
	c, err := u.resolvePublicClient(httptest.NewRequest("GET", "/", nil), entry.ClientID)
	if err != nil || c.ApplicationType != "native" || c.ClientName != "Codex" {
		t.Fatal("native metadata lost", err)
	}
	for _, callback := range []string{"http://127.0.0.1:49152/callback", "http://localhost:49152/callback"} {
		if !publicOAuthRedirectAllowed(c, callback) {
			t.Error("dynamic loopback port rejected", callback)
		}
	}
	for _, callback := range []string{"http://127.0.0.1:49152/other", "http://localhost:49152/callback?extra=1", "http://localhost.evil.example:49152/callback", "http://127.0.0.2:49152/callback", "https://localhost:49152/callback"} {
		if publicOAuthRedirectAllowed(c, callback) {
			t.Error("callback binding widened", callback)
		}
	}
	c.ApplicationType = "web"
	if publicOAuthRedirectAllowed(c, "http://localhost:49152/callback") {
		t.Fatal("web client gained native localhost matching")
	}
}

func TestPreRegisteredNativeCodexConsentTokenAndRefreshPG(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "localhost"} {
		t.Run(host, func(t *testing.T) {
			f := newPublicCredentialFixture(t)
			entry := codexRegistration()
			f.clientID = entry.ClientID
			f.expectedClientName = entry.ClientName
			f.callbackURI = "http://" + host + ":49152/callback"
			f.u.cfg.PublicOAuth.PreRegisteredClients = []authnconfig.CredentialOAuthClient{entry}
			if err := f.u.loadPreRegisteredClients(); err != nil {
				t.Fatal(err)
			}
			f.u.clients.http = &http.Client{Transport: credentialRoundTrip(func(*http.Request) (*http.Response, error) {
				t.Fatal("pre-registered native client fetched metadata")
				return nil, context.Canceled
			})}
			runPublicOAuthConsentTokenAndRefreshPG(t, f)
		})
	}
}
