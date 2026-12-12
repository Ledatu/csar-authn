package handler

import (
	"net/url"
	"regexp"

	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/authntokens"
)

func validOAuthRedirect(raw string) bool { return authntokens.ValidOAuthRedirect(raw) }

func uniqueParams(v url.Values) bool { return authntokens.UniqueOAuthParameters(v) }

func publicOAuthRedirectAllowed(c store.OAuthClient, redirect string) bool {
	if len(redirect) > 2048 || !validOAuthRedirect(redirect) {
		return false
	}
	u, _ := url.Parse(redirect)
	for _, registered := range c.RedirectURIs {
		if registered == redirect {
			return true
		}
		base, err := url.Parse(registered)
		if err != nil || base == nil || !validOAuthRedirect(registered) {
			continue
		}
		nativeLocalhost := c.ApplicationType == "native" && base.Scheme == "http" && u.Scheme == "http" && base.Hostname() == "localhost" && u.Hostname() == "localhost"
		if (loopbackIP(base) && loopbackIP(u) || nativeLocalhost) && base.Hostname() == u.Hostname() &&
			base.EscapedPath() == u.EscapedPath() && base.RawQuery == u.RawQuery && base.ForceQuery == u.ForceQuery {
			return true
		}
	}
	return false
}

func loopbackIP(u *url.URL) bool {
	return u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
