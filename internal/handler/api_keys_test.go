package handler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/ledatu/csar-authn/internal/store"
)

func TestAPICredentialPublicJSONNeverIncludesSecretOrOwner(t *testing.T) {
	key := store.APICredential{
		ID: uuid.New(), OwnerID: uuid.New(), SellerID: "123",
		TokenHash: strings.Repeat("a", 64), Prefix: "aurum_pat_12345678",
	}
	body, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{key.TokenHash, key.OwnerID.String()} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("credential JSON exposed secret or owner: %s", body)
		}
	}
	if !strings.Contains(string(body), key.Prefix) {
		t.Fatal("credential JSON should retain safe display prefix")
	}
}

func TestLegacyTokenLengths(t *testing.T) {
	for _, prefix := range []string{apiKeyPrefix, apiKeyScopedPrefix} {
		for _, n := range []int{0, 42, 43, 44} {
			if validAPIKeyFormat(prefix+strings.Repeat("a", n)) != (n == 43) {
				t.Fatal("unexpected legacy token length", n)
			}
		}
	}
}
