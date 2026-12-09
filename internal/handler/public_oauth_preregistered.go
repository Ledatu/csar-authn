package handler

import (
	"encoding/json"
	"errors"

	"github.com/ledatu/csar-authn/internal/store"
)

func (u *credentialIssuer) loadPreRegisteredClients() error {
	registry := make(map[string]store.OAuthClient)
	for _, entry := range u.cfg.PublicOAuth.PreRegisteredClients {
		if !validOAuthMetadataURL(entry.ClientID) {
			return errors.New("invalid pre-registered OAuth client identifier")
		}
		if _, ok := registry[entry.ClientID]; ok {
			return errors.New("duplicate pre-registered OAuth client identifier")
		}
		raw, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		c, err := decodeOAuthClient(raw, entry.ClientID)
		if err != nil {
			return errors.New("invalid pre-registered OAuth client metadata")
		}
		registry[entry.ClientID] = c
	}
	u.preRegistered = registry
	return nil
}
