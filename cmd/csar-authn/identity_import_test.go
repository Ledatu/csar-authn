package main

import (
	"testing"

	"github.com/ledatu/csar-authn/internal/config"
	"github.com/ledatu/csar-core/authnconfig"
)

func TestIdentityImportLockDSN(t *testing.T) {
	cfg := &config.Config{}
	cfg.Database.DSN = "business-pool"
	if identityImportLockDSN(cfg) != "" {
		t.Fatal("absent importer acquired a lock endpoint")
	}
	cfg.IdentityImport = &authnconfig.IdentityImportConfig{LockDatabaseDSN: "session-pool"}
	if identityImportLockDSN(cfg) != "" {
		t.Fatal("disabled importer acquired a lock endpoint")
	}
	cfg.IdentityImport.Enabled = true
	if identityImportLockDSN(cfg) != "session-pool" {
		t.Fatal("dedicated session endpoint not selected")
	}
	cfg.IdentityImport.LockDatabaseDSN = ""
	if identityImportLockDSN(cfg) != "" {
		t.Fatal("unexpected fallback to business pool")
	}
}
