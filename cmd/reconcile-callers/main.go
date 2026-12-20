// reconcile-callers archives idle identities and records exact OAuth client relationships without touching access.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ledatu/csar-authn/internal/store/postgres"
	"github.com/ledatu/csar-core/gatewayctx"
)

func main() {
	apply := flag.Bool("apply", false, "commit archival, default previews with rollback")
	flag.Parse()
	if err := run(*apply); err != nil {
		fmt.Fprintln(os.Stderr, "reconciliation failed")
		os.Exit(1)
	}
}
func run(apply bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ctx = gatewayctx.NewContext(ctx, &gatewayctx.Identity{Subject: "operator:caller-reconcile"})
	dsn := os.Getenv("CSAR_AUTHN_DATABASE_DSN")
	if dsn == "" {
		return fmt.Errorf("database DSN required")
	}
	s, err := postgres.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	// Operators run after the schema-compatible service wave. Never migrate from this command.
	var schema bool
	if err = s.Pool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE name='033_oauth_caller_lifecycle')`).Scan(&schema); err != nil {
		return err
	}
	if !schema {
		return fmt.Errorf("lifecycle schema required")
	}
	if _, err = s.EnableAuditOutbox(ctx); err != nil {
		return err
	}
	owners, archived, err := s.ReconcileCallers(ctx, apply)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"apply": apply, "owners": owners, "archived": archived})
}
