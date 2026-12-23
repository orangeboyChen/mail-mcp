// Package testdb provisions disposable PostgreSQL databases for integration tests.
package testdb

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func New(t *testing.T) string {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL is required for PostgreSQL integration")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Fatal("TEST_DATABASE_URL must be a PostgreSQL URL")
	}
	name := "mail_mcp_" + strings.ToLower(rand.Text())
	if err := exec.CommandContext(t.Context(), "createdb", "--maintenance-db", raw, name).Run(); err != nil {
		t.Fatalf("create PostgreSQL fixture (requires createdb and CREATEDB): %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, "dropdb", "--maintenance-db", raw, "--force", name).Run(); err != nil {
			t.Errorf("drop PostgreSQL fixture (requires dropdb): %v", err)
		}
	})
	u.Path = "/" + name
	return u.String()
}
