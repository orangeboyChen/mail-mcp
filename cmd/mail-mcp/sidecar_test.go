package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/config"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/testdb"
)

func TestSidecarHTTPStartup(t *testing.T) {
	const (
		bridge = "synthetic-sidecar-bridge-token-000000"
		key    = "synthetic-mail-business-key-000000"
	)
	g := NewWithT(t)
	addr := address(t)
	configure(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
	t.Setenv("MAIL_MCP_BEARER_TOKEN", key)
	t.Setenv("MCP_SIDECAR_PRINCIPAL", "local:owner")
	_, err := config.Load()
	g.Expect(err).To(MatchError(ContainSubstring("MCP_SIDECAR_UPSTREAM_TOKEN")))
	t.Setenv("MCP_SIDECAR_UPSTREAM_TOKEN", key)
	_, err = config.Load()
	g.Expect(err).To(MatchError(ContainSubstring("must differ")))
	t.Setenv("MCP_SIDECAR_UPSTREAM_TOKEN", bridge)
	_, err = config.Load()
	g.Expect(err).To(MatchError(ContainSubstring("MCP_SIDECAR_GRANT_STATUS_URL")))
	t.Setenv("MCP_SIDECAR_GRANT_STATUS_URL", "http://127.0.0.1:32802/_sidecar/grant-status")
	t.Setenv("MCP_SIDECAR_GRANT_STATUS_TOKEN", "synthetic-grant-status-token-00000000")
	t.Setenv("OAUTH_ISSUER", "https://dex.example.test")
	t.Setenv("OAUTH_CLIENT_ID", "fixture")
	t.Setenv("OAUTH_CLIENT_SECRET", "fixture-secret")
	t.Setenv("OAUTH_ALLOWED_EMAIL", "owner@example.test")
	t.Setenv("MCP_PUBLIC_ORIGIN", "https://mail.example.test")
	_, err = config.Load()
	g.Expect(err).To(MatchError(ContainSubstring("remove native")))
	for _, name := range []string{"OAUTH_ISSUER", "OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OAUTH_ALLOWED_EMAIL"} {
		t.Setenv(name, "")
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, false, "", false, addr) }()
	httpc := &http.Client{Timeout: time.Second}
	code := func(path, proxy, principal, key string) int {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+path,
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
		g.Expect(err).NotTo(HaveOccurred())
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Mcp-Method", "server/discover")
		r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		if principal != "" {
			r.Header.Set("Mcp-Auth-Principal", principal)
			r.Header.Set("Mcp-Auth-Grant-Id", strings.Repeat("g", 43))
		}
		if proxy != "" {
			r.Header.Set("Mcp-Auth-Upstream-Token", proxy)
		}
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		res, err := httpc.Do(r)
		if err != nil {
			return 0
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}
	g.Eventually(func() int { return code("/mcp", "", "", "") }).WithTimeout(5 * time.Second).Should(Equal(http.StatusUnauthorized))
	g.Expect(code("/mcp", bridge, "local:owner", "")).To(Equal(http.StatusOK))
	g.Expect(code("/mcp", "untrusted", "local:owner", "")).To(Equal(http.StatusUnauthorized))
	g.Expect(code("/mcp", bridge, "local:someone-else", "")).To(Equal(http.StatusUnauthorized))
	g.Expect(code("/mcp", "", "", key)).To(Equal(http.StatusOK))
	g.Expect(code("/.idp/token", "", "", "")).To(Equal(http.StatusNotFound))

	cfg, err := config.Load()
	g.Expect(err).NotTo(HaveOccurred())
	store, err := postgres.OpenWithNativeOAuth(ctx, cfg.DatabaseURL, 2, nil, false)
	g.Expect(err).NotTo(HaveOccurred())
	defer store.Close()
	g.Expect(store.DB.Migrator().HasTable("mail_mcp_oauth_grants")).To(BeFalse())
	g.Expect(store.DB.Migrator().HasTable("mail_mcp_provider_tokens")).To(BeTrue())
	cancel()
	g.Eventually(done).WithTimeout(5 * time.Second).Should(Receive(BeNil()))
}

func TestSidecarStatusRejectsUnauthorizedTransport(t *testing.T) {
	g := NewWithT(t)
	configure(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", "postgres://fixture.invalid")
	t.Setenv("MCP_SIDECAR_PRINCIPAL", "local:owner")
	t.Setenv("MCP_SIDECAR_UPSTREAM_TOKEN", "synthetic-sidecar-bridge-token-000000")
	t.Setenv("MCP_SIDECAR_GRANT_STATUS_TOKEN", "synthetic-grant-status-token-00000000")
	t.Setenv("MCP_SIDECAR_GRANT_STATUS_URL", "http://status.example.test/_sidecar/grant-status")
	_, err := config.Load()
	g.Expect(err).To(MatchError(ContainSubstring("MCP_SIDECAR_GRANT_STATUS_URL")))
}
