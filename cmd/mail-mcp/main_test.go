package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/admin"
	"github.com/orangeboyChen/mail-mcp/internal/config"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/testdb"
)

func configure(t *testing.T) {
	t.Helper()
	t.Setenv("MAIL_MCP_DATABASE_URL", "")
	t.Setenv("MAIL_MCP_ADMIN_ORIGIN", "")
	t.Setenv("MAIL_MCP_BEARER_TOKEN", "")
	t.Setenv("MAIL_MCP_OAUTH_GRANT_STATUS_URL", "")
	t.Setenv("MAIL_MCP_OAUTH_GRANT_STATUS_TOKEN", "")
	t.Setenv("MAIL_MCP_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
}

func address(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	defer l.Close()
	return l.Addr().String()
}

func TestStandaloneHTTPAndConsole(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		name := "console only"
		if authenticated {
			name = "MCP with bearer"
		}
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			addr := address(t)
			configure(t)
			t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
			const bearer = "synthetic-test-bearer-0000000000000"
			const former = "synthetic-former-token-000000000"
			cfg, err := config.Load()
			g.Expect(err).NotTo(HaveOccurred())
			store, err := postgres.Open(t.Context(), cfg.DatabaseURL, 4, cfg.EventKey)
			g.Expect(err).NotTo(HaveOccurred())
			defer store.Close()
			g.Expect(store.SetTokenGrant(t.Context(), mcpauth.DirectGrant(former))).To(Succeed())
			if authenticated {
				t.Setenv("MAIL_MCP_BEARER_TOKEN", bearer)
				settings, err := store.Settings(t.Context())
				g.Expect(err).NotTo(HaveOccurred())
				settings.Settings.Metrics = true
				_, err = store.SaveSettings(t.Context(), settings)
				g.Expect(err).NotTo(HaveOccurred())
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- run(ctx, false, "", false, addr) }()
			client := &http.Client{Timeout: time.Second}
			get := func(host, path, token string) int {
				req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
				g.Expect(err).NotTo(HaveOccurred())
				req.Host = host
				if token != "" {
					req.Header.Set("Authorization", "Bearer "+token)
				}
				resp, err := client.Do(req)
				if err != nil {
					return 0
				}
				defer resp.Body.Close()
				_, _ = io.Copy(io.Discard, resp.Body)
				return resp.StatusCode
			}
			_, port, err := net.SplitHostPort(addr)
			g.Expect(err).NotTo(HaveOccurred())
			host := "localhost:" + port
			g.Eventually(func() int { return get(host, "/healthz", "") }).WithTimeout(5 * time.Second).Should(Equal(204))
			g.Expect(get(host, "/readyz", "")).To(Equal(204))
			g.Expect(get(host, "/mcp", "")).To(Equal(401))
			g.Expect(get(host, "/mcp", former)).To(Equal(401))
			g.Expect(get(host, "/admin/api/session", "")).To(Equal(200))
			g.Expect(get(addr, "/admin/api/session", "")).To(Equal(403))
			g.Expect(get(host, "/admin/api/settings", "")).To(Equal(401))
			if authenticated {
				g.Expect(get(host, "/metrics", "")).To(Equal(401))
				g.Expect(get(host, "/metrics", bearer)).To(Equal(200))
				g.Expect(get(host, "/admin/api/settings", bearer)).To(Equal(401))
				g.Expect(store.DB.WithContext(ctx).Migrator().RenameTable("mail_mcp_outbox", "unavailable_outbox")).To(Succeed())
				g.Expect(get(host, "/metrics", bearer)).To(Equal(503))
				g.Expect(store.DB.WithContext(ctx).Migrator().RenameTable("mail_mcp_access_token", "unavailable_access_token")).To(Succeed())
				g.Expect(get(host, "/mcp", bearer)).To(Equal(503))
			} else {
				g.Expect(get(host, "/metrics", "")).To(Equal(404))
				g.Expect(get(host, "/mcp", bearer)).To(Equal(401))
				active, err := store.Active(ctx, mcpauth.Identity{Principal: mcpauth.DirectPrincipal, Grant: mcpauth.DirectGrant(former)})
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(active).To(BeFalse())
			}
			cancel()
			g.Eventually(done).WithTimeout(5 * time.Second).Should(Receive(BeNil()))
		})
	}
}

func TestStartupAndProbes(t *testing.T) {
	g := NewWithT(t)
	configure(t)
	g.Expect(run(t.Context(), false, "", false, address(t))).To(MatchError(ContainSubstring("DATABASE_URL")))
	t.Setenv("MAIL_MCP_DATABASE_URL", "invalid database url")
	g.Expect(run(t.Context(), false, "", false, address(t))).To(MatchError(ContainSubstring("configuration")))
	g.Expect(probeLoopback("other")).To(MatchError(ContainSubstring("invalid probe")))
	local, err := net.Listen("tcp", "127.0.0.1:8081")
	if err != nil {
		t.Skip("default probe port already in use")
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(204)
		} else {
			w.WriteHeader(503)
		}
	})}
	go func() { _ = server.Serve(local) }()
	g.Expect(probeLoopback("healthz")).To(Succeed())
	g.Expect(probeLoopback("readyz")).To(MatchError(ContainSubstring("did not succeed")))
	g.Expect(server.Close()).To(Succeed())
	g.Expect(probeLoopback("readyz")).To(HaveOccurred())
	t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	defer l.Close()
	g.Expect(run(t.Context(), false, "", false, l.Addr().String())).To(MatchError(ContainSubstring("address already in use")))
}

func TestStdioAtEOF(t *testing.T) {
	g := NewWithT(t)
	configure(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
	in, writer, err := os.Pipe()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(writer.Close()).To(Succeed())
	defer in.Close()
	original := os.Stdin
	defer func() { os.Stdin = original }()
	os.Stdin = in
	g.Expect(run(t.Context(), true, "", false, address(t))).To(Succeed())
}

func TestSetupAndMailboxAuthorizationFromDatabase(t *testing.T) {
	g := NewWithT(t)
	configure(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
	ctx := t.Context()
	g.Expect(run(ctx, true, "", true, address(t))).To(MatchError(ContainSubstring("single command")))
	g.Expect(run(ctx, true, "qq", false, address(t))).To(MatchError(ContainSubstring("choose stdio")))
	g.Expect(run(ctx, false, "unknown", false, address(t))).To(MatchError(postgres.ErrMailboxMissing))
	f, err := os.CreateTemp(t.TempDir(), "setup")
	g.Expect(err).NotTo(HaveOccurred())
	defer f.Close()
	stdout := os.Stdout
	os.Stdout = f
	err = run(ctx, false, "", true, address(t))
	os.Stdout = stdout
	g.Expect(err).NotTo(HaveOccurred())
	raw, err := os.ReadFile(f.Name())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(bytes.TrimSpace(raw)).To(HaveLen(26))

	cfg, err := config.Load()
	g.Expect(err).NotTo(HaveOccurred())
	store, err := postgres.Open(ctx, cfg.DatabaseURL, 4, cfg.EventKey)
	g.Expect(err).NotTo(HaveOccurred())
	defer store.Close()
	dir, err := postgres.NewDirectory(store, cfg.ProviderKey)
	g.Expect(err).NotTo(HaveOccurred())
	_, err = dir.Create(ctx, mail.Account{ID: "qq"}, true)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(run(ctx, false, "qq", false, address(t))).To(MatchError(ContainSubstring("does not use OAuth")))
	_, err = dir.Create(ctx, mail.Account{ID: "gmail", Provider: "gmail", OAuth: mail.OAuthClient{ID: "client"}}, true)
	g.Expect(err).NotTo(HaveOccurred())
	occupied, err := net.Listen("tcp4", "127.0.0.1:53682")
	if err == nil {
		defer occupied.Close()
		g.Expect(run(ctx, false, "gmail", false, address(t))).To(MatchError(ContainSubstring("loopback mailbox authorization port")))
	}
}

func TestStartupRejectsInvalidPersistedCallbackNetworks(t *testing.T) {
	g := NewWithT(t)
	configure(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
	cfg, err := config.Load()
	g.Expect(err).NotTo(HaveOccurred())
	store, err := postgres.Open(t.Context(), cfg.DatabaseURL, 4, cfg.EventKey)
	g.Expect(err).NotTo(HaveOccurred())
	defer store.Close()
	settings, err := store.Settings(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	settings.Settings.CallbackCIDRs = "invalid-prefix"
	_, err = store.SaveSettings(t.Context(), settings)
	g.Expect(err).To(MatchError(ContainSubstring("trusted callback CIDRs")))
	g.Expect(store.DB.WithContext(t.Context()).Table("mail_mcp_settings").Where(postgres.Eq("id", 1)).
		Select("CallbackCIDRs").Updates(settings.Settings).Error).To(Succeed())
	g.Expect(run(t.Context(), false, "", false, address(t))).To(MatchError(ContainSubstring("trusted callback CIDRs")))
}

func TestHTTPSConsoleOriginFromEnvironment(t *testing.T) {
	g := NewWithT(t)
	configure(t)
	dsn := testdb.New(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", dsn)
	addr := address(t)
	t.Setenv("MAIL_MCP_ADMIN_ORIGIN", "http://mail-admin.example.invalid")
	g.Expect(run(t.Context(), false, "", false, addr)).To(MatchError(ContainSubstring("MAIL_MCP_ADMIN_ORIGIN")))

	const host = "mail-admin.example.invalid"
	const origin = "https://" + host
	t.Setenv("MAIL_MCP_ADMIN_ORIGIN", origin+":443")
	cfg, err := config.Load()
	g.Expect(err).NotTo(HaveOccurred())
	store, err := postgres.Open(t.Context(), dsn, 4, cfg.EventKey)
	g.Expect(err).NotTo(HaveOccurred())
	defer store.Close()
	token, err := admin.SetupToken(t.Context(), store)
	g.Expect(err).NotTo(HaveOccurred())
	body, err := json.Marshal(map[string]string{"setup_token": token})
	g.Expect(err).NotTo(HaveOccurred())

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, false, "", false, addr) }()
	client := &http.Client{Timeout: time.Second}
	path := "/admin/api/passkeys/register/begin"
	g.Eventually(func() int {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/admin/api/session", nil)
		g.Expect(err).NotTo(HaveOccurred())
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}).WithTimeout(5 * time.Second).Should(Equal(200))

	begin := func(requestHost, requestOrigin string) *http.Response {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+path, bytes.NewReader(body))
		g.Expect(err).NotTo(HaveOccurred())
		req.Host = requestHost
		req.Header.Set("Origin", requestOrigin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-Host", host)
		resp, err := client.Do(req)
		g.Expect(err).NotTo(HaveOccurred())
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	g.Expect(begin("internal-proxy.example.invalid", origin).StatusCode).To(Equal(403))
	g.Expect(begin(host, "https://other.example.invalid").StatusCode).To(Equal(403))
	resp := begin(host, origin)
	g.Expect(resp.StatusCode).To(Equal(200))
	var challenge struct {
		PublicKey struct {
			RP struct{ ID string }
		}
	}
	g.Expect(json.NewDecoder(resp.Body).Decode(&challenge)).To(Succeed())
	g.Expect(challenge.PublicKey.RP.ID).To(Equal(host))
	cookies := resp.Cookies()
	g.Expect(cookies).To(HaveLen(1))
	g.Expect(cookies[0].Secure).To(BeTrue())
	g.Expect(cookies[0].HttpOnly).To(BeTrue())

	cancel()
	g.Eventually(done).WithTimeout(5 * time.Second).Should(Receive(BeNil()))
}

func TestEnvironmentBearerRotationAcrossReplicas(t *testing.T) {
	g := NewWithT(t)
	configure(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
	const first = "synthetic-test-bearer-0000000000000"
	const second = "synthetic-test-bearer-0000000000001"
	ctx := t.Context()
	client := &http.Client{Timeout: time.Second}
	start := func(token string) string {
		t.Setenv("MAIL_MCP_BEARER_TOKEN", token)
		addr := address(t)
		child, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- run(child, false, "", false, addr) }()
		t.Cleanup(func() {
			stop()
			g.Eventually(done).WithTimeout(5 * time.Second).Should(Receive(BeNil()))
		})
		url := "http://" + addr
		g.Eventually(func() int {
			resp, err := client.Get(url + "/readyz")
			if err != nil {
				return 0
			}
			defer resp.Body.Close()
			return resp.StatusCode
		}).WithTimeout(5 * time.Second).Should(Equal(204))
		return url
	}
	discover := func(url, token string) int {
		request := []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/mcp", bytes.NewReader(request))
		g.Expect(err).NotTo(HaveOccurred())
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", "server/discover")
		resp, err := client.Do(req)
		g.Expect(err).NotTo(HaveOccurred())
		defer resp.Body.Close()
		return resp.StatusCode
	}

	old := start(first)
	g.Expect(discover(old, first)).To(Equal(200))
	current := start(second)
	g.Expect(discover(current, second)).To(Equal(200))
	g.Expect(discover(current, first)).To(Equal(401))
	g.Expect(discover(old, first)).To(Equal(401))
	g.Expect(discover(old, second)).To(Equal(401))
}

func TestOAuthGatewayStartup(t *testing.T) {
	g := NewWithT(t)
	configure(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
	const statusToken = "synthetic-gateway-status-token-123456789"
	status := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+statusToken {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "principal": "owner", "expires_at": time.Now().Add(time.Hour)})
	}))
	defer status.Close()
	t.Setenv("MAIL_MCP_OAUTH_GRANT_STATUS_URL", status.URL+"/_sidecar/grant-status")
	t.Setenv("MAIL_MCP_OAUTH_GRANT_STATUS_TOKEN", statusToken)
	addr := address(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, false, "", false, addr) }()
	client := &http.Client{Timeout: time.Second}
	g.Eventually(func() int {
		resp, err := client.Get("http://" + addr + "/readyz")
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}).WithTimeout(5 * time.Second).Should(Equal(204))
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`))
	g.Expect(err).NotTo(HaveOccurred())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set(mcpauth.PrincipalHeader, "owner")
	req.Header.Set(mcpauth.GrantHeader, "grant")
	resp, err := client.Do(req)
	g.Expect(err).NotTo(HaveOccurred())
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(resp.StatusCode).To(Equal(200))
	g.Expect(string(body)).To(ContainSubstring("serverInfo"))
	cancel()
	g.Eventually(done).WithTimeout(5 * time.Second).Should(Receive(BeNil()))
}
