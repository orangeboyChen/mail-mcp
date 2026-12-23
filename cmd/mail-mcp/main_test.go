package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/config"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/testdb"
)

func configure(t *testing.T, listen string) {
	t.Helper()
	t.Setenv("MAIL_MCP_DATABASE_URL", "")
	t.Setenv("MAIL_MCP_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("MAIL_MCP_EVENTS", "true")
	t.Setenv("MAIL_MCP_METRICS", "false")
	t.Setenv("MAIL_MCP_BEARER_TOKEN", "")
	t.Setenv("MAIL_MCP_LISTEN", listen)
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
			addr, adminAddress := address(t), address(t)
			configure(t, addr)
			t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
			if authenticated {
				t.Setenv("MAIL_MCP_METRICS", "true")
				t.Setenv("MAIL_MCP_BEARER_TOKEN", strings.Repeat("a", 32))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- run(ctx, false, "", false, adminAddress) }()
			client := &http.Client{Timeout: time.Second}
			get := func(host, path string) int {
				resp, err := client.Get("http://" + host + path)
				if err != nil {
					return 0
				}
				defer resp.Body.Close()
				return resp.StatusCode
			}
			g.Eventually(func() int { return get(addr, "/healthz") }).WithTimeout(5 * time.Second).Should(Equal(204))
			g.Expect(get(addr, "/readyz")).To(Equal(204))
			g.Expect(get(addr, "/mcp")).To(Equal(401))
			g.Expect(get(addr, "/admin/")).To(Equal(404))
			_, port, err := net.SplitHostPort(adminAddress)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(get("localhost:"+port, "/admin/api/session")).To(Equal(200))
			if authenticated {
				g.Expect(get(addr, "/metrics")).To(Equal(200))
			} else {
				g.Expect(get(addr, "/metrics")).To(Equal(404))
			}
			cancel()
			g.Eventually(done).WithTimeout(5 * time.Second).Should(Receive(BeNil()))
		})
	}
}

func TestStartupAndProbes(t *testing.T) {
	g := NewWithT(t)
	configure(t, "invalid")
	g.Expect(run(t.Context(), false, "", false, address(t))).To(MatchError(ContainSubstring("DATABASE_URL")))
	t.Setenv("MAIL_MCP_DATABASE_URL", "invalid database url")
	g.Expect(run(t.Context(), false, "", false, address(t))).To(MatchError(ContainSubstring("literal IP")))
	t.Setenv("MAIL_MCP_LISTEN", "127.0.0.1:0")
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
	t.Setenv("MAIL_MCP_LISTEN", l.Addr().String())
	g.Expect(run(t.Context(), false, "", false, address(t))).To(MatchError(ContainSubstring("address already in use")))
}

func TestStdioAtEOF(t *testing.T) {
	g := NewWithT(t)
	configure(t, "127.0.0.1:0")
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
	configure(t, "127.0.0.1:0")
	t.Setenv("MAIL_MCP_DATABASE_URL", testdb.New(t))
	ctx := t.Context()
	adminAddress := address(t)
	g.Expect(run(ctx, true, "", true, adminAddress)).To(MatchError(ContainSubstring("single command")))
	g.Expect(run(ctx, true, "qq", false, adminAddress)).To(MatchError(ContainSubstring("choose stdio")))
	g.Expect(run(ctx, false, "unknown", false, adminAddress)).To(MatchError(postgres.ErrMailboxMissing))
	f, err := os.CreateTemp(t.TempDir(), "setup")
	g.Expect(err).NotTo(HaveOccurred())
	defer f.Close()
	stdout := os.Stdout
	os.Stdout = f
	err = run(ctx, false, "", true, adminAddress)
	os.Stdout = stdout
	g.Expect(err).NotTo(HaveOccurred())
	raw, err := os.ReadFile(f.Name())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(bytes.TrimSpace(raw)).To(HaveLen(26))

	cfg, err := config.Load()
	g.Expect(err).NotTo(HaveOccurred())
	store, err := postgres.Open(ctx, cfg.DatabaseURL, 4, cfg.EventKey, mcpauth.Identity{})
	g.Expect(err).NotTo(HaveOccurred())
	defer store.Close()
	dir, err := postgres.NewDirectory(store, cfg.ProviderKey)
	g.Expect(err).NotTo(HaveOccurred())
	_, err = dir.Create(ctx, mail.Account{ID: "qq"}, true)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(run(ctx, false, "qq", false, adminAddress)).To(MatchError(ContainSubstring("does not use OAuth")))
	_, err = dir.Create(ctx, mail.Account{ID: "gmail", Provider: "gmail", OAuth: mail.OAuthClient{ID: "client"}}, true)
	g.Expect(err).NotTo(HaveOccurred())
	occupied, err := net.Listen("tcp4", "127.0.0.1:53682")
	if err == nil {
		defer occupied.Close()
		g.Expect(run(ctx, false, "gmail", false, adminAddress)).To(MatchError(ContainSubstring("loopback mailbox authorization port")))
	}
}
