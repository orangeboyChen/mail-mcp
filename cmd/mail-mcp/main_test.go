package main

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
)

const localAccounts = `[{"id":"qq","address":"fixture@example.invalid","authorization_code":"synthetic","access":{"direct":{}}}]`

func configure(t *testing.T, listen string) {
	t.Helper()
	t.Setenv("MAIL_MCP_ACCOUNTS", localAccounts)
	t.Setenv("MAIL_MCP_ACCOUNTS_FILE", "")
	t.Setenv("MAIL_MCP_DATABASE_URL", "")
	t.Setenv("MAIL_MCP_GATEWAY_KEY", "")
	t.Setenv("MAIL_MCP_EVENT_KEY", "")
	t.Setenv("MAIL_MCP_EVENTS", "false")
	t.Setenv("MAIL_MCP_METRICS", "false")
	t.Setenv("MAIL_MCP_BEARER_TOKEN", "")
	t.Setenv("MAIL_MCP_LISTEN", listen)
	t.Setenv("MAIL_MCP_ADMIN_ORIGIN", "")
	t.Setenv("MAIL_MCP_ADMIN_LISTEN", "")
}

func address(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	defer l.Close()
	return l.Addr().String()
}

func TestHTTPReadOnlyAndManagedModes(t *testing.T) {
	for _, managed := range []bool{false, true} {
		name := "read-only"
		if managed {
			name = "managed"
		}
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			addr := address(t)
			configure(t, addr)
			if managed {
				db := os.Getenv("TEST_DATABASE_URL")
				if db == "" {
					t.Skip("TEST_DATABASE_URL is required for managed startup")
				}
				t.Setenv("MAIL_MCP_DATABASE_URL", db)
				t.Setenv("MAIL_MCP_EVENTS", "true")
				t.Setenv("MAIL_MCP_METRICS", "true")
				t.Setenv("MAIL_MCP_BEARER_TOKEN", strings.Repeat("a", 32))
				t.Setenv("MAIL_MCP_EVENT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- run(ctx, false, "", false) }()
			client := &http.Client{Timeout: time.Second}
			get := func(path string) int {
				response, err := client.Get("http://" + addr + path)
				if err != nil {
					return 0
				}
				defer response.Body.Close()
				return response.StatusCode
			}
			g.Eventually(func() int { return get("/healthz") }).WithTimeout(5 * time.Second).Should(Equal(204))
			g.Expect(get("/readyz")).To(Equal(204))
			g.Expect(get("/mcp")).To(Equal(http.StatusUnauthorized))
			if managed {
				g.Expect(get("/metrics")).To(Equal(200))
			} else {
				g.Expect(get("/metrics")).To(Equal(404))
			}
			cancel()
			g.Eventually(done).WithTimeout(5 * time.Second).Should(Receive(BeNil()))
		})
	}
}

func TestStartupAndProbes(t *testing.T) {
	g := NewWithT(t)
	configure(t, "invalid")
	g.Expect(run(t.Context(), false, "", false)).To(MatchError(ContainSubstring("literal IP")))
	configure(t, "127.0.0.1:0")
	t.Setenv("MAIL_MCP_DATABASE_URL", "invalid database url")
	g.Expect(run(t.Context(), false, "", false)).To(MatchError(ContainSubstring("configuration")))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	defer l.Close()
	t.Setenv("MAIL_MCP_LISTEN", l.Addr().String())
	t.Setenv("MAIL_MCP_DATABASE_URL", "")
	g.Expect(run(t.Context(), false, "", false)).To(MatchError(ContainSubstring("address already in use")))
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
	if db := os.Getenv("TEST_DATABASE_URL"); db != "" {
		t.Setenv("MAIL_MCP_DATABASE_URL", db)
		t.Setenv("MAIL_MCP_EVENTS", "true")
		t.Setenv("MAIL_MCP_EVENT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
		g.Expect(run(t.Context(), true, "", false)).To(MatchError(ContainSubstring("require Streamable HTTP")))
		g.Expect(run(t.Context(), false, "", false)).To(MatchError(ContainSubstring("require a gateway")))
	}
}

func TestStdioAtEOF(t *testing.T) {
	g := NewWithT(t)
	configure(t, "127.0.0.1:0")
	in, writer, err := os.Pipe()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(writer.Close()).To(Succeed())
	defer in.Close()
	original := os.Stdin
	defer func() { os.Stdin = original }()
	os.Stdin = in
	g.Expect(run(t.Context(), true, "", false)).To(Succeed())
}

func TestMailboxAuthorizationStartup(t *testing.T) {
	g := NewWithT(t)
	configure(t, "127.0.0.1:0")
	g.Expect(run(t.Context(), true, "qq", false)).To(MatchError(ContainSubstring("choose stdio")))
	g.Expect(run(t.Context(), false, "qq", false)).To(MatchError(ContainSubstring("does not use OAuth")))
	g.Expect(run(t.Context(), false, "foreign", false)).To(MatchError(ContainSubstring("unknown mailbox")))
	account := mail.Account{ID: "gmail", OAuth: mail.OAuthClient{ID: "synthetic"}}
	got, err := authorizationAccount([]mail.Account{account}, "gmail")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(got).To(Equal(account))
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for mailbox OAuth startup")
	}
	t.Setenv("MAIL_MCP_ACCOUNTS", `[{"id":"gmail","provider":"gmail","address":"gmail@example.invalid","oauth":{"client_id":"synthetic"},"access":{"direct":{}}}]`)
	t.Setenv("MAIL_MCP_DATABASE_URL", dsn)
	t.Setenv("MAIL_MCP_PROVIDER_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	g.Expect(run(t.Context(), false, "incorrect-account", false)).To(MatchError(ContainSubstring("unknown mailbox")))
	occupied, err := net.Listen("tcp4", "127.0.0.1:53682")
	if err == nil {
		defer occupied.Close()
		g.Expect(run(t.Context(), false, "gmail", false)).To(MatchError(ContainSubstring("loopback mailbox authorization port")))
	}

}

func TestManagedAdminStartupAndSeparateListener(t *testing.T) {
	g := NewWithT(t)
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL is required for admin startup")
	}
	mcpAddress, adminAddress := address(t), address(t)
	configure(t, mcpAddress)
	g.Expect(run(t.Context(), false, "", true)).To(MatchError(ContainSubstring("ADMIN_ORIGIN")))
	g.Expect(run(t.Context(), true, "", true)).To(MatchError(ContainSubstring("single command")))
	t.Setenv("MAIL_MCP_ACCOUNTS", "")
	t.Setenv("MAIL_MCP_ADMIN_LISTEN", adminAddress)
	t.Setenv("MAIL_MCP_ADMIN_ORIGIN", "http://localhost:"+strings.Split(adminAddress, ":")[1])
	g.Expect(run(t.Context(), false, "", false)).To(MatchError(ContainSubstring("required for mailbox administration")))
	t.Setenv("MAIL_MCP_DATABASE_URL", dbURL)
	t.Setenv("MAIL_MCP_ADMIN_LISTEN", "0.0.0.0:0")
	g.Expect(run(t.Context(), false, "", false)).To(MatchError(ContainSubstring("non-loopback")))
	t.Setenv("MAIL_MCP_ADMIN_LISTEN", adminAddress)
	t.Setenv("MAIL_MCP_PROVIDER_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	f, err := os.CreateTemp(t.TempDir(), "setup")
	g.Expect(err).NotTo(HaveOccurred())
	defer f.Close()
	stdout := os.Stdout
	os.Stdout = f
	err = run(t.Context(), false, "", true)
	os.Stdout = stdout
	g.Expect(err).NotTo(HaveOccurred())
	raw, err := os.ReadFile(f.Name())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(strings.TrimSpace(string(raw))).To(HaveLen(26))
	g.Expect(run(t.Context(), false, "missing", false)).To(MatchError(ContainSubstring("unavailable")))

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ch := make(chan error, 1)
	go func() { ch <- run(ctx, false, "", false) }()
	client := &http.Client{Timeout: time.Second}
	adminURL := "http://localhost:" + strings.Split(adminAddress, ":")[1]
	g.Eventually(func() int {
		r, err := client.Get(adminURL + "/admin/api/session")
		if err != nil {
			return 0
		}
		defer r.Body.Close()
		return r.StatusCode
	}).WithTimeout(4 * time.Second).Should(Equal(200))
	resp, err := client.Get("http://" + mcpAddress + "/admin/")
	g.Expect(err).NotTo(HaveOccurred())
	defer resp.Body.Close()
	g.Expect(resp.StatusCode).To(Equal(404))
	stop()
	g.Eventually(ch).WithTimeout(5 * time.Second).Should(Receive(BeNil()))
}
