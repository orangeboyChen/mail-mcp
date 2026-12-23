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
)

const localAccounts = `[{"id":"qq","address":"fixture@example.invalid","authorization_code":"synthetic","access":{"direct":{}}}]`

func configure(t *testing.T, listen string) {
	t.Helper()
	t.Setenv("QQMAIL_ACCOUNTS", localAccounts)
	t.Setenv("QQMAIL_ACCOUNTS_FILE", "")
	t.Setenv("QQMAIL_DATABASE_URL", "")
	t.Setenv("QQMAIL_GATEWAY_KEY", "")
	t.Setenv("QQMAIL_EVENT_KEY", "")
	t.Setenv("QQMAIL_EVENTS", "false")
	t.Setenv("QQMAIL_METRICS", "false")
	t.Setenv("QQMAIL_BEARER_TOKEN", "")
	t.Setenv("QQMAIL_LISTEN", listen)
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
				t.Setenv("QQMAIL_DATABASE_URL", db)
				t.Setenv("QQMAIL_EVENTS", "true")
				t.Setenv("QQMAIL_METRICS", "true")
				t.Setenv("QQMAIL_BEARER_TOKEN", strings.Repeat("a", 32))
				t.Setenv("QQMAIL_EVENT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- run(ctx, false) }()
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
	g.Expect(run(t.Context(), false)).To(MatchError(ContainSubstring("literal IP")))
	configure(t, "127.0.0.1:0")
	t.Setenv("QQMAIL_DATABASE_URL", "invalid database url")
	g.Expect(run(t.Context(), false)).To(MatchError(ContainSubstring("configuration")))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	defer l.Close()
	t.Setenv("QQMAIL_LISTEN", l.Addr().String())
	t.Setenv("QQMAIL_DATABASE_URL", "")
	g.Expect(run(t.Context(), false)).To(MatchError(ContainSubstring("address already in use")))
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
		t.Setenv("QQMAIL_DATABASE_URL", db)
		t.Setenv("QQMAIL_EVENTS", "true")
		t.Setenv("QQMAIL_EVENT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
		g.Expect(run(t.Context(), true)).To(MatchError(ContainSubstring("require Streamable HTTP")))
		g.Expect(run(t.Context(), false)).To(MatchError(ContainSubstring("require a gateway")))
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
	g.Expect(run(t.Context(), true)).To(Succeed())
}
