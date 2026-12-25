package integration_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/app"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/mcpsidecar"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/transport"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
	"gorm.io/gorm"
)

func TestSidecarMailEventsAndACL(t *testing.T) {
	const bridge = "synthetic-sidecar-bridge-key-00000000"
	g := NewWithT(t)
	store := db(t)
	mailbox, account, user := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}, imap.CapMove: {}})
	receiver := &receiver{initial: bytes.Repeat([]byte{1}, 32)}
	hook := httptest.NewTLSServer(receiver)
	defer hook.Close()
	roots := x509.NewCertPool()
	roots.AddCert(hook.Certificate())
	policy, err := webhook.ParsePolicy("127.0.0.1/32")
	g.Expect(err).NotTo(HaveOccurred())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := &events.Service{Store: store, Accounts: []mail.Account{account}, IMAP: mailbox, Idle: mailbox, MaxWatchers: 2,
		Client: webhook.New(policy, time.Second, &tls.Config{RootCAs: roots}), Log: log}
	svc := &app.Service{Accounts: e.Accounts, Mailbox: mailbox, Store: store, Events: true}
	grant := strings.Repeat("a", 43)
	var disabled, outage atomic.Bool
	var checks atomic.Int32
	status := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checks.Add(1)
		var body struct {
			ID string `json:"grant_id"`
		}
		if r.Header.Get("Authorization") != "Bearer synthetic-mail-grant-status-token-000000" || json.NewDecoder(r.Body).Decode(&body) != nil || body.ID != grant {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if outage.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"active": !disabled.Load(), "principal": "local:owner", "expires_at": time.Now().Add(time.Hour)})
	}))
	defer status.Close()
	env := map[string]string{
		"MCP_SIDECAR_UPSTREAM_TOKEN": bridge, "MCP_SIDECAR_PRINCIPAL": "local:owner",
		"MCP_SIDECAR_GRANT_STATUS_TOKEN": "synthetic-mail-grant-status-token-000000",
		"MCP_SIDECAR_GRANT_STATUS_URL":   status.URL + "/_sidecar/grant-status",
	}
	read := func(k string) string { return env[k] }
	cfg, err := mcpsidecar.FromEnv(read)
	g.Expect(err).NotTo(HaveOccurred())
	check, err := cfg.Status(read)
	g.Expect(err).NotTo(HaveOccurred())
	auth := mcpauth.Sidecar{Config: cfg, Status: check, Direct: store.Active}
	store.OAuthGrant = func(ctx context.Context, _ *gorm.DB, id mcpauth.Identity) (bool, error) { return auth.Active(ctx, id) }
	handler := transport.HTTPWithAuthenticator(transport.Server(svc), e, auth, log)
	rpc := func(method string, params map[string]any, token, owner, key string, wantHTTP int) map[string]json.RawMessage {
		t.Helper()
		params["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}}
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		r.Header.Set("Mcp-Method", method)
		if token != "" {
			r.Header.Set("Mcp-Auth-Upstream-Token", token)
		}
		if owner != "" {
			r.Header.Set("Mcp-Auth-Principal", owner)
			r.Header.Set("Mcp-Auth-Grant-Id", grant)
		}
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		g.Expect(w.Code).To(Equal(wantHTTP), w.Body.String())
		var reply map[string]json.RawMessage
		if wantHTTP == 200 {
			g.Expect(json.Unmarshal(w.Body.Bytes(), &reply)).To(Succeed())
		}
		return reply
	}
	g.Expect(string(rpc("server/discover", map[string]any{}, bridge, "local:owner", "", 200)["result"])).To(ContainSubstring(`"events":{}`))
	g.Expect(string(rpc("events/list", map[string]any{}, bridge, "local:owner", "", 200)["result"])).To(ContainSubstring("email.received"))
	rpc("events/list", map[string]any{}, "invalid", "local:owner", "", 401)
	rpc("events/list", map[string]any{}, bridge, "local:other", "", 401)
	rpc("server/discover", map[string]any{}, "", "", bearer, 200)
	subscription := map[string]any{"name": events.Name, "arguments": map[string]any{}, "delivery": map[string]string{
		"mode": "webhook", "url": hook.URL + "/hook", "secret": "whsec_" + base64.StdEncoding.EncodeToString(receiver.initial),
	}}
	inbound(t, user, "INBOX", "sidecar-before-subscribe", "old")
	g.Expect(rpc("events/subscribe", subscription, bridge, "local:owner", "", 200)["error"]).To(BeNil())
	queue := func(id string) {
		t.Helper()
		inbound(t, user, "INBOX", id, "new")
		w, leased, err := store.Lease(t.Context(), postgres.Target{Account: account.ID, Folder: "INBOX"}, "sidecar-worker", time.Minute)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(leased).To(BeTrue())
		g.Expect(e.Reconcile(t.Context(), w, account)).To(Succeed())
		store.Release(t.Context(), w)
	}
	deliver := func() {
		t.Helper()
		worked, err := e.Deliver(t.Context())
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(worked).To(BeTrue())
	}
	queue("sidecar-first")
	before := checks.Load()
	deliver()
	g.Expect(checks.Load() - before).To(Equal(int32(2)))
	_, deliveries := receiver.snapshot()
	g.Expect(deliveries).To(HaveLen(1))
	queue("sidecar-revoked")
	disabled.Store(true)
	deliver()
	_, deliveries = receiver.snapshot()
	g.Expect(deliveries).To(HaveLen(1))
	disabled.Store(false)
	queue("sidecar-unavailable")
	outage.Store(true)
	deliver()
	_, deliveries = receiver.snapshot()
	g.Expect(deliveries).To(HaveLen(1))
	_, pending, _, err := store.QueueStats(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(pending).To(Equal(1))
}
