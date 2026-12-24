package integration_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/app"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/transport"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
)

type proxyTransport struct{ http.RoundTripper }

func (p proxyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Del("Authorization")
	r.Header.Set(mcpauth.PrincipalHeader, "synthetic%3Aowner")
	r.Header.Set(mcpauth.GrantHeader, "synthetic_grant")
	return p.RoundTripper.RoundTrip(r)
}

func TestOAuthGrantEventLifecycle(t *testing.T) {
	g := NewWithT(t)
	store := db(t)
	const statusToken = "synthetic-independent-status-token-00001"
	var revoked atomic.Bool
	var unavailable atomic.Bool
	status := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q map[string]string
		if r.Header.Get("Authorization") != "Bearer "+statusToken || json.NewDecoder(r.Body).Decode(&q) != nil || q["grant_id"] != "synthetic_grant" {
			w.WriteHeader(401)
			return
		}
		if unavailable.Load() {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"active": !revoked.Load(), "principal": "synthetic%3Aowner", "expires_at": time.Now().Add(time.Hour)})
	}))
	defer status.Close()
	proxy := mcpauth.NewProxy(status.URL+"/_sidecar/grant-status", statusToken, store.Active, grant)
	store.OAuthGrant = proxy.Active
	a, account, user := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}, imap.CapMove: {}})
	receiver := &receiver{initial: bytes.Repeat([]byte{1}, 32)}
	callback := httptest.NewTLSServer(receiver)
	defer callback.Close()
	roots := x509.NewCertPool()
	roots.AddCert(callback.Certificate())
	policy, err := webhook.ParsePolicy("127.0.0.1/32")
	g.Expect(err).NotTo(HaveOccurred())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	event := &events.Service{Store: store, Accounts: []mail.Account{account}, IMAP: a, Idle: a, Strategy: "imap-idle", MaxWatchers: 2,
		Client: webhook.New(policy, time.Second, &tls.Config{RootCAs: roots}), Log: logger}
	svc := &app.Service{Accounts: event.Accounts, Mailbox: a, Store: store, Events: true}
	endpoint := mcpEndpoint(t, transport.HTTPWithAuthenticator(transport.Server(svc), event, proxy, logger))
	client := &http.Client{Transport: proxyTransport{endpoint.Client().Transport}}
	if endpoint.Client().Transport == nil {
		client.Transport = proxyTransport{http.DefaultTransport}
	}
	meta := map[string]any{"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}}}
	call := func(method string, params any) map[string]json.RawMessage {
		return rpc(t, client, endpoint.URL+"/mcp", method, params, true)
	}
	discovery := string(call("server/discover", meta)["result"])
	g.Expect(discovery).To(ContainSubstring(`"events":{}`))
	g.Expect(discovery).To(ContainSubstring(`"cacheScope":"private"`))
	g.Expect(string(call("events/list", meta)["result"])).To(ContainSubstring("email.received"))
	g.Expect(string(call("tools/list", meta)["result"])).To(ContainSubstring("read_message"))
	g.Expect(string(call("tools/call", map[string]any{"name": "list_accounts", "_meta": meta["_meta"], "arguments": map[string]any{}})["result"])).To(ContainSubstring("mock@example.invalid"))
	inbound(t, user, "INBOX", "old", "old mail")
	sub := call("events/subscribe", map[string]any{"name": events.Name, "_meta": meta["_meta"], "ttlMs": 600000,
		"arguments": map[string]string{}, "delivery": map[string]string{"mode": "webhook", "url": callback.URL + "/hook", "secret": "whsec_" + base64.StdEncoding.EncodeToString(receiver.initial)}})
	g.Expect(sub["error"]).To(BeNil(), string(sub["error"]))
	g.Expect(string(sub["result"])).To(ContainSubstring("sub_"))
	insert := func(id string) {
		inbound(t, user, "INBOX", id, "new mail")
		w, leased, err := store.Lease(t.Context(), postgres.Target{Account: "qq", Folder: "INBOX"}, "oauth-test", time.Minute)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(leased).To(BeTrue())
		g.Expect(event.Reconcile(t.Context(), w, account)).To(Succeed())
		store.Release(t.Context(), w)
	}
	insert("first")
	unavailable.Store(true)
	_, err = event.Deliver(t.Context())
	g.Expect(err).To(HaveOccurred())
	_, deliveries := receiver.snapshot()
	g.Expect(deliveries).To(BeEmpty())
	unavailable.Store(false)
	worked, err := event.Deliver(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(worked).To(BeTrue())
	_, deliveries = receiver.snapshot()
	g.Expect(deliveries).To(HaveLen(1))
	insert("second")
	revoked.Store(true)
	worked, err = event.Deliver(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(worked).To(BeTrue())
	_, deliveries = receiver.snapshot()
	g.Expect(deliveries).To(HaveLen(1))
}
