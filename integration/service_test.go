package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/app"
	"github.com/orangeboyChen/mail-mcp/internal/callbackorigin"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/imapmail"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/smtpmail"
	"github.com/orangeboyChen/mail-mcp/internal/testdb"
	"github.com/orangeboyChen/mail-mcp/internal/transport"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
	pgdriver "gorm.io/driver/postgres"
	"gorm.io/gorm"
)

const (
	bearer        = "synthetic-direct-bearer-00000000000000"
	rotatedBearer = "synthetic-direct-bearer-00000000000001"
	principal     = mcpauth.DirectPrincipal
)

var grant = mcpauth.DirectGrant(bearer)

func openTestStore(t *testing.T, dsn, token string) *postgres.Store {
	t.Helper()
	s, err := postgres.Open(t.Context(), dsn, 12, bytes.Repeat([]byte{5}, 32))
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { _ = s.Close() })
	NewWithT(t).Expect(s.SetTokenGrant(t.Context(), mcpauth.DirectGrant(token))).To(Succeed())
	return s
}

func db(t *testing.T) *postgres.Store {
	t.Helper()
	return openTestStore(t, testdb.New(t), bearer)
}

func rotatedStore(t *testing.T, s *postgres.Store) *postgres.Store {
	t.Helper()
	return openTestStore(t, s.DB.Dialector.(*pgdriver.Dialector).DSN, rotatedBearer)
}

func mockIMAP(t *testing.T, caps imap.CapSet, wrap ...func(imapserver.Session) imapserver.Session) (*imapmail.Adapter, mail.Account, *imapmemserver.User) {
	t.Helper()
	g := NewWithT(t)
	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	cert := certServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	g.Expect(err).NotTo(HaveOccurred())
	ms := imapmemserver.New()
	u := imapmemserver.NewUser("mock", "code")
	for _, folder := range []string{"INBOX", "草稿箱", "已删除", "中文"} {
		g.Expect(u.Create(folder, nil)).To(Succeed())
	}
	ms.AddUser(u)
	s := imapserver.New(&imapserver.Options{Caps: caps, NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
		if len(wrap) > 0 {
			return wrap[0](ms.NewSession()), nil, nil
		}
		return ms.NewSession(), nil, nil
	}})
	go func() { _ = s.Serve(l) }()
	t.Cleanup(func() { _ = s.Close(); _ = l.Close() })
	a := imapmail.New(2*time.Second, 200*time.Millisecond, 1<<20, 1<<16, 6, 6)
	a.TLS = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	t.Cleanup(a.Close)
	account := mail.Account{ID: "qq", Address: "mock@example.invalid", User: "mock", Password: "code", IMAP: l.Addr().String(), Drafts: "草稿箱", Trash: "已删除",
		Access: map[string]mail.Permissions{principal: {Send: true, Organize: true}}}
	return a, account, u
}

type syntheticIdle struct {
	imapserver.Session
	onIdle chan *imapserver.UpdateWriter
}

func (s syntheticIdle) Idle(w *imapserver.UpdateWriter, stop <-chan struct{}) error {
	select {
	case s.onIdle <- w:
	case <-stop:
		return nil
	}
	<-stop
	return nil
}

type literal struct{ *bytes.Reader }

func (r literal) Size() int64 { return r.Reader.Size() }

func inbound(t *testing.T, u *imapmemserver.User, folder, id, subject string, flags ...imap.Flag) *imap.AppendData {
	t.Helper()
	body := fmt.Sprintf("From: sender@example.invalid\r\nTo: mock@example.invalid\r\nCc: team@example.invalid\r\nSubject: %s\r\nMessage-ID: <%s@example.invalid>\r\nReferences: <original@example.invalid>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=test\r\n\r\n--test\r\nContent-Type: text/plain; charset=gb18030\r\nContent-Transfer-Encoding: base64\r\n\r\n1tDOxA==\r\n--test\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=utf-8''%%E4%%B8%%AD.txt\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJj\r\n--test--\r\n", subject, id)
	out, err := u.Append(folder, literal{bytes.NewReader([]byte(body))}, &imap.AppendOptions{Time: time.Now(), Flags: flags})
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return out
}

func rpc(t *testing.T, c *http.Client, endpoint, method string, params any, modern bool) map[string]json.RawMessage {
	t.Helper()
	g := NewWithT(t)
	data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "req", "method": method, "params": params})
	g.Expect(err).NotTo(HaveOccurred())
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, bytes.NewReader(data))
	g.Expect(err).NotTo(HaveOccurred())
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Authorization", "Bearer "+bearer)
	if modern {
		r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		r.Header.Set("Mcp-Method", method)
		if method == "tools/call" {
			r.Header.Set("Mcp-Name", params.(map[string]any)["name"].(string))
		}
	}
	resp, err := c.Do(r)
	g.Expect(err).NotTo(HaveOccurred())
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(resp.StatusCode).To(Equal(http.StatusOK), string(b))
	var out map[string]json.RawMessage
	g.Expect(json.Unmarshal(b, &out)).To(Succeed(), string(b))
	g.Expect(string(out["id"])).To(Equal(`"req"`))
	return out
}

type delivery struct {
	ID, Signature, Sub string
	Body               []byte
}

type receiver struct {
	mu                   sync.Mutex
	initial, replacement []byte
	challenges           int
	deliveries           []delivery
	next                 int
	wrong                bool
}

func (f *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	id, stamp, sig := r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), r.Header.Get("webhook-signature")
	if _, err := strconv.ParseInt(stamp, 10, 64); err != nil {
		http.Error(w, "invalid timestamp", 400)
		return
	}
	valid := false
	for _, key := range [][]byte{f.initial, f.replacement} {
		if len(key) == 0 {
			continue
		}
		h := hmac.New(sha256.New, key)
		fmt.Fprintf(h, "%s.%s.", id, stamp)
		h.Write(body)
		expected := "v1," + base64.StdEncoding.EncodeToString(h.Sum(nil))
		valid = valid || slices.Contains(strings.Fields(sig), expected)
	}
	if !valid || r.Header.Get("X-MCP-Subscription-Id") == "" || r.Header.Get("Content-Type") != "application/json" || stamp == "" {
		http.Error(w, "invalid signature", 400)
		return
	}
	var fields struct {
		Type, Challenge string
		EventID         string `json:"eventId"`
	}
	if json.Unmarshal(body, &fields) != nil {
		http.Error(w, "bad JSON", 400)
		return
	}
	if fields.Type == "verification" {
		f.challenges++
		if f.wrong {
			fields.Challenge = "wrong"
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"challenge": fields.Challenge})
		return
	}
	if fields.EventID != id {
		http.Error(w, "wrong id", 400)
		return
	}
	f.deliveries = append(f.deliveries, delivery{id, sig, r.Header.Get("X-MCP-Subscription-Id"), body})
	if f.next != 0 {
		w.WriteHeader(f.next)
		f.next = 0
		return
	}
	w.WriteHeader(204)
}

func (f *receiver) snapshot() (int, []delivery) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.challenges, slices.Clone(f.deliveries)
}

func mcpEndpoint(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	return server
}

func TestMailEventsEndToEnd(t *testing.T) {
	g := NewWithT(t)
	store := db(t)
	a, account, user := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}, imap.CapMove: {}})
	inbound(t, user, "INBOX", "existing", "incident old")
	receiver := &receiver{initial: bytes.Repeat([]byte{1}, 32), replacement: bytes.Repeat([]byte{2}, 32), next: 503}
	callback := httptest.NewTLSServer(receiver)
	t.Cleanup(callback.Close)
	roots := x509.NewCertPool()
	roots.AddCert(callback.Certificate())
	policy, err := webhook.ParsePolicy("127.0.0.1/32")
	g.Expect(err).NotTo(HaveOccurred())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	makeEvents := func() *events.Service {
		return &events.Service{Store: store, Accounts: []mail.Account{account}, IMAP: a, Idle: a, Strategy: "imap-idle", MaxWatchers: 2,
			Client: webhook.New(policy, time.Second, &tls.Config{RootCAs: roots}), Log: logger}
	}
	e := makeEvents()
	svc := &app.Service{Accounts: e.Accounts, Mailbox: a, Store: store, Events: true}
	gw := mcpEndpoint(t, transport.HTTP(transport.Server(svc), e, store.Active, logger))
	endpoint := gw.URL + "/mcp"
	call := func(m string, p any, modern bool) map[string]json.RawMessage {
		return rpc(t, gw.Client(), endpoint, m, p, modern)
	}
	legacy := map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "synthetic", "version": "1"}}
	meta := map[string]any{"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}}}
	settings, err := store.Settings(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	settings.Settings.Events = false
	settings, err = store.SaveSettings(t.Context(), settings)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(string(call("initialize", legacy, false)["result"])).NotTo(ContainSubstring("events"))
	g.Expect(string(call("server/discover", meta, true)["result"])).NotTo(ContainSubstring("events"))
	g.Expect(string(call("events/list", meta, true)["error"])).To(ContainSubstring("Events are disabled"))
	settings.Settings.Events = true
	settings, err = store.SaveSettings(t.Context(), settings)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(string(call("initialize", legacy, false)["result"])).To(ContainSubstring(`"events":{}`))
	modern := string(call("server/discover", meta, true)["result"])
	g.Expect(modern).To(ContainSubstring(`"events":{}`))
	g.Expect(modern).To(ContainSubstring(`"cacheScope":"private"`))
	g.Expect(modern).To(ContainSubstring("2026-07-28"))
	catalog := string(call("events/list", meta, true)["result"])
	for _, s := range []string{"email.received", "payloadSchema", "inputSchema", "received_at", "account", "folder", "sender", "subject"} {
		g.Expect(catalog).To(ContainSubstring(s))
	}
	g.Expect(string(call("tools/list", meta, true)["result"])).To(ContainSubstring("read_message"))

	subscribe := func(key []byte, filter, url string) map[string]json.RawMessage {
		return call("events/subscribe", map[string]any{"name": events.Name, "_meta": meta["_meta"], "ttlMs": 600000,
			"arguments": map[string]string{"subject": filter, "sender": "sender@"},
			"delivery":  map[string]string{"mode": "webhook", "url": url, "secret": "whsec_" + base64.StdEncoding.EncodeToString(key)}}, true)
	}
	receiver.mu.Lock()
	receiver.wrong = true
	receiver.mu.Unlock()
	origins, err := callbackorigin.Parse("https://agent.example:54443")
	g.Expect(err).NotTo(HaveOccurred())
	e.CallbackOrigins = origins
	g.Expect(string(subscribe(receiver.initial, "wrong", callback.URL+"/unlisted")["error"])).To(ContainSubstring("Callback origin is not configured"))
	e.CallbackOrigins = nil

	bad := string(subscribe(receiver.initial, "wrong", callback.URL+"/bad")["error"])
	g.Expect(bad).To(ContainSubstring("-32015"))
	g.Expect(bad).To(ContainSubstring("challenge_failed"))
	receiver.mu.Lock()
	receiver.wrong = false
	receiver.mu.Unlock()
	sub := subscribe(receiver.initial, "Incident", callback.URL+"/hook")
	g.Expect(sub["error"]).To(BeNil(), string(sub["error"]))
	var result struct {
		ID            string
		RefreshBefore time.Time
		Cursor        *string
		Truncated     bool
	}
	g.Expect(json.Unmarshal(sub["result"], &result)).To(Succeed())
	g.Expect(result.ID).To(HavePrefix("sub_"))
	g.Expect(result.RefreshBefore).To(BeTemporally(">", time.Now()))
	g.Expect(result.Cursor).To(BeNil())
	g.Expect(result.Truncated).To(BeFalse())
	again := subscribe(receiver.initial, " incident ", callback.URL+"/hook")
	g.Expect(string(again["result"])).To(ContainSubstring(result.ID))
	times, _ := receiver.snapshot()
	g.Expect(times).To(Equal(2))

	watchCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() { defer close(stopped); e.Run(watchCtx) }()
	g.Eventually(e.Watchers.Load).WithTimeout(5 * time.Second).Should(Equal(int64(1)))
	count := func() int { _, rows := receiver.snapshot(); return len(rows) }
	g.Consistently(count, 300*time.Millisecond).Should(BeZero())
	inbound(t, user, "INBOX", "other", "newsletter")
	arrival := inbound(t, user, "INBOX", "new", "incident 42")
	g.Eventually(count).WithTimeout(6 * time.Second).Should(Equal(1))
	cancel()
	<-stopped
	_, first := receiver.snapshot()
	g.Expect(string(first[0].Body)).To(ContainSubstring(`"name":"email.received"`))
	g.Expect(string(first[0].Body)).NotTo(ContainSubstring("incident 42"))
	g.Expect(first[0].Sub).To(Equal(result.ID))
	id := (mail.Location{Account: account.ID, Folder: "INBOX", Epoch: arrival.UIDValidity, UID: uint32(arrival.UID)}).ID()
	g.Expect(string(first[0].Body)).To(ContainSubstring(id))
	view := call("tools/call", map[string]any{"name": "read_message", "arguments": map[string]string{"message_id": id}, "_meta": meta["_meta"]}, true)
	g.Expect(string(view["result"])).To(ContainSubstring("中文"))
	rotated := subscribe(receiver.replacement, "incident", callback.URL+"/hook")
	g.Expect(string(rotated["result"])).To(ContainSubstring(result.ID))
	err = store.DB.WithContext(t.Context()).Session(&gorm.Session{AllowGlobalUpdate: true}).
		Table("mail_mcp_outbox").Update("next_attempt", time.Now().Add(-time.Second)).Error
	g.Expect(err).NotTo(HaveOccurred())
	restarted := makeEvents()
	settings.Settings.Events = false
	settings, err = store.SaveSettings(t.Context(), settings)
	g.Expect(err).NotTo(HaveOccurred())
	ok, err := restarted.Deliver(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeFalse())
	g.Expect(count()).To(Equal(1))
	settings.Settings.Events = true
	_, err = store.SaveSettings(t.Context(), settings)
	g.Expect(err).NotTo(HaveOccurred())
	ok, err = restarted.Deliver(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	_, attempts := receiver.snapshot()
	g.Expect(attempts).To(HaveLen(2))
	g.Expect(attempts[1].ID).To(Equal(attempts[0].ID))
	g.Expect(attempts[1].Body).To(Equal(attempts[0].Body))
	g.Expect(strings.Fields(attempts[1].Signature)).To(HaveLen(2))
	ok, err = restarted.Deliver(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeFalse())

	pending := inbound(t, user, "INBOX", "restart", "incident restart catch-up")
	w, leased, err := store.Lease(t.Context(), postgres.Target{Account: "qq", Folder: "INBOX"}, "restart-owner", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(leased).To(BeTrue())
	_, competing, err := store.Lease(t.Context(), w.Target, "different-replica", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(competing).To(BeFalse())
	g.Expect(restarted.Reconcile(t.Context(), w, account)).To(Succeed())
	store.Release(t.Context(), w)
	w, leased, err = store.Lease(t.Context(), w.Target, "other-replica", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(leased).To(BeTrue())
	g.Expect(restarted.Reconcile(t.Context(), w, account)).To(Succeed())
	store.Release(t.Context(), w)
	ok, err = restarted.Deliver(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	_, attempts = receiver.snapshot()
	g.Expect(attempts).To(HaveLen(3))
	g.Expect(string(attempts[2].Body)).To(ContainSubstring((mail.Location{Account: "qq", Folder: "INBOX", Epoch: pending.UIDValidity, UID: uint32(pending.UID)}).ID()))

	unsub := map[string]any{"name": events.Name, "arguments": map[string]string{"subject": "incident", "sender": "sender@"}, "delivery": map[string]string{"url": callback.URL + "/hook"}}
	settings, err = store.Settings(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	settings.Settings.Events = false
	settings, err = store.SaveSettings(t.Context(), settings)
	g.Expect(err).NotTo(HaveOccurred())
	for range 2 {
		g.Expect(string(call("events/unsubscribe", unsub, true)["result"])).To(Equal("{}"))
	}
	settings.Settings.Events = true
	_, err = store.SaveSettings(t.Context(), settings)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(subscribe(receiver.initial, "incident", callback.URL+"/revoked")["result"]).NotTo(BeNil())
	inbound(t, user, "INBOX", "revoked", "incident suppressed by revocation")
	w, leased, err = store.Lease(t.Context(), w.Target, "after-revoke", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(leased).To(BeTrue())
	g.Expect(restarted.Reconcile(t.Context(), w, account)).To(Succeed())
	newStore := rotatedStore(t, store)
	restarted.Store = newStore
	ok, err = restarted.Deliver(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	g.Expect(count()).To(Equal(3))
	active, err := newStore.Active(t.Context(), mcpauth.Identity{Principal: principal, Grant: grant})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(active).To(BeFalse())

	g.Expect(store.DB.WithContext(t.Context()).Migrator().RenameTable("mail_mcp_settings", "unavailable_settings")).To(Succeed())
	current := mcpauth.Identity{Principal: principal, Grant: mcpauth.DirectGrant("rotated")}
	_, problem := restarted.Request(t.Context(), current, "events/list", nil)
	g.Expect(problem).To(HaveField("Code", -32603))
	worked, err := restarted.Deliver(t.Context())
	g.Expect(err).To(HaveOccurred())
	g.Expect(worked).To(BeFalse())
}

func TestIMAPToolOperationsAndSafeMove(t *testing.T) {
	g := NewWithT(t)
	a, account, user := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}})
	ctx := t.Context()
	g.Expect(a.Check(ctx, account)).To(Succeed())
	folders, err := a.Folders(ctx, account)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(folders).To(ContainElement(HaveField("Name", "中文")))
	fixture := inbound(t, user, "中文", "test", "=?GB18030?B?1tDOxA==?=")
	loc := mail.Location{Account: account.ID, Folder: "中文", Epoch: fixture.UIDValidity, UID: uint32(fixture.UID)}
	list, cursor, err := a.List(ctx, account, "中文", mail.Search{From: "sender", To: "team", Unread: true}, 1, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(cursor).To(BeEmpty())
	g.Expect(list).To(HaveLen(1))
	g.Expect(list[0].Subject).To(Equal("中文"))
	msg, err := a.Read(ctx, account, loc, 0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(msg.Text).To(ContainSubstring("中文"))
	g.Expect(msg.Message.References).To(Equal([]string{"original@example.invalid"}))
	g.Expect(msg.Attachments).To(ContainElement(HaveField("Name", "中.txt")))
	g.Expect(msg.Message.Flags).NotTo(ContainElement(string(imap.FlagSeen)))
	down, err := a.Read(ctx, account, loc, 1)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(down.Data).To(Equal([]byte("abc")))
	g.Expect(a.Flag(ctx, account, loc, string(imap.FlagSeen), true)).To(Succeed())
	g.Expect(a.Flag(ctx, account, loc, string(imap.FlagFlagged), true)).To(Succeed())
	g.Expect(a.Flag(ctx, account, loc, string(imap.FlagSeen), false)).To(Succeed())
	invalid := loc
	invalid.Epoch++
	_, err = a.Read(ctx, account, invalid, 0)
	g.Expect(errors.Is(err, mail.ErrStale)).To(BeTrue())
	g.Expect(a.Move(ctx, account, loc, "已删除")).To(Succeed())
	_, err = a.Read(ctx, account, loc, 0)
	g.Expect(errors.Is(err, mail.ErrStale)).To(BeTrue())
	output, err := mail.Encode(account.Address, mail.Compose{To: []string{"a@example.invalid"}, Bcc: []string{"b@example.invalid"}, Subject: "草稿", Text: "中文"}, "draft@example.invalid", time.Now(), msg.Message, true)
	g.Expect(err).NotTo(HaveOccurred())
	draft, err := a.Draft(ctx, account, account.Drafts, nil, output.Raw)
	g.Expect(err).NotTo(HaveOccurred())
	previous, err := mail.ParseID(draft)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(string(output.Raw)).To(ContainSubstring("In-Reply-To: <test@example.invalid>"))
	draft2, err := a.Draft(ctx, account, account.Drafts, &previous, output.Raw)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(draft2).NotTo(Equal(draft))
	a2, account2, user2 := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}})
	other := inbound(t, user2, "INBOX", "other", "old server")
	otherLoc := mail.Location{Account: "qq", Folder: "INBOX", Epoch: other.UIDValidity, UID: uint32(other.UID)}
	g.Expect(a2.Move(ctx, account2, otherLoc, "已删除")).To(MatchError(mail.ErrUnsafeMove))
	_, err = a2.Open(ctx, account2, "missing")
	g.Expect(err).To(HaveOccurred())
}

func smtpServer(t *testing.T, disconnect bool, options ...string) (*smtpmail.Adapter, string, <-chan string) {
	t.Helper()
	g := NewWithT(t)
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	cert := tlsServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	tlsServer.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { _ = l.Close() })
	mode := ""
	if len(options) > 0 {
		mode = options[0]
	}
	data := make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		in := bufio.NewReader(conn)
		write := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
		write("220 mock ESMTP")
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				write("250-mock")
				if mode == "login" {
					write("250 AUTH LOGIN")
				} else {
					write("250 AUTH PLAIN")
				}
			case strings.HasPrefix(line, "AUTH LOGIN"):
				write("334 VXNlcm5hbWU6")
				if _, err := in.ReadString('\n'); err != nil {
					return
				}
				write("334 UGFzc3dvcmQ6")
				if _, err := in.ReadString('\n'); err != nil {
					return
				}
				write("235 accepted")
			case strings.HasPrefix(line, "AUTH PLAIN"):
				write("235 accepted")
			case strings.HasPrefix(line, "MAIL FROM:") || strings.HasPrefix(line, "RCPT TO:"):
				write("250 accepted")
			case line == "DATA\r\n":
				write("354 enter mail")
				var body strings.Builder
				for {
					line, err := in.ReadString('\n')
					if err != nil {
						return
					}
					if line == ".\r\n" {
						break
					}
					body.WriteString(line)
				}
				data <- body.String()
				if disconnect {
					return
				}
				if mode == "reject" {
					write("550 rejected")
					return
				}
				write("250 accepted")
			default:
				write("500 unexpected")
			}
		}
	}()
	a := smtpmail.New(time.Second, 1)
	a.TLS = &tls.Config{RootCAs: roots}
	return a, l.Addr().String(), data
}

func TestSMTPConfirmationUncertainAndIdempotent(t *testing.T) {
	g := NewWithT(t)
	store := db(t)
	_, account, _ := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}})
	ctx := mcpauth.WithIdentity(t.Context(), mcpauth.Identity{Principal: principal, Grant: mcpauth.DirectGrant(bearer)})
	for _, disconnect := range []bool{false, true} {
		smtp, address, wire := smtpServer(t, disconnect)
		account.SMTP = address
		s := &app.Service{Accounts: []mail.Account{account}, Sender: smtp, Store: store, Events: true}
		m := app.Mutation{Action: "send", Account: account.ID, MessageData: mail.Compose{To: []string{"dest@example.invalid"}, Bcc: []string{"hidden@example.invalid"}, Subject: "中文", Text: "synthetic"}}
		key := fmt.Sprintf("smtp-%t", disconnect)
		p, err := s.Preview(ctx, m, key)
		g.Expect(err).NotTo(HaveOccurred())
		again, err := s.Preview(ctx, m, key)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(again.Confirmation).To(Equal(p.Confirmation))
		out, err := s.Confirm(ctx, m, p.Confirmation)
		g.Expect(err).NotTo(HaveOccurred())
		if disconnect {
			g.Expect(out.State).To(Equal("uncertain"))
		} else {
			g.Expect(out.State).To(Equal("completed"))
		}
		written := <-wire
		g.Expect(written).To(ContainSubstring(out.InternetID))
		g.Expect(written).NotTo(ContainSubstring("hidden@example.invalid"))
		replayed, err := s.Confirm(ctx, m, p.Confirmation)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(replayed).To(Equal(out))
		changed := m
		changed.MessageData.Subject = "changed"
		_, err = s.Confirm(ctx, changed, p.Confirmation)
		g.Expect(err).To(HaveOccurred())
	}
}

func TestToolRPCAndOrganizeConfirmations(t *testing.T) {
	g := NewWithT(t)
	s := db(t)
	a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapMove: {}, imap.CapUIDPlus: {}})
	base := inbound(t, u, "INBOX", "reply-source", "Thread")
	inbound(t, u, "INBOX", "extra", "Second")
	id := (mail.Location{Account: "qq", Folder: "INBOX", Epoch: base.UIDValidity, UID: uint32(base.UID)}).ID()
	adapter, address, sent := smtpServer(t, false)
	account.SMTP = address
	appSvc := &app.Service{Accounts: []mail.Account{account}, Mailbox: a, Store: s, Events: true, Sender: adapter}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw := mcpEndpoint(t, transport.HTTP(transport.Server(appSvc), nil, s.Active, log))
	call := func(name string, args any) map[string]json.RawMessage {
		return rpc(t, gw.Client(), gw.URL+"/mcp", "tools/call", map[string]any{
			"name": name, "arguments": args, "_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}},
		}, true)
	}
	expect := func(name string, args any, fragment string) {
		result := string(call(name, args)["result"])
		g.Expect(result).To(ContainSubstring(fragment), name)
	}
	expect("list_accounts", map[string]any{}, "mock@example.invalid")
	expect("check_connectivity", map[string]string{"account_id": "qq"}, "connected")
	expect("check_connectivity", map[string]string{"account_id": "foreign"}, "account is unavailable")
	expect("list_folders", map[string]string{"account_id": "qq"}, "草稿箱")
	expect("list_folders", map[string]string{"account_id": "foreign"}, "account is unavailable")
	expect("list_messages", map[string]any{"account_id": "qq", "limit": 1}, "next_cursor")
	expect("list_messages", map[string]any{"account_id": "qq", "limit": 101}, "limit must")
	expect("search_messages", map[string]any{"account_id": "qq", "search": map[string]string{"subject": "Thread"}}, "Thread")
	expect("read_message", map[string]string{"message_id": "invalid"}, "no longer exists")
	expect("list_attachments", map[string]string{"message_id": id}, "中.txt")
	expect("download_attachment", map[string]any{"message_id": id, "part": 1}, "YWJj")
	expect("download_attachment", map[string]any{"message_id": id, "part": 0}, "must be positive")
	expect("download_attachment", map[string]any{"message_id": id, "part": 99}, "does not exist")
	appendMessage := func(parts string) map[string]string {
		raw := "Subject: Synthetic\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" + parts + "\r\n--b--\r\n"
		row, err := u.Append("INBOX", literal{bytes.NewReader([]byte(raw))}, &imap.AppendOptions{Time: time.Now()})
		g.Expect(err).NotTo(HaveOccurred())
		loc := mail.Location{Account: "qq", Folder: "INBOX", Epoch: row.UIDValidity, UID: uint32(row.UID)}
		return map[string]string{"message_id": loc.ID()}
	}
	const badText = "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJjYQ"
	const attachment = "\r\n--b\r\nContent-Disposition: attachment; filename=sample.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n"
	unreadable := appendMessage(badText + attachment + "YWJj")
	expect("read_message", unreadable, "invalid MIME transfer encoding")
	expect("list_attachments", unreadable, "sample.bin")
	partial := appendMessage(badText + "\r\n--b\r\nContent-Type: text/html\r\n\r\nReadable" + attachment + "@!")
	expect("read_message", partial, "Readable")
	expect("list_attachments", partial, "sample.bin")
	expect("download_attachment", map[string]any{"message_id": partial["message_id"], "part": 1}, "invalid MIME transfer encoding")
	unknown := appendMessage("Content-Type: text/plain\r\n\r\nReadable\r\n--b\r\nContent-Disposition: attachment; filename=opaque.bin\r\nContent-Transfer-Encoding: x-private\r\n\r\nopaque" + attachment + "YWJj")
	for _, name := range []string{"read_message", "list_attachments"} {
		result := string(call(name, unknown)["result"])
		g.Expect(result).To(ContainSubstring("opaque.bin"), name)
		g.Expect(result).To(ContainSubstring("sample.bin"), name)
		g.Expect(result).NotTo(ContainSubstring("x-private"), name)
	}
	expect("read_message", unknown, "Readable")
	expect("download_attachment", map[string]any{"message_id": unknown["message_id"], "part": 1}, "unsupported transfer encoding")
	expect("download_attachment", map[string]any{"message_id": unknown["message_id"], "part": 2}, "YWJj")
	brokenHeader := appendMessage("Content-Type: text/plain\r\n\r\nReadable\r\n--b\r\nprivate malformed header\r\n\r\nbody")
	for _, name := range []string{"read_message", "list_attachments"} {
		result := string(call(name, brokenHeader)["result"])
		g.Expect(result).To(ContainSubstring("invalid MIME part (walk: malformed header)"))
		g.Expect(result).NotTo(ContainSubstring("private"))
		g.Expect(result).NotTo(ContainSubstring("Readable"))
	}
	expect("set_message_flag", map[string]any{"message_id": id, "flag": "read", "enabled": true}, "updated")
	expect("set_message_flag", map[string]any{"message_id": id, "flag": "flagged", "enabled": true}, "updated")
	expect("set_message_flag", map[string]any{"message_id": id, "flag": "unsupported", "enabled": true}, "use read or flagged")
	ctx := mcpauth.WithIdentity(t.Context(), mcpauth.Identity{Principal: principal, Grant: grant})
	reply := app.Mutation{Action: "reply_all", Account: "qq", Message: id, MessageData: mail.Compose{Text: "Synthetic reply"}}
	replyPreview, err := appSvc.Preview(ctx, reply, "reply-all")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(replyPreview.Recipients).To(ConsistOf("sender@example.invalid", "team@example.invalid"))
	replyOut, err := appSvc.Confirm(ctx, reply, replyPreview.Confirmation)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(replyOut.State).To(Equal("completed"))
	g.Expect(<-sent).To(ContainSubstring("In-Reply-To: <reply-source@example.invalid>"))
	forward := app.Mutation{Action: "forward", Account: "qq", Message: id, MessageData: mail.Compose{To: []string{"f@example.invalid"}}}
	forwardP, err := appSvc.Preview(ctx, forward, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(forwardP.Subject).To(Equal("Fwd: Thread"))

	draft := app.Mutation{Action: "draft", Account: "qq", MessageData: mail.Compose{Subject: "Draft subject", Text: "text"}}
	raw := call("preview_mail_operation", map[string]any{"operation": draft, "idempotency_key": "draft"})
	var preview struct {
		Structured app.Preview `json:"structuredContent"`
	}
	g.Expect(json.Unmarshal(raw["result"], &preview)).To(Succeed(), string(raw["result"]))
	g.Expect(preview.Structured.Destination).To(Equal("草稿箱"))
	var confirmed struct {
		Structured app.MutationResult `json:"structuredContent"`
	}
	raw = call("confirm_mail_operation", map[string]any{"operation": draft, "confirmation_id": preview.Structured.Confirmation})
	g.Expect(json.Unmarshal(raw["result"], &confirmed)).To(Succeed())
	g.Expect(confirmed.Structured.State).To(Equal("completed"))
	g.Expect(confirmed.Structured.Message).NotTo(BeEmpty())
	draft.Message = confirmed.Structured.Message
	updated, err := appSvc.Preview(ctx, draft, "replace")
	g.Expect(err).NotTo(HaveOccurred())
	newDraft, err := appSvc.Confirm(ctx, draft, updated.Confirmation)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(newDraft.Message).NotTo(Equal(draft.Message))
	move := app.Mutation{Action: "move", Account: "qq", Message: id, Folder: "中文"}
	movePreview, err := appSvc.Preview(ctx, move, "move-once")
	g.Expect(err).NotTo(HaveOccurred())
	moved, err := appSvc.Confirm(ctx, move, movePreview.Confirmation)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(moved.State).To(Equal("completed"))
	movedAgain, err := appSvc.Confirm(ctx, move, movePreview.Confirmation)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(movedAgain).To(Equal(moved))
	rows, _, err := a.List(ctx, account, "中文", mail.Search{}, 25, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rows).To(HaveLen(1))
	trash := app.Mutation{Action: "trash", Account: "qq", Message: rows[0].ID}
	p, err := appSvc.Preview(ctx, trash, "trash-once")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(p.Destination).To(Equal("已删除"))
	x, err := appSvc.Confirm(ctx, trash, p.Confirmation)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(x.State).To(Equal("completed"))
	other, err := appSvc.Confirm(ctx, trash, "invalid")
	g.Expect(err).To(HaveOccurred())
	g.Expect(other.State).To(BeEmpty())
	readonly := account
	readonly.Access = map[string]mail.Permissions{principal: {}}
	locked := &app.Service{Accounts: []mail.Account{readonly}, Mailbox: a, Store: s}
	_, err = locked.Preview(ctx, trash, "forbidden")
	g.Expect(err).To(MatchError(ContainSubstring("organize permission")))
	_, err = locked.Preview(ctx, forward, "forbidden")
	g.Expect(err).To(MatchError(ContainSubstring("send permission")))
	g.Expect(locked.Flag(ctx, id, "\\Seen", false)).To(MatchError(ContainSubstring("organize permission")))
}

func TestIdleWakeupPrecedesHeartbeat(t *testing.T) {
	g := NewWithT(t)
	idling := make(chan *imapserver.UpdateWriter, 1)
	a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapIdle: {}}, func(session imapserver.Session) imapserver.Session { return syntheticIdle{session, idling} })
	a.Heartbeat = 5 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	l, err := a.Open(ctx, account, "INBOX")
	g.Expect(err).NotTo(HaveOccurred())
	defer l.Close()
	waits := make(chan error, 1)
	go func() { waits <- l.Wait(ctx) }()
	var writer *imapserver.UpdateWriter
	g.Eventually(idling).WithTimeout(time.Second).Should(Receive(&writer))
	inbound(t, u, "INBOX", "push", "synthetic IDLE")
	g.Expect(writer.WriteNumMessages(1)).To(Succeed())
	g.Eventually(waits).WithTimeout(2 * time.Second).Should(Receive(BeNil()))
}

type wakeFunc func(context.Context, mail.Account, string) (mail.Listener, error)

func (f wakeFunc) Open(ctx context.Context, a mail.Account, folder string) (mail.Listener, error) {
	return f(ctx, a, folder)
}

type fakeListener struct{ wait func(context.Context) error }

func (l fakeListener) Wait(ctx context.Context) error { return l.wait(ctx) }
func (l fakeListener) Close()                         {}

func TestUIDResetSuppressionsAndTerminalCallbacks(t *testing.T) {
	g := NewWithT(t)
	s := db(t)
	a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	r := &receiver{initial: bytes.Repeat([]byte{7}, 32)}
	hook := httptest.NewTLSServer(r)
	defer hook.Close()
	id := mcpauth.Identity{Principal: principal, Grant: mcpauth.DirectGrant(bearer)}
	var logs bytes.Buffer
	e := &events.Service{Store: s, Accounts: []mail.Account{account}, IMAP: a, Client: hook.Client(),
		Log: slog.New(slog.NewTextHandler(&logs, nil))}
	ctx := t.Context()
	topic := postgres.Target{Account: "qq", Folder: "中文"}
	params := func(overrides map[string]any) json.RawMessage {
		data := map[string]any{"name": events.Name, "arguments": map[string]string{"folder": topic.Folder},
			"delivery": map[string]string{"mode": "webhook", "url": hook.URL, "secret": "whsec_" + base64.StdEncoding.EncodeToString(r.initial)}}
		for k, v := range overrides {
			data[k] = v
		}
		raw, _ := json.Marshal(data)
		return raw
	}
	for _, tt := range []struct {
		method string
		field  map[string]any
		code   int
	}{
		{"events/subscribe", map[string]any{"name": "wrong"}, -32602}, {"events/subscribe", map[string]any{"ttlMs": 0}, -32602},
		{"events/subscribe", map[string]any{"cursor": "old"}, -32602}, {"events/subscribe", map[string]any{"maxAgeMs": -1}, -32602},
		{"events/subscribe", map[string]any{"arguments": map[string]string{"account": "foreign"}}, -32602},
		{"events/subscribe", map[string]any{"arguments": map[string]string{"folder": "bad\r"}}, -32602},
		{"events/subscribe", map[string]any{"delivery": map[string]string{"mode": "webhook", "url": "http://test.invalid"}}, -32602},
		{"events/subscribe", map[string]any{"delivery": map[string]string{"mode": "webhook", "url": hook.URL, "secret": "invalid"}}, -32602},
		{"events/list", map[string]any{"cursor": "unknown"}, -32602},
	} {
		_, problem := e.Request(ctx, id, tt.method, params(tt.field))
		g.Expect(problem).NotTo(BeNil())
		g.Expect(problem.Code).To(Equal(tt.code))
	}
	_, problem := e.Request(ctx, mcpauth.Identity{Principal: principal}, "events/list", nil)
	g.Expect(problem.Code).To(Equal(-32601))
	_, problem = e.Request(ctx, mcpauth.Identity{Principal: principal, Grant: "revoked-direct"}, "events/subscribe", params(nil))
	g.Expect(problem.Code).To(Equal(-32601))
	first := inbound(t, u, topic.Folder, "old", "Old generation")
	result, problem := e.Request(ctx, id, "events/subscribe", params(map[string]any{"ttlMs": 100000}))
	g.Expect(problem).To(BeNil())
	sub := result.(map[string]any)["id"].(string)
	working, released, err := s.Lease(ctx, topic, "owner", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(released).To(BeTrue())
	g.Expect(e.Reconcile(ctx, working, account)).To(Succeed())
	g.Expect(e.Reconcile(ctx, working, account)).To(MatchError(ContainSubstring("generation changed")))
	s.Release(ctx, working)
	g.Expect(u.Delete(topic.Folder)).To(Succeed())
	g.Expect(u.Create(topic.Folder, nil)).To(Succeed())
	historical := inbound(t, u, topic.Folder, "new-generation-existing", "New generation baseline")
	g.Expect(historical.UIDValidity).NotTo(Equal(first.UIDValidity))
	var reconcile = func() {
		w, ok, err := s.Lease(ctx, topic, "owner", time.Minute)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(ok).To(BeTrue())
		g.Expect(e.Reconcile(ctx, w, account)).To(Succeed())
		s.Release(ctx, w)
	}
	reconcile()
	g.Expect(s.Suppress(ctx, "qq", "self@example.invalid")).To(Succeed())
	inbound(t, u, topic.Folder, "self", "Own operation")
	inbound(t, u, topic.Folder, "new-generation-arrival", "Fresh arrival")
	reconcile()
	_, queued, _, err := s.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(queued).To(Equal(1))
	r.mu.Lock()
	r.next = 413
	r.mu.Unlock()
	ok, err := e.Deliver(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	g.Expect(e.Dropped.Load()).To(Equal(uint64(1)))
	subs, queued, _, err := s.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(queued).To(BeZero())
	g.Expect(subs).To(Equal(1))
	inbound(t, u, topic.Folder, "terminal", "Receiver gone")
	reconcile()
	r.mu.Lock()
	r.next = 410
	r.mu.Unlock()
	worked := make(chan bool, 2)
	for range 2 {
		go func() { ok, err := e.Deliver(ctx); worked <- ok && err == nil }()
	}
	g.Expect([]bool{<-worked, <-worked}).To(ConsistOf(true, false))
	_, attempts := r.snapshot()
	g.Expect(attempts).To(HaveLen(2))
	g.Expect(attempts[0].Sub).To(Equal(sub))
	g.Expect(e.Dropped.Load()).To(Equal(uint64(2)))
	subs, queued, _, err = s.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(queued).To(BeZero())
	g.Expect(subs).To(BeZero())
	g.Expect(logs.String()).NotTo(ContainSubstring(hook.URL))
	g.Expect(logs.String()).NotTo(ContainSubstring("Receiver gone"))
}

func TestPushFallbackIsExplicit(t *testing.T) {
	s := db(t)
	a, account, _ := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	r := &receiver{initial: bytes.Repeat([]byte{1}, 32)}
	hook := httptest.NewTLSServer(r)
	defer hook.Close()
	for _, mode := range []string{"auto", "eas", "polling"} {
		t.Run(mode, func(t *testing.T) {
			g := NewWithT(t)
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			signal := make(chan string, 2)
			current := account
			strategy := mode
			if mode == "polling" {
				strategy = "auto"
			} else {
				current.EASURL = "https://configured.example.invalid"
			}
			e := &events.Service{Store: s, Accounts: []mail.Account{current}, IMAP: a, Strategy: strategy,
				Idle: wakeFunc(func(context.Context, mail.Account, string) (mail.Listener, error) {
					signal <- "idle"
					return nil, imapmail.ErrNoIdle
				}),
				EAS: wakeFunc(func(context.Context, mail.Account, string) (mail.Listener, error) {
					signal <- "eas"
					return fakeListener{func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}, nil
				}),
				Polling: mode == "polling", PollInterval: 10 * time.Millisecond, MaxWatchers: 1, Client: hook.Client(),
				Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			secret := "whsec_" + base64.StdEncoding.EncodeToString(r.initial)
			raw, _ := json.Marshal(map[string]any{"name": events.Name, "delivery": map[string]string{"mode": "webhook", "url": hook.URL + "/" + mode, "secret": secret}})
			id := mcpauth.Identity{Principal: principal, Grant: mcpauth.DirectGrant(bearer)}
			_, problem := e.Request(ctx, id, "events/subscribe", raw)
			g.Expect(problem).To(BeNil())
			done := make(chan struct{})
			go func() { defer close(done); e.Run(ctx) }()
			g.Eventually(e.Watchers.Load).WithTimeout(3 * time.Second).Should(Equal(int64(1)))
			switch mode {
			case "auto":
				g.Eventually(signal).Should(Receive(Equal("idle")))
				g.Eventually(signal).Should(Receive(Equal("eas")))
			case "eas":
				g.Eventually(signal).Should(Receive(Equal("eas")))
			case "polling":
				g.Eventually(signal).Should(Receive(Equal("idle")))
				g.Consistently(signal, 100*time.Millisecond).ShouldNot(Receive())
			}
			stop()
			<-done
			_, problem = e.Request(t.Context(), id, "events/unsubscribe", raw)
			g.Expect(problem).To(BeNil())
		})
	}
}

type legacyAppend struct{ imapserver.Session }

func (s legacyAppend) Append(folder string, r imap.LiteralReader, options *imap.AppendOptions) (*imap.AppendData, error) {
	_, err := s.Session.Append(folder, r, options)
	return nil, err
}

func TestIMAPBoundsAndLegacyDraftFallback(t *testing.T) {
	g := NewWithT(t)
	a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}}, func(session imapserver.Session) imapserver.Session { return legacyAppend{session} })
	ctx := t.Context()
	for i := range 3 {
		inbound(t, u, "INBOX", fmt.Sprint(i), "page")
	}
	list, next, err := a.List(ctx, account, "INBOX", mail.Search{Subject: "page", Since: "2020-01-01", Before: "2099-01-01"}, 1, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(list).To(HaveLen(1))
	g.Expect(next).NotTo(BeEmpty())
	first, err := mail.ParseID(list[0].ID)
	g.Expect(err).NotTo(HaveOccurred())
	list, next, err = a.List(ctx, account, "INBOX", mail.Search{}, 2, next)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(next).To(BeEmpty())
	g.Expect(list).To(HaveLen(2))
	_, _, err = a.List(ctx, account, "INBOX", mail.Search{Since: "bad date"}, 2, "")
	g.Expect(err).To(MatchError(ContainSubstring("YYYY-MM-DD")))
	_, _, err = a.List(ctx, account, "INBOX", mail.Search{Flags: []string{"unsupported"}}, 2, "")
	g.Expect(err).To(MatchError(ContainSubstring("invalid search flag")))
	_, _, err = a.List(ctx, account, "INBOX", mail.Search{Body: "\r\n"}, 2, "")
	g.Expect(err).To(MatchError(ContainSubstring("invalid search term")))
	_, _, err = a.List(ctx, account, "INBOX", mail.Search{}, 2, "other")
	g.Expect(err).To(MatchError(mail.ErrStale))
	_, _, err = a.List(ctx, account, "INBOX", mail.Search{Body: "中文", Flags: []string{"\\Seen"}}, 2, "")
	g.Expect(err).NotTo(HaveOccurred())
	bad := account
	bad.Password = "bad synthetic"
	g.Expect(a.Check(ctx, bad)).To(MatchError(mail.ErrUnavailable))
	bad = account
	bad.IMAP = "malformed"
	g.Expect(a.Check(ctx, bad)).To(MatchError(mail.ErrUnavailable))
	bad.IMAP = "127.0.0.1:0"
	g.Expect(a.Check(ctx, bad)).To(MatchError(mail.ErrUnavailable))
	_, err = a.Snapshot(ctx, account, "bad\x00folder")
	g.Expect(err).To(MatchError(ContainSubstring("invalid folder")))
	_, err = a.Snapshot(ctx, account, "missing")
	g.Expect(err).To(MatchError(mail.ErrUnavailable))
	g.Expect(a.Move(ctx, account, first, "INBOX")).To(MatchError(ContainSubstring("invalid destination")))
	g.Expect(a.Flag(ctx, account, first, "bad flag", true)).To(MatchError(ContainSubstring("invalid flag")))
	absent := first
	absent.UID += 9999
	g.Expect(a.Move(ctx, account, absent, "中文")).To(MatchError(mail.ErrStale))
	a.MaxMessage = 32
	_, err = a.Read(ctx, account, first, 0)
	g.Expect(err).To(MatchError(mail.ErrTooLarge))
	a.MaxMessage = 1 << 20
	draft, err := mail.Encode(account.Address, mail.Compose{Subject: "draft"}, "draft@example.invalid", time.Now(), mail.Message{}, true)
	g.Expect(err).NotTo(HaveOccurred())
	draftID, err := a.Draft(ctx, account, account.Drafts, nil, draft.Raw)
	g.Expect(err).NotTo(HaveOccurred())
	draftLoc, err := mail.ParseID(draftID)
	g.Expect(err).NotTo(HaveOccurred())
	_, err = a.Draft(ctx, account, account.Drafts, &draftLoc, draft.Raw)
	g.Expect(err).To(MatchError(ContainSubstring("requires UIDPLUS")))
	_, err = a.Draft(ctx, account, "missing", nil, draft.Raw)
	g.Expect(err).To(MatchError(mail.ErrUnavailable))
}

func TestSMTPLoginAndDefinitiveFailure(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	for _, mode := range []string{"login", "reject"} {
		a, addr, body := smtpServer(t, false, mode)
		m := mail.Prepared{From: "from@example.invalid", Recipients: []string{"to@example.invalid"}, Raw: []byte("Subject: Synthetic\r\n\r\nBody\r\n")}
		account := mail.Account{SMTP: addr, User: "test", Password: "synthetic"}
		err := a.Send(ctx, account, m)
		g.Expect(<-body).To(ContainSubstring("Subject: Synthetic"))
		if mode == "login" {
			g.Expect(err).NotTo(HaveOccurred())
		} else {
			g.Expect(err).To(MatchError(mail.ErrUnavailable))
		}
		account.SMTP = "bad address"
		g.Expect(a.Send(ctx, account, m)).To(MatchError(mail.ErrUnavailable))
		account.SMTP = "127.0.0.1:0"
		g.Expect(a.Send(ctx, account, m)).To(MatchError(mail.ErrUnavailable))
	}
}

func TestDurableStateFailsClosedAndEncryptsSecrets(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	s := db(t)
	key := bytes.Repeat([]byte{3}, 32)
	sealed, err := s.Encrypt("sub_A", key)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(sealed).NotTo(Equal(key))
	_, err = s.Decrypt("sub_other", sealed)
	g.Expect(err).To(HaveOccurred())
	_, err = s.Decrypt("sub_A", []byte{1, 2})
	g.Expect(err).To(HaveOccurred())
	opened, err := s.Decrypt("sub_A", sealed)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(opened).To(Equal(key))
	zero := &postgres.Store{}
	_, err = zero.Encrypt("sub_A", key)
	g.Expect(err).To(HaveOccurred())
	_, err = zero.Decrypt("sub_A", sealed)
	g.Expect(err).To(HaveOccurred())
	for _, id := range []mcpauth.Identity{{Principal: principal}, {Principal: "other", Grant: mcpauth.DirectGrant(bearer)}} {
		active, err := s.Active(ctx, id)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(active).To(BeFalse())
	}
	g.Expect(s.Clean(ctx)).To(Succeed())
	target := postgres.Target{Account: "qq", Folder: "INBOX"}
	w, ok, err := s.Lease(ctx, target, "owner", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	g.Expect(s.Checkpoint(ctx, w, func(*gorm.DB) (uint32, uint32, error) { return 0, 0, errors.New("abort before queue") })).To(MatchError("abort before queue"))
	suppressed, err := s.Suppressed(ctx, nil, "qq", "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(suppressed).To(BeFalse())
	id := mcpauth.Identity{Principal: principal, Grant: mcpauth.DirectGrant(bearer)}
	digest := sha256.Sum256([]byte("fixture"))
	conf, err := s.Preview(ctx, id, "qq", "test", digest[:], digest[:])
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(conf.State).To(Equal("pending"))
	_, err = s.Preview(ctx, id, "qq", "test", []byte{42}, digest[:])
	g.Expect(err).To(MatchError(ContainSubstring("already used")))
	_, _, err = s.Claim(ctx, id, "qq", "invalid", digest[:])
	g.Expect(err).To(HaveOccurred())
	s.Close()
	_, err = s.Targets(ctx)
	g.Expect(err).To(HaveOccurred())
	_, err = s.Deliver(ctx, nil)
	g.Expect(err).To(HaveOccurred())
	_, _, _, err = s.QueueStats(ctx)
	g.Expect(err).To(HaveOccurred())
	g.Expect(s.Checkpoint(ctx, w, nil)).To(HaveOccurred())
	e := events.Service{Store: s, Accounts: []mail.Account{{ID: "qq", Access: map[string]mail.Permissions{principal: {}}}}}
	_, problem := e.Request(ctx, id, "events/unsubscribe", json.RawMessage(`{"name":"email.received","delivery":{"url":"https://callback.invalid"}}`))
	g.Expect(problem).NotTo(BeNil())
	g.Expect(problem.Message).To(ContainSubstring("storage unavailable"))
}

func TestAutoSwitchesFromUnreliableIdle(t *testing.T) {
	g := NewWithT(t)
	store := db(t)
	a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	account.EASURL = "https://operator-configured.example.invalid/eas"
	r := &receiver{initial: bytes.Repeat([]byte{8}, 32)}
	hook := httptest.NewTLSServer(r)
	defer hook.Close()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	switched := make(chan struct{}, 1)
	finished := make(chan struct{})
	e := events.Service{Store: store, Accounts: []mail.Account{account}, IMAP: a, Strategy: "auto", MaxWatchers: 1, Client: hook.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Idle: wakeFunc(func(context.Context, mail.Account, string) (mail.Listener, error) {
			count := 0
			return fakeListener{func(ctx context.Context) error {
				count++
				inbound(t, u, "INBOX", fmt.Sprint(count), "arrived without IDLE notification")
				return mail.ErrHeartbeat
			}}, nil
		}),
		EAS: wakeFunc(func(context.Context, mail.Account, string) (mail.Listener, error) {
			switched <- struct{}{}
			return fakeListener{func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}, nil
		}),
	}
	secret := "whsec_" + base64.StdEncoding.EncodeToString(r.initial)
	params, _ := json.Marshal(map[string]any{"name": events.Name, "delivery": map[string]string{"mode": "webhook", "url": hook.URL, "secret": secret}})
	_, problem := e.Request(ctx, mcpauth.Identity{Principal: principal, Grant: mcpauth.DirectGrant(bearer)}, "events/subscribe", params)
	g.Expect(problem).To(BeNil())
	go func() { defer close(finished); e.Run(ctx) }()
	g.Eventually(switched).WithTimeout(5 * time.Second).Should(Receive())
	g.Expect(e.Reconnects.Load()).To(Equal(uint64(1)))
	stop()
	<-finished
}

func TestSubscriptionExpirationAndFailingBaseline(t *testing.T) {
	g := NewWithT(t)
	s := db(t)
	a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	r := &receiver{initial: bytes.Repeat([]byte{1}, 32)}
	hook := httptest.NewTLSServer(r)
	defer hook.Close()
	ctx := t.Context()
	id := mcpauth.Identity{Principal: principal, Grant: mcpauth.DirectGrant(bearer)}
	e := &events.Service{Store: s, Accounts: []mail.Account{account}, IMAP: a, Client: hook.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	secret := "whsec_" + base64.StdEncoding.EncodeToString(r.initial)
	subscribe := func(folder string) (any, *events.RPCError) {
		params, _ := json.Marshal(map[string]any{"name": events.Name, "arguments": map[string]string{"folder": folder},
			"delivery": map[string]string{"mode": "webhook", "url": hook.URL, "secret": secret}})
		return e.Request(ctx, id, "events/subscribe", params)
	}
	_, problem := subscribe("missing")
	g.Expect(problem.Message).To(ContainSubstring("UID baseline"))
	_, problem = subscribe("INBOX")
	g.Expect(problem).To(BeNil())
	inbound(t, u, "INBOX", "pending", "queued before expiration")
	target := postgres.Target{Account: "qq", Folder: "INBOX"}
	w, ok, err := s.Lease(ctx, target, "owner", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	g.Expect(e.Reconcile(ctx, w, account)).To(Succeed())
	s.Release(ctx, w)
	err = s.DB.WithContext(ctx).Session(&gorm.Session{AllowGlobalUpdate: true}).
		Model(&postgres.Subscription{}).Update("expires", time.Now().Add(-time.Second)).Error
	g.Expect(err).NotTo(HaveOccurred())
	ok, err = e.Deliver(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	_, called := r.snapshot()
	g.Expect(called).To(BeEmpty())
	_, problem = subscribe("INBOX")
	g.Expect(problem).To(BeNil())
	// Old arrivals stay behind the new subscription baseline.
	w, ok, err = s.Lease(ctx, target, "owner", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	g.Expect(e.Reconcile(ctx, w, account)).To(Succeed())
	_, q, _, err := s.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(q).To(BeZero())
}

type incomingFault struct {
	mail.Incoming
	snapshotError, scanError error
	changeEpoch              bool
}

func (f incomingFault) Snapshot(ctx context.Context, a mail.Account, folder string) (mail.Snapshot, error) {
	if f.snapshotError != nil {
		return mail.Snapshot{}, f.snapshotError
	}
	return f.Incoming.Snapshot(ctx, a, folder)
}
func (f incomingFault) Scan(ctx context.Context, a mail.Account, folder string, epoch, first, last uint32) ([]mail.Arrival, mail.Snapshot, error) {
	if f.scanError != nil {
		return nil, mail.Snapshot{}, f.scanError
	}
	one, snap, err := f.Incoming.Scan(ctx, a, folder, epoch, first, last)
	if f.changeEpoch {
		snap.Epoch++
	}
	return one, snap, err
}

func TestReconcileRetriesWithoutAdvancingCheckpoint(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	s := db(t)
	c, a, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	target := postgres.Target{Account: a.ID, Folder: "INBOX"}
	w, ok, err := s.Lease(ctx, target, "owner", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	event := events.Service{Store: s, IMAP: c, Accounts: []mail.Account{a}}
	g.Expect(event.Reconcile(ctx, w, a)).To(Succeed())
	w, ok, err = s.Lease(ctx, target, "owner", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	inbound(t, u, "INBOX", "new", "Arrived")
	for _, tt := range []incomingFault{
		{Incoming: c, snapshotError: mail.ErrUnavailable}, {Incoming: c, scanError: mail.ErrUnavailable},
		{Incoming: c, changeEpoch: true},
	} {
		event.IMAP = tt
		g.Expect(event.Reconcile(ctx, w, a)).To(HaveOccurred())
		current, ok, err := s.Lease(ctx, target, "owner", time.Minute)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(ok).To(BeTrue())
		g.Expect(current.Next).To(Equal(w.Next))
	}
	event.IMAP = c
	g.Expect(event.Reconcile(ctx, w, a)).To(Succeed())
	finished, ok, err := s.Lease(ctx, target, "owner", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	g.Expect(finished.Next).To(Equal(w.Next + 1))
}

func TestRotatedBearerResetsOldSubscription(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	s := db(t)
	a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	r := &receiver{initial: bytes.Repeat([]byte{3}, 32)}
	hook := httptest.NewTLSServer(r)
	defer hook.Close()
	e := events.Service{Store: s, Accounts: []mail.Account{account}, IMAP: a, Client: hook.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	params, _ := json.Marshal(map[string]any{"name": events.Name, "delivery": map[string]string{
		"mode": "webhook", "url": hook.URL, "secret": "whsec_" + base64.StdEncoding.EncodeToString(r.initial)}})
	old, problem := e.Request(ctx, mcpauth.Identity{Principal: principal, Grant: grant}, "events/subscribe", params)
	g.Expect(problem).To(BeNil())
	inbound(t, u, "INBOX", "queued", "will become historical")
	target := postgres.Target{Account: account.ID, Folder: "INBOX"}
	w, ok, err := s.Lease(ctx, target, "owner", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	g.Expect(e.Reconcile(ctx, w, account)).To(Succeed())
	_, pending, _, err := s.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(pending).To(Equal(1))
	s = rotatedStore(t, s)
	e.Store = s
	current, problem := e.Request(ctx, mcpauth.Identity{Principal: principal, Grant: mcpauth.DirectGrant(rotatedBearer)}, "events/subscribe", params)
	g.Expect(problem).To(BeNil())
	g.Expect(current.(map[string]any)["id"]).To(Equal(old.(map[string]any)["id"]))
	_, pending, _, err = s.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(pending).To(BeZero())
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errors.New("synthetic write failure") }

func TestMetricsFailureAndBoundedIMAPReuse(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	s := db(t)
	e := &events.Service{Store: s}
	g.Expect(transport.Metrics(ctx, failedWriter{}, e)).To(MatchError("synthetic write failure"))
	s.Close()
	g.Expect(transport.Metrics(ctx, io.Discard, e)).To(HaveOccurred())

	a, first, _ := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	_, second, _ := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	pool := imapmail.New(time.Second, time.Second, 1<<20, 1<<16, 1, 1)
	pool.TLS = a.TLS.Clone()
	defer pool.Close()
	g.Expect(pool.Check(ctx, first)).To(Succeed())
	g.Expect(pool.Check(ctx, second)).To(Succeed())
	g.Expect(pool.Check(ctx, second)).To(Succeed())
	l, err := pool.Open(ctx, first, "INBOX")
	g.Expect(err).NotTo(HaveOccurred())
	defer l.Close()
	cancelled, stop := context.WithCancel(ctx)
	stop()
	_, err = pool.Open(cancelled, first, "INBOX")
	g.Expect(err).To(MatchError(context.Canceled))
}

type limitedFetch struct {
	imapserver.Session
	limit int64
}

func (s limitedFetch) Fetch(w *imapserver.FetchWriter, set imap.NumSet, opts *imap.FetchOptions) error {
	if s.limit == 0 {
		opts.RFC822Size = false
	} else if len(opts.BodySection) != 0 {
		opts.BodySection[0].Partial.Size = s.limit
	}
	return s.Session.Fetch(w, set, opts)
}

func TestIncompleteMIMEOverMCP(t *testing.T) {
	const prefix = "Subject: Synthetic\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" +
		"Content-Type: text/plain\r\n\r\nReadable\r\n--b\r\n" +
		"Content-Disposition: attachment; filename=safe.bin\r\n\r\nabc\r\n--b\r\n"
	const tail = "Content-Disposition: attachment; filename=tail.bin\r\n\r\nunfinished"
	const nested = "Content-Type: multipart/related; boundary=c\r\n\r\n--c\r\n"
	const end = "\r\n--b--"
	const emptyTail = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" +
		"Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\nPHA+c2FmZTwvcD4=\r\n" +
		"--b\r\nContent-Type: text/plain\r\n\r\n"
	store := db(t)
	for _, tc := range []struct {
		name, raw string
		limit     int64
		failure   string
	}{
		{"empty text tail", emptyTail, 1 << 20, ""},
		{"missing close", prefix + tail, 1 << 20, ""},
		{"nested missing close", prefix + nested + tail + end, 1 << 20, ""},
		{"short literal", prefix + tail + end, int64(len(prefix + tail)), "fetch: size mismatch"},
		{"unknown size", prefix + tail, 0, "fetch: size unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}}, func(session imapserver.Session) imapserver.Session {
				return limitedFetch{session, tc.limit}
			})
			row, err := u.Append("INBOX", literal{bytes.NewReader([]byte(tc.raw))}, &imap.AppendOptions{Time: time.Now()})
			g.Expect(err).NotTo(HaveOccurred())
			loc := mail.Location{Account: account.ID, Folder: "INBOX", Epoch: row.UIDValidity, UID: uint32(row.UID)}
			svc := &app.Service{Accounts: []mail.Account{account}, Mailbox: a, Store: store}
			gw := mcpEndpoint(t, transport.HTTP(transport.Server(svc), nil, store.Active, slog.New(slog.NewTextHandler(io.Discard, nil))))
			for _, name := range []string{"read_message", "list_attachments", "download_attachment"} {
				args := map[string]any{"message_id": loc.ID()}
				if name == "download_attachment" {
					args["part"] = 1
				}
				resp := rpc(t, gw.Client(), gw.URL+"/mcp", "tools/call", map[string]any{
					"name": name, "arguments": args,
					"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}},
				}, true)
				result := string(resp["result"])
				g.Expect(result).NotTo(ContainSubstring("tail.bin"), name)
				g.Expect(result).NotTo(ContainSubstring("unfinished"), name)
				if tc.failure != "" {
					g.Expect(result).To(ContainSubstring(tc.failure), name)
					g.Expect(result).NotTo(ContainSubstring("Readable"))
					g.Expect(result).NotTo(ContainSubstring("safe.bin"))
					continue
				}
				if tc.raw == emptyTail {
					if name == "download_attachment" {
						g.Expect(result).To(ContainSubstring("invalid MIME part (walk: unexpected end)"))
						continue
					}
					var reply struct {
						Data mail.Content `json:"structuredContent"`
					}
					g.Expect(json.Unmarshal(resp["result"], &reply)).To(Succeed())
					g.Expect(reply.Data.MIMEIncomplete).To(BeTrue(), name)
					g.Expect(reply.Data.Attachments).To(Equal([]mail.Attachment{}), name)
					g.Expect(reply.Data.Text).To(BeEmpty())
					if name == "read_message" {
						g.Expect(reply.Data.HTML).To(Equal("<p>safe</p>"))
					} else {
						g.Expect(reply.Data.HTML).To(BeEmpty())
					}
					continue
				}
				g.Expect(result).To(ContainSubstring(`"mime_incomplete":true`), name)
				g.Expect(result).To(ContainSubstring("safe.bin"), name)
				if name == "read_message" {
					g.Expect(result).To(ContainSubstring("Readable"))
				}
				if name == "download_attachment" {
					g.Expect(result).To(ContainSubstring("YWJj"))
				}
			}
		})
	}
}

// sizedFetch sends the literal length and RFC822.SIZE independently.
type sizedFetch struct {
	imapserver.Session
	raw      string
	reported int64
	fail     bool
}

func (s sizedFetch) Fetch(w *imapserver.FetchWriter, set imap.NumSet, opts *imap.FetchOptions) error {
	if len(opts.BodySection) == 0 {
		return s.Session.Fetch(w, set, opts)
	}
	resp := w.CreateMessage(1)
	resp.WriteUID(1)
	resp.WriteRFC822Size(s.reported)
	body := resp.WriteBodySection(opts.BodySection[0], int64(len(s.raw)))
	if _, err := io.WriteString(body, s.raw); err != nil {
		return err
	}
	if err := body.Close(); err != nil {
		return err
	}
	if err := resp.Close(); err != nil {
		return err
	}
	if s.fail {
		return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "synthetic rejection"}
	}
	return nil
}

func TestFetchSizeOverMCP(t *testing.T) {
	const html = "<p>First</p>\r\n<p>Second</p>"
	data := []byte{0, 1, 2, 0xff, '\r', '\n', 0, 42}
	prefix := "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" +
		"Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n" + mail.Base64([]byte(html)) +
		"\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=sample.bin\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + mail.Base64(data)
	raw := prefix + "\r\n--b--"
	incomplete := prefix + "\r\n--b\r\nContent-Type: text/plain\r\n\r\n"
	size := int64(len(raw))
	lfSize := func(s string) int64 { return int64(len(strings.ReplaceAll(s, "\r\n", "\n"))) }
	store := db(t)
	for _, tc := range []struct {
		name, literal   string
		reported, limit int64
		fail            bool
		wantErr         string
	}{
		{"LF count with CRLF literal", raw, lfSize(raw), size, false, ""},
		{"undercount unrelated to line endings", raw, size - 37, size, false, ""},
		{"short despite valid MIME", raw, size + 1, size + 1, false, "fetch: size mismatch"},
		{"incomplete with LF count", incomplete, lfSize(incomplete), int64(len(incomplete)), false, "fetch: size mismatch"},
		{"literal too large", raw, lfSize(raw), size - 1, false, mail.ErrTooLarge.Error()},
		{"reported too large", raw, size + 1, size, false, mail.ErrTooLarge.Error()},
		{"command rejected after literal", raw, lfSize(raw), size, true, mail.ErrUnavailable.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}}, func(session imapserver.Session) imapserver.Session {
				return sizedFetch{session, tc.literal, tc.reported, tc.fail}
			})
			a.MaxMessage = tc.limit
			row := inbound(t, u, "INBOX", "sample", "Synthetic")
			loc := mail.Location{Account: account.ID, Folder: "INBOX", Epoch: row.UIDValidity, UID: uint32(row.UID)}
			svc := &app.Service{Accounts: []mail.Account{account}, Mailbox: a, Store: store}
			gw := mcpEndpoint(t, transport.HTTP(transport.Server(svc), nil, store.Active, slog.New(slog.NewTextHandler(io.Discard, nil))))
			for _, name := range []string{"read_message", "list_attachments", "download_attachment"} {
				args := map[string]any{"message_id": loc.ID()}
				if name == "download_attachment" {
					args["part"] = 1
				}
				resp := rpc(t, gw.Client(), gw.URL+"/mcp", "tools/call", map[string]any{
					"name": name, "arguments": args,
					"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}},
				}, true)
				var result struct {
					Error bool `json:"isError"`
					Data  struct {
						HTML        string            `json:"html"`
						Attachments []mail.Attachment `json:"attachments"`
						Base64      string            `json:"base64"`
						Incomplete  bool              `json:"mime_incomplete"`
					} `json:"structuredContent"`
				}
				g.Expect(json.Unmarshal(resp["result"], &result)).To(Succeed())
				g.Expect(result.Error).To(Equal(tc.wantErr != ""), name)
				if tc.wantErr != "" {
					g.Expect(string(resp["result"])).To(ContainSubstring(tc.wantErr))
					g.Expect(result.Data).To(BeZero())
					continue
				}
				g.Expect(result.Data.Incomplete).To(BeFalse())
				if name == "read_message" {
					g.Expect(result.Data.HTML).To(Equal(html))
				}
				if name == "download_attachment" {
					decoded, err := base64.StdEncoding.DecodeString(result.Data.Base64)
					g.Expect(err).NotTo(HaveOccurred())
					g.Expect(decoded).To(Equal(data))
				} else {
					g.Expect(result.Data.Attachments).To(HaveLen(1))
					g.Expect(result.Data.Attachments[0]).To(Equal(mail.Attachment{Part: 1, Name: "sample.bin", Type: "application/octet-stream", Size: len(data)}))
				}
			}
		})
	}
}

// rangeFetch serves synthetic Outlook-like size estimates independently from
// the real body and can deliberately truncate the initial FETCH response.
// Subsequent FETCH responses use their requested offsets and sizes.
type rangeFetch struct {
	imapserver.Session
	raw                  string
	reported, firstLimit int64
	fault                string
}

func (s rangeFetch) Fetch(w *imapserver.FetchWriter, set imap.NumSet, opts *imap.FetchOptions) error {
	if len(opts.BodySection) == 0 {
		return s.Session.Fetch(w, set, opts)
	}
	section := opts.BodySection[0]
	partial := *section.Partial
	start := min(partial.Offset, int64(len(s.raw)))
	end := min(start+partial.Size, int64(len(s.raw)))
	if opts.RFC822Size && s.firstLimit != 0 {
		end = min(end, s.firstLimit)
	}
	resp := w.CreateMessage(1)
	uid := imap.UID(1)
	if !opts.RFC822Size && s.fault == "wrong UID" {
		uid = 2
	}
	resp.WriteUID(uid)
	if opts.RFC822Size {
		resp.WriteRFC822Size(s.reported)
	}
	if !opts.RFC822Size && s.fault == "wrong offset" {
		partial.Offset++
		section = &imap.FetchItemBodySection{Peek: true, Partial: &partial}
	}
	if opts.RFC822Size || (s.fault != "missing range" && !(s.fault == "missing EOF" && partial.Offset >= int64(len(s.raw)))) {
		body := s.raw[start:end]
		if !opts.RFC822Size && partial.Offset >= int64(len(s.raw)) {
			switch s.fault {
			case "oversized EOF":
				body = "xx"
			case "nonempty EOF":
				body = "x"
			}
		}
		if !opts.RFC822Size && s.fault == "changed tail" && len(body) != 0 {
			body = "!" + body[1:]
		}
		literal := resp.WriteBodySection(section, int64(len(body)))
		if _, err := io.WriteString(literal, body); err != nil {
			return err
		}
		if err := literal.Close(); err != nil {
			return err
		}
	}
	if err := resp.Close(); err != nil {
		return err
	}
	if !opts.RFC822Size && (s.fault == "rejected range" || (s.fault == "rejected EOF" && partial.Offset >= int64(len(s.raw)))) {
		return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "synthetic rejection"}
	}
	return nil
}

func TestOutlookEstimatedFetchSizeOverMCP(t *testing.T) {
	const html = "<p>Synthetic</p>"
	const raw = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" +
		"Content-Type: text/html\r\n\r\n" + html + "\r\n--b\r\n" +
		"Content-Disposition: attachment; filename=sample.txt\r\n\r\nabc\r\n--b--\r\n"
	completeRaw := raw + strings.Repeat("epilogue ", 40)
	size := int64(len(completeRaw))
	incomplete := strings.TrimSuffix(raw, "--b--\r\n") + "--b\r\nContent-Disposition: attachment; filename=unfinished.bin\r\n\r\nunfinished"
	for _, tc := range []struct {
		name, provider, literal, fault string
		reported, firstLimit, limit    int64
		wantErr                        string
	}{
		{"confirmed short Outlook overestimate", mail.ProviderOutlook, raw, "", int64(len(raw)) * 4, 0, int64(len(raw)) * 4, ""},
		{"confirmed Outlook overestimate", mail.ProviderOutlook, completeRaw, "", size * 4, 0, size * 4, ""},
		{"generic provider unchanged", mail.ProviderGeneric, completeRaw, "", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"genuine short read despite valid MIME prefix", mail.ProviderOutlook, completeRaw + "more bytes", "", size + 10, size, size + 10, "fetch: size mismatch"},
		{"genuine premature multipart end", mail.ProviderOutlook, completeRaw, "", size, int64(len(raw)) - 8, size, "fetch: size mismatch"},
		{"independent EOF but incomplete MIME", mail.ProviderOutlook, incomplete, "", int64(len(incomplete)) * 4, 0, int64(len(incomplete)) * 4, "fetch: size mismatch"},
		{"wrong offset", mail.ProviderOutlook, completeRaw, "wrong offset", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"wrong UID", mail.ProviderOutlook, completeRaw, "wrong UID", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"missing range", mail.ProviderOutlook, completeRaw, "missing range", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"missing explicit EOF", mail.ProviderOutlook, completeRaw, "missing EOF", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"oversized EOF", mail.ProviderOutlook, completeRaw, "oversized EOF", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"nonempty EOF", mail.ProviderOutlook, completeRaw, "nonempty EOF", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"rejected EOF", mail.ProviderOutlook, completeRaw, "rejected EOF", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"changed tail", mail.ProviderOutlook, completeRaw, "changed tail", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"rejected range", mail.ProviderOutlook, completeRaw, "rejected range", size * 4, 0, size * 4, "fetch: size mismatch"},
		{"reported limit remains enforced", mail.ProviderOutlook, completeRaw, "", size * 4, 0, size * 3, mail.ErrTooLarge.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			a, account, u := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}}, func(session imapserver.Session) imapserver.Session {
				return rangeFetch{Session: session, raw: tc.literal, reported: tc.reported, firstLimit: tc.firstLimit, fault: tc.fault}
			})
			account.Provider = tc.provider
			a.MaxMessage = tc.limit
			row := inbound(t, u, "INBOX", "sample", "Synthetic")
			loc := mail.Location{Account: account.ID, Folder: "INBOX", Epoch: row.UIDValidity, UID: uint32(row.UID)}
			svc := &app.Service{Accounts: []mail.Account{account}, Mailbox: a}
			// Exercise the real MCP bearer authentication middleware with a
			// synthetic, in-memory grant; no external accounts are contacted.
			auth := func(_ context.Context, id mcpauth.Identity) (bool, error) {
				return id.Grant == grant, nil
			}
			gw := mcpEndpoint(t, transport.HTTP(transport.Server(svc), nil, auth, slog.New(slog.NewTextHandler(io.Discard, nil))))
			for _, name := range []string{"read_message", "list_attachments", "download_attachment"} {
				args := map[string]any{"message_id": loc.ID()}
				if name == "download_attachment" {
					args["part"] = 1
				}
				resp := rpc(t, gw.Client(), gw.URL+"/mcp", "tools/call", map[string]any{
					"name": name, "arguments": args,
					"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}},
				}, true)
				var result struct {
					Error bool `json:"isError"`
					Data  struct {
						HTML        string            `json:"html"`
						Attachments []mail.Attachment `json:"attachments"`
						Base64      string            `json:"base64"`
						Incomplete  bool              `json:"mime_incomplete"`
					} `json:"structuredContent"`
				}
				g.Expect(json.Unmarshal(resp["result"], &result)).To(Succeed())
				g.Expect(result.Error).To(Equal(tc.wantErr != ""), name+": "+string(resp["result"]))
				if tc.wantErr != "" {
					g.Expect(string(resp["result"])).To(ContainSubstring(tc.wantErr))
					g.Expect(result.Data).To(BeZero())
					continue
				}
				g.Expect(result.Data.Incomplete).To(BeFalse())
				if name == "read_message" {
					g.Expect(result.Data.HTML).To(Equal(html))
				}
				if name == "download_attachment" {
					g.Expect(result.Data.Base64).To(Equal(mail.Base64([]byte("abc"))))
				} else {
					g.Expect(result.Data.Attachments).To(Equal([]mail.Attachment{{Part: 1, Name: "sample.txt", Type: "text/plain", Size: 3}}))
				}
			}
		})
	}
}
