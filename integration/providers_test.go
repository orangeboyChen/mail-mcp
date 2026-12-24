package integration_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-sasl"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/app"
	"github.com/orangeboyChen/mail-mcp/internal/config"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/imapmail"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/smtpmail"
	"github.com/orangeboyChen/mail-mcp/internal/transport"
	pgdriver "gorm.io/driver/postgres"
)

type imapOAuth struct {
	imapserver.Session
	user     string
	accepted func() string
}

func (imapOAuth) AuthenticateMechanisms() []string { return []string{"XOAUTH2"} }
func (s imapOAuth) Authenticate(mechanism string) (sasl.Server, error) {
	if mechanism != "XOAUTH2" {
		return nil, imapserver.ErrAuthFailed
	}
	return acceptOAuth{func(response string) error {
		if response != "user="+s.user+"\x01auth=Bearer "+s.accepted()+"\x01\x01" {
			return imapserver.ErrAuthFailed
		}
		return s.Session.Login("mock", "code")
	}}, nil
}

type acceptOAuth struct{ check func(string) error }

func (s acceptOAuth) Next(response []byte) ([]byte, bool, error) {
	if response == nil {
		return nil, false, nil
	}
	return nil, true, s.check(string(response))
}

type providerTransport struct {
	refresh       atomic.Int64
	expireInitial bool
}

func (p *providerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	client := r.Form.Get("client_id")
	switch client {
	case "client-gmail":
		if r.URL.Host != "oauth2.googleapis.com" {
			return nil, errors.New("unexpected Google token host")
		}
	case "client-outlook":
		if r.URL.Host != "login.microsoftonline.com" || !strings.HasPrefix(r.URL.Path, "/consumers/") {
			return nil, errors.New("unexpected Microsoft token issuer")
		}
	default:
		return nil, errors.New("unexpected OAuth client")
	}
	ttl := 3600
	token := client + "-initial"
	refresh := client + "-refresh"
	if r.Form.Get("grant_type") == "refresh_token" {
		if r.Form.Get("refresh_token") != refresh {
			return nil, errors.New("refresh token belongs to another mailbox or has already rotated")
		}
		p.refresh.Add(1)
		token = client + "-new"
		refresh = client + "-refresh-new"
	} else {
		if p.expireInitial {
			ttl = 20
		}
		if r.Form.Get("code_verifier") == "" || r.Form.Get("grant_type") != "authorization_code" {
			return nil, errors.New("invalid synthetic code exchange")
		}
	}
	data := fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","expires_in":%d}`, token, refresh, ttl)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data)), Header: http.Header{"Content-Type": {"application/json"}}}, nil
}

func TestMixedMailboxesAndOneSubscription(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	db := db(t)
	vault, err := postgres.NewProviderVault(db, make([]byte, 32))
	g.Expect(err).NotTo(HaveOccurred())
	auth := mailauth.New(vault, time.Second)
	auth.Client.Transport = &providerTransport{}
	adapter, qq, qqUser := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	adapter.Tokens = auth
	qq.Provider = mail.ProviderQQ
	accounts := []mail.Account{qq}
	inboundAccounts := []func(string){func(suffix string) { inbound(t, qqUser, "INBOX", "new-qq"+suffix, "QQ mail") }}
	for _, provider := range []string{mail.ProviderGmail, mail.ProviderOutlook} {
		username := provider + "@example.invalid"
		clientID := "client-" + provider
		_, account, user := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapSASLIR: {}}, func(session imapserver.Session) imapserver.Session {
			return imapOAuth{Session: session, user: username, accepted: func() string { return clientID + "-initial" }}
		})
		account.ID, account.Provider, account.Address, account.User = provider, provider, username, username
		account.Password = ""
		account.OAuth.ID = clientID
		if provider == mail.ProviderOutlook {
			account.SMTPTLS = mail.SMTPStartTLS
		}
		err := auth.Exchange(ctx, account, "synthetic-code", "synthetic-verifier", func(ctx context.Context, token mail.AccessToken) error {
			return adapter.CheckOAuth(ctx, account, token)
		})
		g.Expect(err).NotTo(HaveOccurred())
		accounts = append(accounts, account)
		inboundAccounts = append(inboundAccounts, func(suffix string) { inbound(t, user, "INBOX", "new-"+provider+suffix, provider+" mail") })
		// Read-only connectivity uses XOAUTH2 once the token is persisted.
		g.Expect(adapter.Check(ctx, account)).To(Succeed())
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	fake := &receiver{initial: []byte("0123456789 synthetic callback key")}
	hook := httptest.NewTLSServer(fake)
	defer hook.Close()
	e := &events.Service{Store: db, Accounts: accounts, IMAP: adapter, MaxWatchers: 3, Client: hook.Client(), Log: log}
	svc := &app.Service{Accounts: accounts, Mailbox: adapter, Store: db}
	gw := mcpEndpoint(t, transport.HTTP(transport.Server(svc), e, db.Active, log))
	meta := map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}}
	reply := rpc(t, gw.Client(), gw.URL+"/mcp", "tools/call", map[string]any{
		"name": "list_accounts", "arguments": map[string]string{}, "_meta": meta}, true)
	for _, provider := range []string{"qq", "gmail", "outlook"} {
		g.Expect(string(reply["result"])).To(ContainSubstring(`"provider":"` + provider + `"`))
	}
	g.Expect(string(reply["result"])).NotTo(ContainSubstring("client-gmail"))
	g.Expect(string(reply["result"])).NotTo(ContainSubstring("client-outlook"))
	inbound(t, qqUser, "中文", "routed", "Routed mail")
	seen := inbound(t, qqUser, "INBOX", "already-read", "Already read")
	g.Expect(adapter.Flag(ctx, qq, mail.Location{Account: qq.ID, Folder: "INBOX",
		Epoch: seen.UIDValidity, UID: uint32(seen.UID)}, string(imap.FlagSeen), true)).To(Succeed())
	for _, add := range inboundAccounts {
		add("-history")
	}
	_, hidden, _ := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	hidden.ID = "private"
	hidden.Access = map[string]mail.Permissions{"someone-else": {}}
	svc.Accounts = append(svc.Accounts, hidden)

	search := func(args map[string]any) string {
		reply := rpc(t, gw.Client(), gw.URL+"/mcp", "tools/call", map[string]any{
			"name": "search_all_messages", "arguments": args, "_meta": meta}, true)
		g.Expect(reply["result"]).NotTo(BeNil(), string(reply["error"]))
		return string(reply["result"])
	}
	input := map[string]any{"search": map[string]bool{"unread": true}}
	found := search(input)
	for _, subject := range []string{"QQ mail", "gmail mail", "outlook mail"} {
		g.Expect(found).To(ContainSubstring(subject))
	}
	g.Expect(found).NotTo(ContainSubstring("Routed mail"))
	g.Expect(found).NotTo(ContainSubstring("Already read"))
	g.Expect(found).NotTo(ContainSubstring("private"))
	input["all_folders"] = true
	g.Expect(search(input)).To(ContainSubstring("Routed mail"))
	delete(input, "all_folders")
	input["folder"] = "no-such-folder"
	g.Expect(search(input)).To(ContainSubstring("could not search this folder"))
	sub := map[string]any{"name": events.Name, "delivery": map[string]string{"mode": "webhook", "url": hook.URL,
		"secret": "whsec_" + base64.StdEncoding.EncodeToString(fake.initial)}, "_meta": meta}
	got := rpc(t, gw.Client(), gw.URL+"/mcp", "events/subscribe", sub, true)
	g.Expect(got["result"]).NotTo(BeNil(), string(got["error"]))
	for i, account := range accounts {
		inboundAccounts[i]("-arrival")
		w, ok, err := db.Lease(ctx, postgres.Target{Account: account.ID, Folder: "INBOX"}, "fixture", time.Minute)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(ok).To(BeTrue())
		g.Expect(e.Reconcile(ctx, w, account)).To(Succeed())
		db.Release(ctx, w)
		ok, err = e.Deliver(ctx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(ok).To(BeTrue())
	}
	challenges, received := fake.snapshot()
	g.Expect(challenges).To(Equal(1))
	g.Expect(received).To(HaveLen(3))
	for i, account := range accounts {
		g.Expect(string(received[i].Body)).To(ContainSubstring(`"account_id":"` + account.ID + `"`))
		g.Expect(received[i].Sub).To(Equal(received[0].Sub))
	}
	for _, account := range accounts[1:] {
		mode := "implicit"
		if account.Provider == mail.ProviderOutlook {
			mode = "starttls"
		}
		smtp, stream, receivedSMTP := mockOAuthSMTP(t, mode, account.User, "client-"+account.Provider+"-initial")
		smtp.Tokens = auth
		account.SMTP = stream
		item, err := mail.Encode(account.Address, mail.Compose{To: []string{"dest@example.invalid"}, Text: "Synthetic message"}, "synthetic@example.invalid", time.Now(), mail.Message{}, false)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(smtp.Send(ctx, account, item)).To(Succeed(), account.Provider)
		g.Eventually(receivedSMTP).Should(Receive(ContainSubstring("synthetic@example.invalid")))
	}
}

func TestAliyunAndNetEaseIncomingMailEvents(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := db(t)
	directory, err := postgres.NewDirectory(store, make([]byte, 32))
	g.Expect(err).NotTo(HaveOccurred())

	idling := make(chan *imapserver.UpdateWriter, 1)
	adapter, qiye, qiyeUser := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapIdle: {}}, func(session imapserver.Session) imapserver.Session {
		return syntheticIdle{session, idling}
	})
	// Only an EXISTS update can wake the Aliyun watcher within the test window.
	adapter.Heartbeat = time.Minute
	_, netease163, user163 := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}})
	_, netease126, user126 := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}})
	for _, tc := range []struct {
		provider, source, folder string
		fixture                  mail.Account
	}{
		{mail.ProviderQiye, "", "INBOX", qiye},
		{mail.Provider163, "polling", "中文", netease163},
		{mail.Provider126, "polling", "INBOX", netease126},
	} {
		a, err := (config.AccountInput{
			ID: tc.provider, Provider: tc.provider, EventSource: tc.source, Address: tc.provider + "@example.invalid",
			User: tc.fixture.User, IMAP: tc.fixture.IMAP, AuthorizationCode: tc.fixture.Password, Access: tc.fixture.Access,
			Notifications: &mail.NotificationPolicy{Enabled: true, Folders: []string{tc.folder}},
		}).Account()
		g.Expect(err).NotTo(HaveOccurred())
		_, err = directory.Create(ctx, a, true)
		g.Expect(err).NotTo(HaveOccurred())
	}
	inbound(t, qiyeUser, "INBOX", "prior", "Existing mail")
	inbound(t, user163, "中文", "prior", "Existing mail")
	inbound(t, user126, "INBOX", "prior", "Existing mail")

	receiver := &receiver{initial: make([]byte, 32)}
	hook := httptest.NewTLSServer(receiver)
	defer hook.Close()
	event := &events.Service{
		Store: store, Directory: directory, IMAP: adapter, Idle: adapter, Strategy: "auto",
		MaxWatchers: 3, PollInterval: 50 * time.Millisecond, Client: hook.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	raw, err := json.Marshal(map[string]any{"name": events.Name, "delivery": map[string]string{
		"mode": "webhook", "url": hook.URL, "secret": "whsec_" + base64.StdEncoding.EncodeToString(receiver.initial),
	}})
	g.Expect(err).NotTo(HaveOccurred())
	_, problem := event.Request(ctx, mcpauth.Identity{Principal: principal, Grant: grant}, "events/subscribe", raw)
	g.Expect(problem).To(BeNil())

	done := make(chan struct{})
	go func() { defer close(done); event.Run(ctx) }()
	defer func() { cancel(); <-done }()
	var writer *imapserver.UpdateWriter
	g.Eventually(idling).WithTimeout(5 * time.Second).Should(Receive(&writer))

	qiyeArrival := inbound(t, qiyeUser, "INBOX", "new", "New Aliyun mail")
	g.Expect(writer.WriteNumMessages(2)).To(Succeed())
	arrival163 := inbound(t, user163, "中文", "new", "New 163 mail")
	arrival126 := inbound(t, user126, "INBOX", "new", "New 126 mail")
	want := map[string]string{
		mail.ProviderQiye: mail.Location{Account: mail.ProviderQiye, Folder: "INBOX", Epoch: qiyeArrival.UIDValidity, UID: uint32(qiyeArrival.UID)}.ID(),
		mail.Provider163:  mail.Location{Account: mail.Provider163, Folder: "中文", Epoch: arrival163.UIDValidity, UID: uint32(arrival163.UID)}.ID(),
		mail.Provider126:  mail.Location{Account: mail.Provider126, Folder: "INBOX", Epoch: arrival126.UIDValidity, UID: uint32(arrival126.UID)}.ID(),
	}
	g.Eventually(func(g Gomega) {
		challenges, deliveries := receiver.snapshot()
		g.Expect(challenges).To(Equal(1))
		g.Expect(deliveries).To(HaveLen(len(want)))
		got := make(map[string]string, len(deliveries))
		for _, delivery := range deliveries {
			var body struct {
				Name string
				Data struct {
					AccountID string `json:"account_id"`
					MessageID string `json:"message_id"`
				}
			}
			g.Expect(json.Unmarshal(delivery.Body, &body)).To(Succeed())
			g.Expect(body.Name).To(Equal(events.Name))
			g.Expect(delivery.Sub).To(Equal(deliveries[0].Sub))
			got[body.Data.AccountID] = body.Data.MessageID
		}
		g.Expect(got).To(Equal(want))
	}).WithTimeout(8 * time.Second).Should(Succeed())
}

func mockOAuthSMTP(t *testing.T, mode, user, token string) (*smtpmail.Adapter, string, <-chan string) {
	t.Helper()
	g := NewWithT(t)
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	cert := tlsServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	tlsServer.Close()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { _ = listener.Close() })
	wire := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		upgrade := func() bool {
			secured := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			if secured.Handshake() != nil {
				return false
			}
			conn = secured
			return true
		}
		if (mode == "implicit" || mode == "no-oauth") && !upgrade() {
			return
		}
		in := bufio.NewReader(conn)
		write := func(b string) { _, _ = io.WriteString(conn, b+"\r\n") }
		write("220 synthetic SMTP")
		if mode == "starttls" || mode == "no-starttls" {
			line, err := in.ReadString('\n')
			if err != nil || !strings.HasPrefix(line, "EHLO") {
				return
			}
			if mode == "no-starttls" {
				write("250 AUTH XOAUTH2")
				line, _ = in.ReadString('\n')
				wire <- line
				return
			}
			write("250-mock")
			write("250 STARTTLS")
			line, err = in.ReadString('\n')
			if err != nil || line != "STARTTLS\r\n" {
				return
			}
			write("220 upgrade")
			if !upgrade() {
				return
			}
			in = bufio.NewReader(conn)
		}
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				write("250-mock")
				if mode == "no-oauth" {
					write("250 AUTH PLAIN")
				} else {
					write("250 AUTH XOAUTH2")
				}
			case strings.HasPrefix(line, "AUTH XOAUTH2 "):
				expected := base64.StdEncoding.EncodeToString([]byte("user=" + user + "\x01auth=Bearer " + token + "\x01\x01"))
				if strings.TrimSpace(strings.TrimPrefix(line, "AUTH XOAUTH2 ")) != expected {
					write("535 invalid synthetic token")
					return
				}
				write("235 accepted")
			case strings.HasPrefix(line, "MAIL FROM:") || strings.HasPrefix(line, "RCPT TO:"):
				write("250 accepted")
			case line == "DATA\r\n":
				write("354 transfer")
				var body strings.Builder
				for {
					line, err = in.ReadString('\n')
					if err != nil {
						return
					}
					if line == ".\r\n" {
						break
					}
					body.WriteString(line)
				}
				wire <- body.String()
				write("250 accepted")
				return
			default:
				write("500 unexpected")
				return
			}
		}
	}()
	a := smtpmail.New(time.Second, 1)
	a.TLS = &tls.Config{RootCAs: roots}
	return a, listener.Addr().String(), wire
}

func TestLockedTokenRefreshAndNoPlaintextSMTPAuthentication(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	store := db(t)
	key := make([]byte, 32)
	vault, err := postgres.NewProviderVault(store, key)
	g.Expect(err).NotTo(HaveOccurred())
	r := &providerTransport{expireInitial: true}
	s := mailauth.New(vault, time.Second)
	s.Client.Transport = r
	a := mail.Account{ID: "test-oauth", User: "test@example.invalid", Address: "test@example.invalid", Provider: mail.ProviderGmail,
		OAuth: mail.OAuthClient{ID: "client-gmail"}, SMTPTLS: mail.SMTPStartTLS}
	g.Expect(s.Exchange(ctx, a, "code", "verifier", func(context.Context, mail.AccessToken) error { return nil })).To(Succeed())
	other, err := postgres.Open(ctx, store.DB.Dialector.(*pgdriver.Dialector).DSN, 4, nil)
	g.Expect(err).NotTo(HaveOccurred())
	defer other.Close()
	vaultReplica, err := postgres.NewProviderVault(other, key)
	g.Expect(err).NotTo(HaveOccurred())
	replica := mailauth.New(vaultReplica, time.Second)
	replica.Client.Transport = r
	var wg sync.WaitGroup
	results := make(chan string, 6)
	for _, m := range []*mailauth.Manager{s, replica, s, replica, s, replica} {
		wg.Go(func() {
			token, err := m.Token(ctx, a)
			if err != nil {
				results <- err.Error()
				return
			}
			results <- token.Value
		})
	}
	wg.Wait()
	close(results)
	for value := range results {
		g.Expect(value).To(Equal("client-gmail-new"))
	}
	g.Expect(r.refresh.Load()).To(Equal(int64(1)))
	var raw struct{ Credential []byte }
	g.Expect(store.DB.WithContext(ctx).Table("mail_mcp_provider_tokens").Select("credential").Take(&raw).Error).To(Succeed())
	g.Expect(string(raw.Credential)).NotTo(ContainSubstring("client-gmail"))

	_, err = postgres.NewProviderVault(store, nil)
	g.Expect(err).To(MatchError(postgres.ErrProviderStore))
	wrong := make([]byte, 32)
	wrong[0] = 1
	wrongVault, err := postgres.NewProviderVault(store, wrong)
	g.Expect(err).NotTo(HaveOccurred())
	_, err = mailauth.New(wrongVault, time.Second).Token(ctx, a)
	g.Expect(err).To(MatchError(postgres.ErrProviderStore))
	other.Close()
	_, err = replica.Token(ctx, a)
	g.Expect(err).To(MatchError(postgres.ErrProviderStore))

	smtp, server, wire := mockOAuthSMTP(t, "no-starttls", a.User, "client-gmail-new")
	smtp.Tokens = s
	a.SMTP = server
	g.Expect(smtp.Send(ctx, a, mail.Prepared{})).To(MatchError(mail.ErrUnavailable))
	g.Eventually(wire).Should(Receive(BeEmpty()))
	a.SMTPTLS = mail.SMTPImplicitTLS
	smtp, server, _ = mockOAuthSMTP(t, "no-oauth", a.User, "client-gmail-new")
	a.SMTP = server
	g.Expect(smtp.Send(ctx, a, mail.Prepared{})).To(MatchError(mail.ErrOAuthRequired))
	smtp, server, _ = mockOAuthSMTP(t, "no-oauth", a.User, "client-gmail-new")
	a.SMTP = server
	smtp.Tokens = s
	g.Expect(smtp.Send(ctx, a, mail.Prepared{})).To(MatchError(mail.ErrUnavailable))
}

type staticToken struct {
	token mail.AccessToken
	err   error
}

func (s staticToken) Token(context.Context, mail.Account) (mail.AccessToken, error) {
	return s.token, s.err
}

func TestOAuthWatcherReconnectsBeforeTokenExpiry(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	a, account, _ := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapSASLIR: {}}, func(s imapserver.Session) imapserver.Session {
		return imapOAuth{Session: s, user: "test@example.invalid", accepted: func() string { return "synthetic" }}
	})
	account.User = "test@example.invalid"
	account.OAuth.ID = "fixture"
	_, err := a.Open(ctx, account, "INBOX")
	g.Expect(err).To(MatchError(mail.ErrOAuthRequired))
	a.Tokens = staticToken{err: mail.ErrOAuthRequired}
	_, err = a.Open(ctx, account, "INBOX")
	g.Expect(err).To(MatchError(mail.ErrOAuthRequired))
	a.Tokens = staticToken{token: mail.AccessToken{Value: "synthetic", Expiry: time.Now().Add(-time.Second)}}
	_, err = a.Open(ctx, account, "INBOX")
	g.Expect(err).To(MatchError(mail.ErrOAuthRequired))
	a.Tokens = staticToken{token: mail.AccessToken{Value: "synthetic", Expiry: time.Now().Add(30500 * time.Millisecond)}}
	a.Heartbeat = 2 * time.Second
	l, err := a.Open(ctx, account, "INBOX")
	g.Expect(err).NotTo(HaveOccurred())
	defer l.Close()
	start := time.Now()
	g.Expect(l.Wait(ctx)).To(MatchError(mail.ErrUnavailable))
	g.Expect(time.Since(start)).To(BeNumerically("<", 1500*time.Millisecond))
}

func TestManagedMailboxChangesReachMCPAndActiveEvents(t *testing.T) {
	g := NewWithT(t)
	store := db(t)
	ctx := t.Context()
	adapter, account, mailbox := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	dir, err := postgres.NewDirectory(store, make([]byte, 32))
	g.Expect(err).NotTo(HaveOccurred())
	_, err = dir.Create(ctx, account, true)
	g.Expect(err).NotTo(HaveOccurred())
	all, err := dir.Active(ctx, store.DB)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(all).To(HaveLen(1))
	rec, err := dir.Get(ctx, store.DB, account.ID, true)
	g.Expect(err).NotTo(HaveOccurred())

	fake := &receiver{initial: []byte("0123456789 managed mailbox callback")}
	hook := httptest.NewTLSServer(fake)
	defer hook.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := &events.Service{Store: store, Directory: dir, IMAP: adapter, Idle: adapter, Strategy: "imap-idle", MaxWatchers: 2,
		Client: hook.Client(), Log: log}
	svc := &app.Service{Directory: dir, Mailbox: adapter, Store: store, Events: true}
	h := mcpEndpoint(t, transport.HTTP(transport.Server(svc), e, store.Active, log))
	id := mcpauth.Identity{Principal: principal, Grant: grant}
	meta := map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}}
	call := func(method string, params map[string]any) map[string]json.RawMessage {
		params["_meta"] = meta
		return rpc(t, h.Client(), h.URL+"/mcp", method, params, true)
	}
	discover := func() string { return string(call("server/discover", map[string]any{})["result"]) }
	g.Expect(discover()).To(ContainSubstring(`"events":{}`))
	list := func() string {
		got := call("tools/call", map[string]any{"name": "list_accounts", "arguments": map[string]string{}})
		return string(got["result"])
	}
	g.Expect(list()).To(ContainSubstring(account.Address))
	sub := map[string]any{"name": events.Name, "delivery": map[string]string{"mode": "webhook", "url": hook.URL,
		"secret": "whsec_" + base64.StdEncoding.EncodeToString(fake.initial)}}
	before := call("events/subscribe", sub)
	g.Expect(before["result"]).NotTo(BeNil(), string(before["error"]))
	target := postgres.Target{Account: account.ID, Folder: "INBOX"}
	reconcile := func() {
		lease, ok, err := store.Lease(ctx, target, "fixture", time.Minute)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(ok).To(BeTrue())
		g.Expect(e.Reconcile(ctx, lease, account)).To(Succeed())
		store.Release(ctx, lease)
	}
	inbound(t, mailbox, "INBOX", "waiting", "Queued before disable")
	reconcile()
	_, queue, _, err := store.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(queue).To(Equal(1))
	rec, err = dir.Update(ctx, account, rec.Version, false)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(list()).NotTo(ContainSubstring(account.Address))
	owner := mcpauth.WithIdentity(ctx, id)
	_, _, err = svc.Account(owner, account.ID)
	g.Expect(err).To(MatchError(postgres.ErrMailboxMissing))
	g.Expect(discover()).NotTo(ContainSubstring(`"events":{}`))
	_, queue, _, err = store.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(queue).To(BeZero())
	targets, err := store.Targets(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(targets).To(BeEmpty())
	inbound(t, mailbox, "INBOX", "disabled", "Disabled interval")
	rec, err = dir.Update(ctx, account, rec.Version, true)
	g.Expect(err).NotTo(HaveOccurred())
	refreshed := call("events/subscribe", sub)
	g.Expect(refreshed["result"]).NotTo(BeNil(), string(refreshed["error"]))
	inbound(t, mailbox, "INBOX", "restored", "First fresh arrival")
	reconcile()
	worked, err := e.Deliver(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(worked).To(BeTrue())
	_, received := fake.snapshot()
	g.Expect(received).To(HaveLen(1))
	runCtx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); e.Run(runCtx) }()
	t.Cleanup(func() { stop(); <-stopped })
	g.Eventually(e.Watchers.Load).WithTimeout(5 * time.Second).Should(Equal(int64(1)))
	g.Expect(dir.Delete(ctx, account.ID, rec.Version)).To(Succeed())
	g.Expect(list()).NotTo(ContainSubstring(account.Address))
	g.Eventually(e.Watchers.Load).WithTimeout(5 * time.Second).Should(BeZero())
}

func TestManagedVaultRejectsGrantsForDeletedMailbox(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	store := db(t)
	v, err := postgres.NewProviderVault(store, make([]byte, 32))
	g.Expect(err).NotTo(HaveOccurred())
	v.Managed = true
	dir, err := postgres.NewDirectory(store, make([]byte, 32))
	g.Expect(err).NotTo(HaveOccurred())
	_, err = postgres.NewDirectory(store, nil)
	g.Expect(err).To(MatchError(postgres.ErrMailboxStorage))
	// An existing credential can be attached when a pre-administration
	// deployment imports its mailbox configuration.
	err = store.DB.WithContext(ctx).Table("mail_mcp_provider_tokens").
		Create(map[string]any{"account_key": "legacy", "credential": []byte{1}}).Error
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(v.Update(ctx, "missing", "key", func([]byte) ([]byte, error) { return []byte("should not store"), nil })).To(MatchError(postgres.ErrProviderStore))
	account := mail.Account{ID: "deletable", Provider: "outlook", OAuth: mail.OAuthClient{ID: "synthetic"}}
	rec, err := dir.Create(ctx, account, true)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(v.Update(ctx, account.ID, "existing", func([]byte) ([]byte, error) { return []byte("encrypted fixture"), nil })).To(Succeed())
	err = store.DB.WithContext(ctx).Table("mail_mcp_provider_tokens").Where(postgres.Eq("account_key", "existing")).Update("mailbox_id", "").Error
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(v.Update(ctx, account.ID, "existing", func(data []byte) ([]byte, error) {
		g.Expect(string(data)).To(Equal("encrypted fixture"))
		return nil, nil
	})).To(Succeed())
	g.Expect(dir.Delete(ctx, account.ID, rec.Version)).To(Succeed())
	linked, err := v.Linked(ctx, "existing")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(linked).To(BeFalse())
	g.Expect(v.Update(ctx, account.ID, "existing", func([]byte) ([]byte, error) { return []byte("stale exchange"), nil })).To(MatchError(postgres.ErrProviderStore))
}

func TestIdleQueriesCapabilitiesAfterLogin(t *testing.T) {
	g := NewWithT(t)
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	cert := tlsServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	tlsServer.Close()
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	g.Expect(err).NotTo(HaveOccurred())
	defer listener.Close()
	started := make(chan struct{}, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		in := bufio.NewReader(conn)
		write := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
		write("* OK [CAPABILITY IMAP4rev1] ready")
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			parts := strings.Fields(line)
			if len(parts) < 2 {
				return
			}
			tag, cmd := parts[0], parts[1]
			switch cmd {
			case "LOGIN":
				// This provider does not show IDLE in its tagged login response.
				write(tag + " OK [CAPABILITY IMAP4rev1] authenticated")
			case "CAPABILITY":
				write("* CAPABILITY IMAP4rev1 IDLE")
				write(tag + " OK capabilities sent")
			case "EXAMINE":
				write("* 0 EXISTS")
				write("* OK [UIDVALIDITY 50] mailbox epoch")
				write("* OK [UIDNEXT 1] next UID")
				write(tag + " OK [READ-ONLY] inbox selected")
			case "IDLE":
				started <- struct{}{}
				write("+ idling")
				write("* 1 EXISTS")
				line, err = in.ReadString('\n')
				if err != nil || line != "DONE\r\n" {
					return
				}
				write(tag + " OK idle ended")
			default:
				return
			}
		}
	}()
	a := imapmail.New(time.Second, 3*time.Second, 1<<20, 64<<10, 1, 1)
	a.TLS = &tls.Config{RootCAs: roots}
	account := mail.Account{ID: "fixture", IMAP: listener.Addr().String(), User: "fixture", Password: "synthetic"}
	l, err := a.Open(t.Context(), account, "INBOX")
	g.Expect(err).NotTo(HaveOccurred())
	defer l.Close()
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	g.Expect(l.Wait(ctx)).To(Succeed())
	g.Expect(started).To(Receive())
}
