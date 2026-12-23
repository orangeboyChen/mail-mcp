package integration_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/gateway"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/smtpmail"
	"github.com/orangeboyChen/mail-mcp/internal/transport"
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
	db := db(t, true)
	vault, err := postgres.NewProviderVault(db, make([]byte, 32))
	g.Expect(err).NotTo(HaveOccurred())
	auth := mailauth.New(vault, time.Second)
	auth.Client.Transport = &providerTransport{}
	adapter, qq, qqUser := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	adapter.Tokens = auth
	qq.Provider = mail.ProviderQQ
	accounts := []mail.Account{qq}
	inboundAccounts := []func(){func() { inbound(t, qqUser, "INBOX", "new-qq", "QQ mail") }}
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
		inboundAccounts = append(inboundAccounts, func() { inbound(t, user, "INBOX", "new-"+provider, provider+" mail") })
		// Read-only connectivity uses XOAUTH2 once the token is persisted.
		g.Expect(adapter.Check(ctx, account)).To(Succeed())
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	fake := &receiver{initial: []byte("0123456789 synthetic callback key")}
	hook := httptest.NewTLSServer(fake)
	defer hook.Close()
	e := &events.Service{Store: db, Accounts: accounts, IMAP: adapter, Client: hook.Client(), Log: log}
	svc := &app.Service{Accounts: accounts, Mailbox: adapter, Store: db}
	gw := reverseGateway(t, transport.HTTP(transport.Server(svc), e, gateway.Auth{GatewayKey: gatewayKey, Grants: db}, log))
	meta := map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}}
	reply := rpc(t, gw.Client(), gw.URL+"/mcp", "tools/call", map[string]any{
		"name": "list_accounts", "arguments": map[string]string{}, "_meta": meta}, true)
	for _, provider := range []string{"qq", "gmail", "outlook"} {
		g.Expect(string(reply["result"])).To(ContainSubstring(`"provider":"` + provider + `"`))
	}
	g.Expect(string(reply["result"])).NotTo(ContainSubstring("client-gmail"))
	g.Expect(string(reply["result"])).NotTo(ContainSubstring("client-outlook"))
	sub := map[string]any{"name": events.Name, "delivery": map[string]string{"mode": "webhook", "url": hook.URL,
		"secret": "whsec_" + base64.StdEncoding.EncodeToString(fake.initial)}, "_meta": meta}
	got := rpc(t, gw.Client(), gw.URL+"/mcp", "events/subscribe", sub, true)
	g.Expect(got["result"]).NotTo(BeNil(), string(got["error"]))
	for i, account := range accounts {
		inboundAccounts[i]()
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
	store := db(t, false)
	key := make([]byte, 32)
	vault, err := postgres.NewProviderVault(store, key)
	g.Expect(err).NotTo(HaveOccurred())
	r := &providerTransport{expireInitial: true}
	s := mailauth.New(vault, time.Second)
	s.Client.Transport = r
	a := mail.Account{ID: "test-oauth", User: "test@example.invalid", Address: "test@example.invalid", Provider: mail.ProviderGmail,
		OAuth: mail.OAuthClient{ID: "client-gmail"}, SMTPTLS: mail.SMTPStartTLS}
	g.Expect(s.Exchange(ctx, a, "code", "verifier", func(context.Context, mail.AccessToken) error { return nil })).To(Succeed())
	other, err := postgres.Open(ctx, store.Pool.Config().ConnString(), 4, nil, "", "", gateway.Identity{})
	g.Expect(err).NotTo(HaveOccurred())
	defer other.Pool.Close()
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
	var raw []byte
	g.Expect(store.Pool.QueryRow(ctx, "SELECT credential FROM mail_mcp_provider_tokens").Scan(&raw)).To(Succeed())
	g.Expect(string(raw)).NotTo(ContainSubstring("client-gmail"))

	_, err = postgres.NewProviderVault(store, nil)
	g.Expect(err).To(MatchError(postgres.ErrProviderStore))
	wrong := make([]byte, 32)
	wrong[0] = 1
	wrongVault, err := postgres.NewProviderVault(store, wrong)
	g.Expect(err).NotTo(HaveOccurred())
	_, err = mailauth.New(wrongVault, time.Second).Token(ctx, a)
	g.Expect(err).To(MatchError(postgres.ErrProviderStore))
	other.Pool.Close()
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
