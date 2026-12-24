package integration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"github.com/emersion/go-imap/v2"
	"github.com/go-jose/go-jose/v4"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/app"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/mcpoauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/transport"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
	"golang.org/x/oauth2"
)

const (
	publicMCPOrigin = "https://mail.example"
	chatID          = "https://chatgpt.com/oauth/fixture-app/client.json"
	chatRedirect    = "https://chatgpt.com/connector/oauth/fixture-app"
	providerOrigin  = "https://id.example/realms/owner"
	email           = "owner@example.com"
)

type oauthFixture struct {
	signing                          *ecdsa.PrivateKey
	nonce                            string
	wrongNonce, direct, wrongSubject bool
	t                                *testing.T
	config                           mcpoauth.Config
	challenge, owner, metadata       string
	verified                         bool
}

func newOAuthFixture(t *testing.T) *oauthFixture {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &oauthFixture{signing: key, t: t, owner: email, verified: true, metadata: chatID}
	f.config = mcpoauth.Config{Issuer: providerOrigin, ClientID: "relay", ClientSecret: "fixture-secret", Email: email, Transport: f}
	return f
}

// Substitute only the two external HTTPS peers. Exercise the actual native
// Mail MCP mux, PostgreSQL grants and MCP SDK in the same process.
func (f *oauthFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	var body any
	switch r.URL.String() {
	case providerOrigin + "/.well-known/openid-configuration":
		body = map[string]any{"issuer": providerOrigin, "authorization_endpoint": providerOrigin + "/protocol/openid-connect/auth", "token_endpoint": providerOrigin + "/protocol/openid-connect/token", "jwks_uri": providerOrigin + "/certs", "userinfo_endpoint": providerOrigin + "/profile", "id_token_signing_alg_values_supported": []string{"ES256"}}
	case providerOrigin + "/certs":
		body = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.signing.PublicKey, Use: "sig", Algorithm: "ES256"}}}
	case chatID:
		body = map[string]any{
			"client_id": f.metadata, "redirect_uris": []string{chatRedirect},
			"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_methods_supported": []string{"none", "private_key_jwt"},
			"response_types": []string{"code"}, "grant_types": []string{"authorization_code", "refresh_token"},
		}
	case providerOrigin + "/protocol/openid-connect/token":
		user, secret, ok := r.BasicAuth()
		if !ok || user != "relay" || secret != "fixture-secret" || r.FormValue("code") != "provider-code" || r.FormValue("redirect_uri") != publicMCPOrigin+"/.auth/oidc/callback" || oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != f.challenge {
			f.t.Fatal("invalid OIDC exchange")
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: f.signing}, nil)
		if err != nil {
			f.t.Fatal(err)
		}
		claims := map[string]any{"iss": providerOrigin, "aud": f.config.ClientID, "exp": time.Now().Add(time.Minute).Unix(), "sub": "fixture", "nonce": f.nonce}
		if f.wrongNonce {
			claims["nonce"] = "wrong"
		}
		if f.direct {
			claims["email"], claims["email_verified"] = f.owner, f.verified
		}
		data, _ := json.Marshal(claims)
		signed, err := signer.Sign(data)
		if err != nil {
			f.t.Fatal(err)
		}
		id, err := signed.CompactSerialize()
		if err != nil {
			f.t.Fatal(err)
		}
		body = map[string]any{"id_token": id, "access_token": "provider-token", "token_type": "Bearer", "expires_in": 3600}
	case providerOrigin + "/profile":
		if r.Header.Get("Authorization") != "Bearer provider-token" {
			f.t.Fatal("missing OIDC token")
		}
		subject := "fixture"
		if f.wrongSubject {
			subject = "someone-else"
		}
		body = map[string]any{"sub": subject, "email": f.owner, "email_verified": f.verified}
	default:
		f.t.Fatalf("unexpected upstream URL %s", r.URL)
	}
	raw, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
	return w.Result(), nil
}

func (f *oauthFixture) do(h http.Handler, r *http.Request, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		f.t.Fatalf("%s %s: got %d want %d: %s", r.Method, r.URL.Path, w.Code, status, w.Body)
	}
	return w
}

func oauthRequest(method, path string) *http.Request {
	r := httptest.NewRequest(method, publicMCPOrigin+path, nil)
	if method == "POST" {
		r.Header.Set("Origin", publicMCPOrigin)
	}
	return r
}

func authParams(verifier string) url.Values {
	return url.Values{"client_id": {chatID}, "response_type": {"code"}, "redirect_uri": {chatRedirect}, "state": {"client-state"},
		"code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "resource": {publicMCPOrigin + "/mcp"}}
}

func (f *oauthFixture) authorize(h http.Handler, verifier string, status int) string {
	path := "/.idp/auth?" + authParams(verifier).Encode()
	if !strings.Contains(f.do(h, oauthRequest("GET", path), 200).Body.String(), "mailboxes") {
		f.t.Fatal("missing consent")
	}
	res := f.do(h, oauthRequest("POST", path), 303).Result()
	location, err := res.Location()
	if err != nil || location.Scheme+"://"+location.Host+location.Path != providerOrigin+"/protocol/openid-connect/auth" || location.Query().Get("code_challenge_method") != "S256" || location.Query().Get("state") == "" {
		f.t.Fatal("invalid OIDC redirect")
	}
	f.nonce = location.Query().Get("nonce")
	if f.nonce == "" {
		f.t.Fatal("missing nonce")
	}
	f.challenge = location.Query().Get("code_challenge")
	cookie := res.Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		f.t.Fatal("insecure login cookie")
	}
	callback := "/.auth/oidc/callback?code=provider-code&state=" + location.Query().Get("state")
	f.do(h, oauthRequest("GET", callback), 400)
	r := oauthRequest("GET", callback)
	r.AddCookie(cookie)
	response := f.do(h, r, status)
	f.do(h, r, 400)
	if status != 302 {
		return ""
	}
	redirect, err := response.Result().Location()
	if err != nil || redirect.Scheme+"://"+redirect.Host+redirect.Path != chatRedirect || redirect.Query().Get("state") != "client-state" || redirect.Query().Get("code") == "" {
		f.t.Fatal("invalid ChatGPT callback")
	}
	return redirect.Query().Get("code")
}

func (f *oauthFixture) exchange(h http.Handler, q url.Values, status int) (string, string) {
	r := httptest.NewRequest("POST", "/.idp/token", strings.NewReader(q.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := f.do(h, r, status)
	if w.Header().Get("Cache-Control") != "no-store" {
		f.t.Fatal("cacheable token response")
	}
	if status != 200 {
		return "", ""
	}
	var result struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Access == "" || result.Refresh == "" {
		f.t.Fatal("missing tokens")
	}
	return result.Access, result.Refresh
}

func codeParams(code, verifier string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {chatID}, "code": {code}, "redirect_uri": {chatRedirect}, "resource": {publicMCPOrigin + "/mcp"}, "code_verifier": {verifier}}
}

func (f *oauthFixture) login(h http.Handler) string {
	verifier := oauth2.GenerateVerifier()
	access, _ := f.exchange(h, codeParams(f.authorize(h, verifier, 302), verifier), 200)
	return access
}

func TestNativeMCPOAuthAndEvents(t *testing.T) {
	g := NewWithT(t)
	store := db(t)
	f := newOAuthFixture(t)
	a, account, user := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}, imap.CapMove: {}})
	receiver := &receiver{initial: bytes.Repeat([]byte{1}, 32)}
	hook := httptest.NewTLSServer(receiver)
	defer hook.Close()
	roots := x509.NewCertPool()
	roots.AddCert(hook.Certificate())
	policy, err := webhook.ParsePolicy("127.0.0.1/32")
	g.Expect(err).NotTo(HaveOccurred())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := &events.Service{Store: store, Accounts: []mail.Account{account}, IMAP: a, Idle: a, MaxWatchers: 2,
		Client: webhook.New(policy, time.Second, &tls.Config{RootCAs: roots}), Log: log}
	svc := &app.Service{Accounts: e.Accounts, Mailbox: a, Store: store, Events: true}
	mux := http.NewServeMux()
	server := f.config.New(publicMCPOrigin, store.DB)
	store.OAuthGrant = server.Active
	server.Mount(mux)
	mux.Handle("/mcp", transport.HTTPWithAuthenticator(transport.Server(svc), e, mcpauth.Native{
		Direct: store.Active, Verify: server.Verify, MetadataURL: server.ResourceMetadataURL()}, log))
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"} {
		g.Expect(f.do(mux, oauthRequest("GET", path), 200).Body.String()).To(ContainSubstring(publicMCPOrigin))
	}
	reject := func(token string) {
		r := httptest.NewRequest("POST", "/mcp", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := f.do(mux, r, 401)
		g.Expect(w.Header().Get("WWW-Authenticate")).To(ContainSubstring(publicMCPOrigin + "/.well-known/oauth-protected-resource/mcp"))
	}
	reject("")
	reject("invalid")
	verifier := oauth2.GenerateVerifier()
	q := authParams(verifier)
	q.Set("resource", "https://wrong.example/mcp")
	f.do(mux, oauthRequest("POST", "/.idp/auth?"+q.Encode()), 400)
	r := oauthRequest("POST", "/.idp/auth?"+authParams(verifier).Encode())
	r.Header.Set("Origin", "https://wrong.example")
	f.do(mux, r, 403)
	f.metadata = "wrong"
	f.do(mux, oauthRequest("POST", "/.idp/auth?"+authParams(verifier).Encode()), 400)
	f.metadata = chatID
	f.owner = "other@example.com"
	f.authorize(mux, verifier, 403)
	f.owner = email
	f.verified = false
	f.authorize(mux, verifier, 403)
	f.verified = true
	f.wrongNonce = true
	f.authorize(mux, verifier, 403)
	f.wrongNonce = false
	f.wrongSubject = true
	f.authorize(mux, verifier, 403)
	f.wrongSubject = false
	f.direct = true
	code := f.authorize(mux, verifier, 302)
	bad := codeParams(code, oauth2.GenerateVerifier())
	f.exchange(mux, bad, 400)
	access, refresh := f.exchange(mux, codeParams(code, verifier), 200)
	f.exchange(mux, codeParams(code, verifier), 400)
	reject(refresh)
	identity, err := server.Verify(t.Context(), access)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(mcpauth.IsOAuthGrant(identity)).To(BeTrue())
	rpc := func(token, method string, params map[string]any) map[string]json.RawMessage {
		params["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}}
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req := httptest.NewRequest("POST", "/mcp", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", method)
		if method == "tools/call" {
			req.Header.Set("Mcp-Name", params["name"].(string))
		}
		var reply map[string]json.RawMessage
		g.Expect(json.Unmarshal(f.do(mux, req, 200).Body.Bytes(), &reply)).To(Succeed())
		return reply
	}
	g.Expect(string(rpc(bearer, "server/discover", map[string]any{})["result"])).To(ContainSubstring("tools"))
	g.Expect(string(rpc(access, "server/discover", map[string]any{})["result"])).To(ContainSubstring(`"events":{}`))
	g.Expect(string(rpc(access, "events/list", map[string]any{})["result"])).To(ContainSubstring("email.received"))
	g.Expect(string(rpc(access, "tools/call", map[string]any{"name": "list_accounts", "arguments": map[string]any{}})["result"])).To(ContainSubstring(account.Address))
	inbound(t, user, "INBOX", "old", "old mail")
	result := rpc(access, "events/subscribe", map[string]any{"name": events.Name, "arguments": map[string]any{}, "delivery": map[string]string{"mode": "webhook", "url": hook.URL + "/hook", "secret": "whsec_" + base64.StdEncoding.EncodeToString(receiver.initial)}})
	g.Expect(result["error"]).To(BeNil(), string(result["error"]))
	insert := func(id string) {
		inbound(t, user, "INBOX", id, "new mail")
		w, leased, err := store.Lease(t.Context(), postgres.Target{Account: account.ID, Folder: "INBOX"}, "oauth-test", time.Minute)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(leased).To(BeTrue())
		g.Expect(e.Reconcile(t.Context(), w, account)).To(Succeed())
		store.Release(t.Context(), w)
	}
	refreshParams := url.Values{"client_id": {chatID}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {publicMCPOrigin + "/mcp"}}
	next, rotated := f.exchange(mux, refreshParams, 200)
	reject(access)
	nextID, err := server.Verify(t.Context(), next)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(nextID).To(Equal(identity))
	insert("fresh")
	worked, err := e.Deliver(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(worked).To(BeTrue())
	_, deliveries := receiver.snapshot()
	g.Expect(deliveries).To(HaveLen(1))
	insert("revoked")
	revoke := httptest.NewRequest("POST", "/.idp/revoke", strings.NewReader(url.Values{"client_id": {chatID}, "token": {rotated}}.Encode()))
	revoke.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	f.do(mux, revoke, 200)
	reject(next)
	worked, err = e.Deliver(t.Context())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(worked).To(BeTrue())
	_, deliveries = receiver.snapshot()
	g.Expect(deliveries).To(HaveLen(1))
	// A refresh-token replay invalidates the new current access token, as
	// well as subsequent refreshes, without relying on an external gateway.
	newVerifier := oauth2.GenerateVerifier()
	_, first := f.exchange(mux, codeParams(f.authorize(mux, newVerifier, 302), newVerifier), 200)
	replay := url.Values{"client_id": {chatID}, "grant_type": {"refresh_token"}, "refresh_token": {first}}
	latest, second := f.exchange(mux, replay, 200)
	f.exchange(mux, replay, 400)
	reject(latest)
	replay.Set("refresh_token", second)
	f.exchange(mux, replay, 400)
	// Invalid and duplicate parameters never reach the provider or token store.
	for _, path := range []string{"/.idp/token", "/.idp/revoke"} {
		f.do(mux, httptest.NewRequest("POST", path, strings.NewReader("token=invalid")), 400)
		req := httptest.NewRequest("POST", path, strings.NewReader("client_id=duplicate&client_id=duplicate"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		f.do(mux, req, 400)
		req = httptest.NewRequest("POST", path, strings.NewReader("client_id=invalid"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		f.do(mux, req, 400)
	}
	f.exchange(mux, url.Values{"client_id": {chatID}, "grant_type": {"password"}}, 400)
	f.exchange(mux, url.Values{"client_id": {chatID}, "grant_type": {"refresh_token"}, "refresh_token": {"invalid"}}, 400)
	g.Expect(store.DB.Migrator().RenameTable("mail_mcp_oauth_grants", "unavailable_oauth_grants")).To(Succeed())
	_, err = server.Verify(t.Context(), next)
	g.Expect(err).To(HaveOccurred())
	active, err := server.Active(t.Context(), store.DB, identity)
	g.Expect(active).To(BeFalse())
	g.Expect(err).To(HaveOccurred())
	f.exchange(mux, refreshParams, 503)
	req := httptest.NewRequest("POST", "/.idp/revoke", strings.NewReader(url.Values{"client_id": {chatID}, "token": {rotated}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	f.do(mux, req, 503)
	f.do(mux, oauthRequest("POST", "/.idp/auth?"+authParams(verifier).Encode()), 503)
}
