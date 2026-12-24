package admin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/config"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/testdb"
	"gorm.io/gorm"
)

const testOrigin = "https://admin.mail.example.invalid"

type checkStub struct {
	err     error
	folders []mail.FolderInfo
}

func (s *checkStub) Folders(context.Context, mail.Account) ([]mail.FolderInfo, error) {
	return s.folders, s.err
}

func (s *checkStub) Check(context.Context, mail.Account) error { return s.err }
func (s *checkStub) CheckOAuth(_ context.Context, _ mail.Account, t mail.AccessToken) error {
	if t.Value != "synthetic-access" {
		return errors.New("incorrect synthetic grant")
	}
	return s.err
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func adminFixture(t *testing.T) (*Server, *postgres.Store, *checkStub) {
	t.Helper()
	g := NewWithT(t)
	s, err := postgres.Open(t.Context(), testdb.New(t), 8, nil)
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { _ = s.Close() })
	dir, err := postgres.NewDirectory(s, make([]byte, 32))
	g.Expect(err).NotTo(HaveOccurred())
	vault, err := postgres.NewProviderVault(s, make([]byte, 32))
	g.Expect(err).NotTo(HaveOccurred())
	vault.Managed = true
	m := mailauth.New(vault, time.Second)
	m.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		if r.Form.Get("code_verifier") == "" || r.Form.Get("redirect_uri") != testOrigin+"/admin/oauth/callback" {
			return nil, errors.New("missing OAuth PKCE or callback")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(`{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expires_in":3600}`))}, nil
	})
	check := &checkStub{}
	server, err := New(testOrigin, s, dir, check, m, vault)
	g.Expect(err).NotTo(HaveOccurred())
	return server, s, check
}

type testBrowser struct {
	t       *testing.T
	server  http.Handler
	cookies map[string]*http.Cookie
}

func (browser *testBrowser) send(method, path string, body any, code int) *httptest.ResponseRecorder {
	browser.t.Helper()
	return browser.request(method, testOrigin+path, testOrigin, "application/json", body, code)
}
func (browser *testBrowser) request(method, target, origin, typ string, body any, code int) *httptest.ResponseRecorder {
	browser.t.Helper()
	g := NewWithT(browser.t)
	b, err := json.Marshal(body)
	g.Expect(err).NotTo(HaveOccurred())
	r := httptest.NewRequest(method, target, bytes.NewReader(b))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", typ)
	for _, c := range browser.cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	browser.server.ServeHTTP(w, r)
	g.Expect(w.Code).To(Equal(code), w.Body.String())
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(browser.cookies, c.Name)
		} else {
			browser.cookies[c.Name] = c
		}
	}
	return w
}
func parse[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}
func challenge(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	return parse[struct{ PublicKey struct{ Challenge string } }](t, w).PublicKey.Challenge
}

type device struct {
	key *ecdsa.PrivateKey
	id  []byte
}

func newDevice(t *testing.T) device {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return device{k, []byte(rand.Text())}
}

var b64 = base64.RawURLEncoding

func (d device) body(t *testing.T, registration bool, challenge string, count uint32) map[string]any {
	t.Helper()
	rp := sha256.Sum256([]byte("admin.mail.example.invalid"))
	authenticator := append([]byte{}, rp[:]...)
	flag := byte(0x05)
	typ := "webauthn.get"
	if registration {
		flag |= 0x40
		typ = "webauthn.create"
	}
	authenticator = append(authenticator, flag)
	authenticator = binary.BigEndian.AppendUint32(authenticator, count)
	client, _ := json.Marshal(map[string]any{"type": typ, "origin": testOrigin, "challenge": challenge, "crossOrigin": false})
	res := map[string]any{"clientDataJSON": b64.EncodeToString(client)}
	if registration {
		x, y := d.key.PublicKey.X.FillBytes(make([]byte, 32)), d.key.PublicKey.Y.FillBytes(make([]byte, 32))
		cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
		if err != nil {
			t.Fatal(err)
		}
		authenticator = append(authenticator, make([]byte, 16)...)
		authenticator = binary.BigEndian.AppendUint16(authenticator, uint16(len(d.id)))
		authenticator = append(authenticator, d.id...)
		authenticator = append(authenticator, cose...)
		att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authenticator})
		if err != nil {
			t.Fatal(err)
		}
		res["attestationObject"] = b64.EncodeToString(att)
		res["transports"] = []string{"internal"}
	} else {
		h := sha256.Sum256(client)
		digest := sha256.Sum256(append(append([]byte{}, authenticator...), h[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, d.key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		res["authenticatorData"] = b64.EncodeToString(authenticator)
		res["signature"] = b64.EncodeToString(sig)
		res["userHandle"] = b64.EncodeToString([]byte("mail-mcp-administrator"))
	}
	return map[string]any{"id": b64.EncodeToString(d.id), "rawId": b64.EncodeToString(d.id), "type": "public-key", "response": res, "clientExtensionResults": map[string]any{}}
}

func TestPasskeyEnrollmentAndLoginAcrossReplicas(t *testing.T) {
	g := NewWithT(t)
	s, store, check := adminFixture(t)
	second, err := New(testOrigin, store, s.directory, check, s.oauth, s.vault)
	g.Expect(err).NotTo(HaveOccurred())
	b := testBrowser{t, s.Handler(), map[string]*http.Cookie{}}
	b.send("GET", "/admin/api/mailboxes", nil, 401)
	b.send("GET", "/admin/api/session", nil, 200)
	b.send("GET", "/", nil, 307)
	b.request("GET", "https://invalid.example/admin/", testOrigin, "application/json", nil, 403)
	b.request("POST", testOrigin+"/admin/api/logout", "https://other.example.invalid", "application/json", nil, 403)
	b.request("POST", testOrigin+"/admin/api/logout", testOrigin, "text/plain", nil, 415)
	b.send("POST", "/admin/api/passkeys/login/begin", map[string]string{}, 409)
	b.send("POST", "/admin/api/passkeys/register/begin", map[string]string{"setup_token": "wrong"}, 401)
	firstToken, err := SetupToken(t.Context(), store)
	g.Expect(err).NotTo(HaveOccurred())
	token, err := SetupToken(t.Context(), store)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(token).NotTo(Equal(firstToken))
	b.send("POST", "/admin/api/passkeys/register/begin", map[string]string{"setup_token": firstToken}, 401)
	u := newDevice(t)
	urlBegin := "/admin/api/passkeys/register/begin"
	urlFinish := "/admin/api/passkeys/register/finish"
	c := challenge(t, b.send("POST", urlBegin, map[string]string{"setup_token": token}, 200))
	b.server = second.Handler()
	registration := u.body(t, true, c, 0)
	flow := b.cookies[second.cookieName("flow")]
	b.send("POST", urlFinish, registration, 204)
	g.Expect(b.cookies[second.cookieName("session")].Secure).To(BeTrue())
	g.Expect(b.cookies[second.cookieName("session")].HttpOnly).To(BeTrue())
	b.cookies[second.cookieName("flow")] = flow
	b.send("POST", urlFinish, registration, 400)
	_, err = SetupToken(t.Context(), store)
	g.Expect(err).To(MatchError(errNoSetup))
	b.send("GET", "/admin/api/mailboxes", nil, 200)
	backup := newDevice(t)
	c = challenge(t, b.send("POST", urlBegin, map[string]string{}, 200))
	b.send("POST", urlFinish, backup.body(t, true, c, 0), 204)
	b.send("POST", "/admin/api/logout", map[string]any{}, 204)
	b.send("POST", urlBegin, map[string]string{"setup_token": token}, 401)
	b.send("GET", "/admin/api/mailboxes", nil, 401)

	b.server = s.Handler()
	c = challenge(t, b.send("POST", "/admin/api/passkeys/login/begin", map[string]string{}, 200))
	b.server = second.Handler()
	b.send("POST", "/admin/api/passkeys/login/finish", u.body(t, false, c, 1), 204)
	state := parse[map[string]bool](t, b.send("GET", "/admin/api/session", nil, 200))
	g.Expect(state).To(HaveKeyWithValue("signed_in", true))
	b.send("POST", "/admin/api/logout", map[string]any{}, 204)
	c = challenge(t, b.send("POST", "/admin/api/passkeys/login/begin", map[string]string{}, 200))
	b.send("POST", "/admin/api/passkeys/login/finish", newDevice(t).body(t, false, c, 1), 401)
}

func testSession(t *testing.T, s *Server) *testBrowser {
	t.Helper()
	g := NewWithT(t)
	token := rand.Text()
	err := s.db.WithContext(t.Context()).Create(&postgres.AdminSession{TokenHash: hash(token), Expires: time.Now().Add(time.Hour)}).Error
	g.Expect(err).NotTo(HaveOccurred())
	return &testBrowser{t, s.Handler(), map[string]*http.Cookie{s.cookieName("session"): {Name: s.cookieName("session"), Value: token}}}
}

func TestMailboxesCRUDAndManagedOAuth(t *testing.T) {
	g := NewWithT(t)
	s, store, checker := adminFixture(t)
	b := testSession(t, s)
	account := config.AccountInput{ID: "qq", Provider: "qq", Address: "qq@example.invalid", AuthorizationCode: "fixture-private-code",
		Access: map[string]mail.Permissions{"direct": {}}}
	input := mailboxInput{Account: account, Enabled: true}
	b.send("POST", "/admin/api/mailboxes", map[string]string{"invalid": "field"}, 400)
	created := b.send("POST", "/admin/api/mailboxes", input, 201)
	g.Expect(created.Body.String()).NotTo(ContainSubstring(account.AuthorizationCode))
	qq := parse[mailboxView](t, created)
	b.send("POST", "/admin/api/mailboxes", input, 409)
	b.send("GET", "/admin/api/mailboxes", nil, 200)
	updated := account
	updated.User = qq.User
	updated.IMAP = qq.IMAP
	updated.SMTP = qq.SMTP
	updated.SMTPTLS = qq.SMTPTLS
	updated.Drafts = "草稿箱"
	updated.AuthorizationCode = ""
	b.send("PUT", "/admin/api/mailboxes/missing", mailboxInput{Account: updated, Version: qq.Version, Enabled: true}, 404)
	invalid := updated
	invalid.IMAP = "imap.foreign.invalid:993"
	b.send("PUT", "/admin/api/mailboxes/qq", mailboxInput{Account: invalid, Version: qq.Version, Enabled: true}, 400)
	invalid = updated
	invalid.SMTP = "smtp.foreign.invalid:465"
	b.send("PUT", "/admin/api/mailboxes/qq", mailboxInput{Account: invalid, Version: qq.Version, Enabled: true}, 400)
	rev := parse[mailboxView](t, b.send("PUT", "/admin/api/mailboxes/qq", mailboxInput{Account: updated, Version: qq.Version, Enabled: true}, 200))
	g.Expect(rev.Drafts).To(Equal("草稿箱"))
	rec, err := s.directory.Get(t.Context(), store.DB, qq.ID, true)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rec.Account.Password).To(Equal(account.AuthorizationCode))
	b.send("PUT", "/admin/api/mailboxes/qq", mailboxInput{Account: updated, Version: qq.Version, Enabled: true}, 409)
	b.send("POST", "/admin/api/mailboxes/qq/check", map[string]any{}, 204)
	checker.err = mail.ErrUnavailable
	b.send("POST", "/admin/api/mailboxes/qq/check", map[string]any{}, 502)
	checker.err = mail.ErrOAuthRequired
	b.send("POST", "/admin/api/mailboxes/qq/check", map[string]any{}, 409)
	checker.err = nil
	b.send("POST", "/admin/api/mailboxes/qq/authorize", map[string]any{}, 409)
	disabled := parse[mailboxView](t, b.send("PUT", "/admin/api/mailboxes/qq", mailboxInput{Account: updated, Version: rev.Version}, 200))
	g.Expect(disabled.Enabled).To(BeFalse())
	_, err = s.directory.Get(t.Context(), store.DB, qq.ID, true)
	g.Expect(err).To(MatchError(postgres.ErrMailboxMissing))
	b.send("DELETE", "/admin/api/mailboxes/qq", map[string]int64{"version": disabled.Version}, 204)
	b.send("POST", "/admin/api/mailboxes", input, 409)

	oauth := config.AccountInput{ID: "outlook", Provider: "outlook", Address: "mock@example.invalid", OAuth: mail.OAuthClient{ID: "mock-client"},
		Access: map[string]mail.Permissions{"direct": {Send: true}}}
	out := parse[mailboxView](t, b.send("POST", "/admin/api/mailboxes", mailboxInput{Account: oauth, Enabled: true}, 201))
	g.Expect(out.Linked).To(BeFalse())
	target := parse[map[string]string](t, b.send("POST", "/admin/api/mailboxes/outlook/authorize", map[string]any{}, 200))["url"]
	u, err := url.Parse(target)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(u.Host).To(Equal("login.microsoftonline.com"))
	g.Expect(u.Query().Get("code_challenge_method")).To(Equal("S256"))
	g.Expect(u.Query().Get("redirect_uri")).To(Equal(testOrigin + "/admin/oauth/callback"))
	b.send("GET", "/admin/oauth/callback?code=fixture", nil, 400)
	good := fmt.Sprintf("/admin/oauth/callback?state=%s&code=fixture", url.QueryEscape(u.Query().Get("state")))
	reply := b.send("GET", good, nil, 303)
	g.Expect(reply.Header().Get("Location")).To(Equal("/admin/?connected=1&mailbox=outlook"))
	b.send("GET", good, nil, 400)
	list := parse[struct{ Mailboxes []mailboxView }](t, b.send("GET", "/admin/api/mailboxes", nil, 200))
	g.Expect(list.Mailboxes).To(HaveLen(1))
	g.Expect(list.Mailboxes[0].Linked).To(BeTrue())
	b.send("DELETE", "/admin/api/mailboxes/outlook", map[string]int64{"version": out.Version}, 204)
	var tokens int64
	g.Expect(store.DB.WithContext(t.Context()).Table("mail_mcp_provider_tokens").Count(&tokens).Error).To(Succeed())
	g.Expect(tokens).To(BeZero())
}

func TestAdminSettingsAndFlowLimits(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	s, store, check := adminFixture(t)
	for _, bad := range []string{"http://admin.example.invalid", "https://mail@example.invalid", "https://admin.example.invalid/subpath", "https://admin.example.invalid?x=y", "https://admin.example.invalid?", "https://admin.example.invalid#"} {
		_, err := New(bad, store, s.directory, check, s.oauth, s.vault)
		g.Expect(err).To(HaveOccurred())
	}
	_, err := New(testOrigin, nil, s.directory, check, s.oauth, s.vault)
	g.Expect(err).To(HaveOccurred())
	local, err := New("http://localhost:8082", store, s.directory, check, s.oauth, s.vault)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(local.cookieName("session")).To(Equal("mail-mcp-local-session"))
	nonstandard, err := New("https://admin.example.invalid:8443", store, s.directory, check, s.oauth, s.vault)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(nonstandard.origin).To(Equal("https://admin.example.invalid:8443"))
	g.Expect(nonstandard.engine.Config.RPID).To(Equal("admin.example.invalid"))
	var flows []postgres.AdminFlow
	for i := range 128 {
		flows = append(flows, postgres.AdminFlow{TokenHash: []byte{byte(i)}, Kind: "login", Data: json.RawMessage("{}"), Expires: time.Now().Add(time.Minute)})
	}
	err = store.DB.WithContext(ctx).Create(&flows).Error
	g.Expect(err).NotTo(HaveOccurred())
	_, err = s.saveFlow(ctx, "login", map[string]string{})
	g.Expect(err).To(MatchError(errFlowLimit))
	err = store.DB.WithContext(ctx).Session(&gorm.Session{AllowGlobalUpdate: true}).
		Model(&postgres.AdminFlow{}).Update("expires", time.Now().Add(-time.Second)).Error
	g.Expect(err).NotTo(HaveOccurred())
	flow, err := s.saveFlow(ctx, "login", map[string]string{"new": "ok"})
	g.Expect(err).NotTo(HaveOccurred())
	var data map[string]string
	g.Expect(s.consumeFlow(ctx, flow, "register", &data)).To(MatchError(errInvalidFlow))
	g.Expect(s.consumeFlow(ctx, flow, "login", &data)).To(Succeed())
	g.Expect(data).To(HaveKeyWithValue("new", "ok"))
	g.Expect(s.consumeFlow(ctx, flow, "login", &data)).To(MatchError(errInvalidFlow))
}

func TestBootstrapRaceAndExpiredBackupSession(t *testing.T) {
	g := NewWithT(t)
	s, store, _ := adminFixture(t)
	token, err := SetupToken(t.Context(), store)
	g.Expect(err).NotTo(HaveOccurred())
	left := testBrowser{t, s.Handler(), map[string]*http.Cookie{}}
	right := testBrowser{t, s.Handler(), map[string]*http.Cookie{}}
	begin := "/admin/api/passkeys/register/begin"
	finish := "/admin/api/passkeys/register/finish"
	c1 := challenge(t, left.send("POST", begin, map[string]string{"setup_token": token}, 200))
	c2 := challenge(t, right.send("POST", begin, map[string]string{"setup_token": token}, 200))
	d := newDevice(t)
	left.send("POST", finish, d.body(t, true, c1, 0), 204)
	right.send("POST", finish, newDevice(t).body(t, true, c2, 0), 401)
	c3 := challenge(t, left.send("POST", begin, map[string]string{}, 200))
	left.send("POST", "/admin/api/logout", map[string]string{}, 204)
	left.send("POST", finish, newDevice(t).body(t, true, c3, 0), 401)
}

func TestUnavailableAdminStorageFailsClosed(t *testing.T) {
	g := NewWithT(t)
	s, store, _ := adminFixture(t)
	b := testSession(t, s)
	store.Close()
	b.send("GET", "/admin/api/session", nil, 503)
	b.send("GET", "/admin/api/mailboxes", nil, 503)
	b.send("POST", "/admin/api/logout", map[string]any{}, 503)
	b.send("POST", "/admin/api/passkeys/register/begin", map[string]any{}, 503)
	b.send("POST", "/admin/api/passkeys/login/finish", map[string]any{}, 503)
	b.cookies = map[string]*http.Cookie{}
	b.send("GET", "/admin/api/session", nil, 503)
	_, err := SetupToken(t.Context(), store)
	g.Expect(err).To(MatchError(errStorage))
}

func TestRetiredAuthorizationCannotOverwriteUpdatedMailbox(t *testing.T) {
	g := NewWithT(t)
	s, store, _ := adminFixture(t)
	b := testSession(t, s)
	input := config.AccountInput{ID: "gmail", Provider: "gmail", Address: "mock@example.invalid", OAuth: mail.OAuthClient{ID: "first-client", Secret: "fixture"},
		Access: map[string]mail.Permissions{"direct": {}}}
	created := parse[mailboxView](t, b.send("POST", "/admin/api/mailboxes", mailboxInput{Account: input, Enabled: true}, 201))
	begin := func() string {
		target := parse[map[string]string](t, b.send("POST", "/admin/api/mailboxes/gmail/authorize", map[string]any{}, 200))["url"]
		u, err := url.Parse(target)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(u.Host).To(Equal("accounts.google.com"))
		g.Expect(u.Query().Get("access_type")).To(Equal("offline"))
		return u.Query().Get("state")
	}
	proof := begin()
	input.User, input.IMAP, input.SMTP, input.SMTPTLS = created.User, created.IMAP, created.SMTP, created.SMTPTLS
	input.OAuth.ID = "second-client"
	_ = b.send("PUT", "/admin/api/mailboxes/gmail", mailboxInput{Account: input, Enabled: true, Version: created.Version}, 200)
	callback := "/admin/oauth/callback?state=" + url.QueryEscape(proof) + "&code=synthetic"
	result := b.send("GET", callback, nil, 303)
	g.Expect(result.Header().Get("Location")).To(ContainSubstring("authorization_error=1"))
	proof = begin()
	different := testSession(t, s)
	different.send("GET", "/admin/oauth/callback?state="+url.QueryEscape(proof)+"&code=synthetic", nil, 400)
	err := store.DB.WithContext(t.Context()).Migrator().RenameTable("mail_mcp_provider_tokens", "disabled_provider_tokens")
	g.Expect(err).NotTo(HaveOccurred())
	b.send("GET", "/admin/api/mailboxes", nil, 503)
}

func TestAdminRejectsBadChangesAndShowsAssets(t *testing.T) {
	g := NewWithT(t)
	s, store, _ := adminFixture(t)
	b := testSession(t, s)
	b.send("GET", "/admin/invalid", nil, 404)
	w := httptest.NewRecorder()
	s.asset("missing.css", "text/css")(w, httptest.NewRequest("GET", "/admin/styles.css", nil))
	g.Expect(w.Code).To(Equal(503))
	if _, err := assets.Open("assets/index.html"); err == nil {
		b.send("GET", "/admin/", nil, 200)
		b.send("GET", "/admin/app.js", nil, 200)
		b.send("GET", "/admin/styles.css", nil, 200)
	}
	account := config.AccountInput{ID: "fixture", Provider: "generic", Address: "bad-address", AuthorizationCode: "synthetic"}
	b.send("POST", "/admin/api/mailboxes", mailboxInput{Account: account, Enabled: true}, 400)
	account.Address = "valid@example.invalid"
	account.IMAP = "imap.example.invalid:993"
	account.SMTP = "smtp.example.invalid:465"
	account.Access = map[string]mail.Permissions{"direct": {}}
	created := parse[mailboxView](t, b.send("POST", "/admin/api/mailboxes", mailboxInput{Account: account, Enabled: true}, 201))
	account.User = created.User
	account.SMTPTLS = "insecure"
	b.send("PUT", "/admin/api/mailboxes/fixture", mailboxInput{Account: account, Enabled: true, Version: created.Version}, 400)
	b.send("DELETE", "/admin/api/mailboxes/fixture", map[string]any{"version": "bad"}, 400)
	b.send("POST", "/admin/api/mailboxes/missing/check", map[string]any{}, 404)
	b.send("POST", "/admin/api/mailboxes/missing/authorize", map[string]any{}, 404)
	for i := range 31 {
		_, err := s.directory.Create(t.Context(), mail.Account{ID: fmt.Sprint("extra-", i)}, true)
		g.Expect(err).NotTo(HaveOccurred())
	}
	account.ID = "excess"
	account.SMTPTLS = ""
	b.send("POST", "/admin/api/mailboxes", mailboxInput{Account: account, Enabled: true}, 409)
	wrongKey := make([]byte, 32)
	wrongKey[0] = 42
	bad, err := postgres.NewDirectory(store, wrongKey)
	g.Expect(err).NotTo(HaveOccurred())
	_, err = bad.Get(t.Context(), store.DB, created.ID, true)
	g.Expect(err).To(MatchError(postgres.ErrMailboxStorage))
}

func TestGeneratedMailboxIDAndFolderSelection(t *testing.T) {
	g := NewWithT(t)
	s, _, check := adminFixture(t)
	b := testSession(t, s)
	input := mailboxInput{Enabled: true, Account: config.AccountInput{
		Provider: "qq", Address: "mock@example.invalid", AuthorizationCode: "fixture",
		Access: map[string]mail.Permissions{"direct": {}},
	}}
	create := func() mailboxView {
		return parse[mailboxView](t, b.send("POST", "/admin/api/mailboxes", input, 201))
	}
	a := create()
	g.Expect(a.ID).To(MatchRegexp("^mb_[a-z2-7]+$"))
	g.Expect(create().ID).NotTo(Equal(a.ID))
	g.Expect(a.DisplayName).To(Equal(a.Address))
	g.Expect(a.Notifications).To(Equal(&mail.NotificationPolicy{Enabled: true, Folders: []string{"INBOX"}}))
	path := "/admin/api/mailboxes/" + a.ID
	check.folders = []mail.FolderInfo{{Name: "中文"}, {Name: "Inbox"}, {Name: "INBOX"}, {Name: "Parent", Attributes: []string{"\\NOSELECT"}},
		{Name: "Missing", Attributes: []string{"\\NonExistent"}}, {Name: "invalid\n"}}
	list := parse[map[string][]string](t, b.send("GET", path+"/folders", nil, 200))
	g.Expect(list["folders"]).To(Equal([]string{"INBOX", "中文"}))
	check.err = mail.ErrOAuthRequired
	b.send("GET", path+"/folders", nil, 409)
	check.err = mail.ErrUnavailable
	b.send("GET", path+"/folders", nil, 502)
	b.send("GET", "/admin/api/mailboxes/missing/folders", nil, 404)

	next := input.Account
	next.ID, next.User, next.IMAP, next.SMTP, next.SMTPTLS = a.ID, a.User, a.IMAP, a.SMTP, a.SMTPTLS
	next.DisplayName = "  我的邮箱  "
	next.Notifications = &mail.NotificationPolicy{Enabled: true, Folders: []string{"中文", "inbox", "INBOX"}}
	update := func(code int) *httptest.ResponseRecorder {
		return b.send("PUT", path, mailboxInput{Account: next, Version: a.Version, Enabled: true}, code)
	}
	written := parse[mailboxView](t, update(200))
	g.Expect(written.ID).To(Equal(a.ID))
	g.Expect(written.DisplayName).To(Equal("我的邮箱"))
	g.Expect(written.Notifications.Folders).To(Equal([]string{"INBOX", "中文"}))
	next.DisplayName = "bad\nname"
	update(400)
	next.DisplayName = "My mail"
	next.Notifications.Folders = nil
	update(400)
	next.Notifications.Folders = []string{"\n"}
	update(400)
}

func TestConsoleSettingsAndMCPToken(t *testing.T) {
	g := NewWithT(t)
	s, store, _ := adminFixture(t)
	ctx := t.Context()
	session := testSession(t, s)
	const path = "/admin/api/settings"
	visitor := &testBrowser{t, s.Handler(), map[string]*http.Cookie{}}
	visitor.send("GET", path, nil, 401)
	visitor.send("POST", path+"/token", map[string]any{}, 401)
	first := parse[settingsView](t, session.send("GET", path, nil, 200))
	g.Expect(first.Settings.Events).To(BeTrue())
	g.Expect(first.TokenConfigured).To(BeFalse())
	session.send("PUT", path, map[string]any{"unknown": true}, 400)
	bad := first.SettingsRevision
	bad.Settings.Watchers = 0
	session.send("PUT", path, bad, 400)
	next := first.SettingsRevision
	next.Settings.Events = false
	next.Settings.Metrics = true
	next.Settings.Watchers = 15
	saved := parse[postgres.SettingsRevision](t, session.send("PUT", path, next, 200))
	g.Expect(saved.Version).To(Equal(first.Version + 1))
	g.Expect(saved.Settings).To(Equal(next.Settings))
	session.send("PUT", path, next, 409)
	enabled, err := store.EventsEnabled(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(enabled).To(BeFalse())

	active := func(token string) bool {
		ok, err := store.Active(ctx, mcpauth.Identity{Principal: mcpauth.DirectPrincipal, Grant: mcpauth.DirectGrant(token)})
		g.Expect(err).NotTo(HaveOccurred())
		return ok
	}
	token := parse[map[string]string](t, session.send("POST", path+"/token", map[string]any{}, 200))["token"]
	g.Expect(token).To(HaveLen(43))
	g.Expect(active(token)).To(BeTrue())
	view := session.send("GET", path, nil, 200)
	g.Expect(view.Body.String()).NotTo(ContainSubstring(token))
	g.Expect(parse[settingsView](t, view).TokenConfigured).To(BeTrue())

	rotated := parse[map[string]string](t, session.send("POST", path+"/token", map[string]any{}, 200))["token"]
	g.Expect(rotated).NotTo(Equal(token))
	g.Expect(active(token)).To(BeFalse())
	g.Expect(active(rotated)).To(BeTrue())
	session.send("DELETE", path+"/token", map[string]any{}, 204)
	g.Expect(active(rotated)).To(BeFalse())
}

func TestConsoleSettingsAndMCPTokenFailClosedWhenStorageUnavailable(t *testing.T) {
	g := NewWithT(t)
	s, store, _ := adminFixture(t)
	ctx := t.Context()
	browser := testSession(t, s)
	const path = "/admin/api/settings"
	settings := parse[settingsView](t, browser.send("GET", path, nil, 200))
	token := parse[map[string]string](t, browser.send("POST", path+"/token", map[string]any{}, 200))["token"]

	g.Expect(store.DB.WithContext(ctx).Migrator().RenameTable("mail_mcp_access_token", "unavailable_access_token")).To(Succeed())
	browser.send("GET", path, nil, 503)
	browser.send("POST", path+"/token", map[string]any{}, 503)
	browser.send("DELETE", path+"/token", map[string]any{}, 503)
	request := httptest.NewRequest("POST", "/mcp", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	mcpauth.Auth(store.Active).Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("MCP allowed access without the token store")
	})).ServeHTTP(response, request)
	g.Expect(response.Code).To(Equal(503))
	g.Expect(response.Body.String()).NotTo(ContainSubstring(token))

	g.Expect(store.DB.WithContext(ctx).Migrator().RenameTable("mail_mcp_settings", "unavailable_settings")).To(Succeed())
	browser.send("GET", path, nil, 503)
	browser.send("PUT", path, settings.SettingsRevision, 503)
}
