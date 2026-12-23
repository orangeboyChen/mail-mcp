package mailauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"golang.org/x/oauth2"
)

type memoryVault struct {
	data map[string][]byte
}

func (v *memoryVault) Update(_ context.Context, _ string, id string, apply func([]byte) ([]byte, error)) error {
	next, err := apply(v.data[id])
	if err == nil && next != nil {
		v.data[id] = next
	}
	return err
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func tokenResponse(code int, raw string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(raw)), Header: http.Header{"Content-Type": {"application/json"}}}
}

func gmail() mail.Account {
	return mail.Account{ID: "gmail", Provider: mail.ProviderGmail, Address: "google@example.invalid", User: "google@example.invalid", OAuth: mail.OAuthClient{ID: "synthetic-google", Secret: "synthetic-secret"}}
}

func TestProviderSettingsAndSASL(t *testing.T) {
	g := NewWithT(t)
	a := gmail()
	cfg, err := Settings(a)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(cfg.Endpoint.TokenURL).To(Equal("https://oauth2.googleapis.com/token"))
	g.Expect(cfg.Scopes).To(Equal([]string{"https://mail.google.com/"}))
	a.Provider = mail.ProviderOutlook
	a.Access = map[string]mail.Permissions{"reader": {}}
	cfg, err = Settings(a)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(cfg.Scopes).NotTo(ContainElement("https://outlook.office.com/SMTP.Send"))
	a.Access["sender"] = mail.Permissions{Send: true}
	cfg, err = Settings(a)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(cfg.Endpoint.TokenURL).To(ContainSubstring("/consumers/"))
	g.Expect(cfg.Scopes).To(ContainElement("https://outlook.office.com/SMTP.Send"))
	g.Expect(cfg.Scopes).To(ContainElement("offline_access"))
	a.Provider = mail.ProviderQQ
	_, err = Settings(a)
	g.Expect(err).To(MatchError(mail.ErrOAuthRequired))
	a.OAuth.ID = ""
	_, err = Settings(a)
	g.Expect(err).To(MatchError(mail.ErrOAuthRequired))

	s := SASL{User: "name@example.invalid", Token: "token"}
	method, data, err := s.Start()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(method).To(Equal("XOAUTH2"))
	g.Expect(string(data)).To(Equal("user=name@example.invalid\x01auth=Bearer token\x01\x01"))
	reply, err := s.Next([]byte("error details"))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(reply).To(HaveLen(0))
	_, err = s.Next(nil)
	g.Expect(err).To(MatchError(ErrInvalidToken))
	s.Token = "injected\x01control"
	_, _, err = s.Start()
	g.Expect(err).To(MatchError(ErrInvalidToken))
}

func TestOAuthExchangeRefreshAndRevocation(t *testing.T) {
	g := NewWithT(t)
	v := &memoryVault{map[string][]byte{}}
	m := New(v, time.Second)
	ctx := t.Context()
	a := gmail()
	cfg, _ := Settings(a)
	binding := key(a, cfg)
	g.Expect(m.Client.CheckRedirect(nil, nil)).To(MatchError(http.ErrUseLastResponse))
	_, err := m.Token(ctx, a)
	g.Expect(err).To(MatchError(mail.ErrOAuthRequired))
	m.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		g.Expect(r.URL.String()).To(Equal(cfg.Endpoint.TokenURL))
		g.Expect(r.ParseForm()).To(Succeed())
		g.Expect(r.Form.Get("grant_type")).To(Equal("authorization_code"))
		g.Expect(r.Form.Get("client_id")).To(Equal(a.OAuth.ID))
		g.Expect(r.Form.Get("client_secret")).To(Equal(a.OAuth.Secret))
		g.Expect(r.Form.Get("code_verifier")).To(Equal("verifier"))
		g.Expect(r.Form.Get("code")).To(Equal("code"))
		return tokenResponse(200, `{"access_token":"initial","refresh_token":"rotatable","token_type":"Bearer","expires_in":3600}`), nil
	})
	g.Expect(m.Exchange(ctx, a, "code", "verifier", func(context.Context, mail.AccessToken) error {
		return mail.ErrUnavailable
	})).To(MatchError(mail.ErrUnavailable))
	g.Expect(v.data).To(BeEmpty())
	g.Expect(m.Exchange(ctx, a, "code", "verifier", func(_ context.Context, t mail.AccessToken) error {
		g.Expect(t.Value).To(Equal("initial"))
		g.Expect(t.Expiry).To(BeTemporally(">", time.Now()))
		return nil
	})).To(Succeed())
	token, err := m.Token(ctx, a)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(token.Value).To(Equal("initial"))
	expire := func() {
		var state oauth2.Token
		g.Expect(json.Unmarshal(v.data[binding], &state)).To(Succeed())
		state.Expiry = time.Now().Add(-time.Minute)
		v.data[binding], _ = json.Marshal(state)
	}
	expire()
	m.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		g.Expect(r.ParseForm()).To(Succeed())
		g.Expect(r.Form.Get("grant_type")).To(Equal("refresh_token"))
		g.Expect(r.Form.Get("refresh_token")).To(Equal("rotatable"))
		return tokenResponse(200, `{"access_token":"refreshed","refresh_token":"replacement","expires_in":3600}`), nil
	})
	token, err = m.Token(ctx, a)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(token.Value).To(Equal("refreshed"))
	g.Expect(string(v.data[binding])).To(ContainSubstring("replacement"))
	expire()
	m.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		g.Expect(r.ParseForm()).To(Succeed())
		g.Expect(r.Form.Get("refresh_token")).To(Equal("replacement"))
		return tokenResponse(400, `{"error":"invalid_grant","error_description":"private diagnostic"}`), nil
	})
	_, err = m.Token(ctx, a)
	g.Expect(err).To(MatchError(mail.ErrOAuthRequired))
	g.Expect(err.Error()).NotTo(ContainSubstring("private diagnostic"))
	m.Client.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		return tokenResponse(503, `{"error":"temporarily_unavailable"}`), nil
	})
	_, err = m.Token(ctx, a)
	g.Expect(err).To(MatchError(errUnavailable))
	g.Expect(m.Exchange(ctx, a, "code", "verifier", nil)).To(MatchError(errUnavailable))
	m.Client.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		return tokenResponse(200, `{"access_token":"unusable","refresh_token":"temp","token_type":"MAC","expires_in":3600}`), nil
	})
	_, err = m.Token(ctx, a)
	g.Expect(err).To(MatchError(ErrInvalidToken))
	g.Expect(m.Exchange(ctx, a, "code", "verifier", nil)).To(MatchError(ErrInvalidToken))
	v.data[binding] = []byte("malformed token")
	_, err = m.Token(ctx, a)
	g.Expect(err).To(MatchError(ErrInvalidToken))
	a.Provider = "unsupported"
	_, err = m.Token(ctx, a)
	g.Expect(err).To(MatchError(mail.ErrOAuthRequired))
	g.Expect(m.Exchange(ctx, a, "code", "verifier", nil)).To(MatchError(mail.ErrOAuthRequired))
}

type output chan string

func (out output) Write(b []byte) (int, error) { out <- string(b); return len(b), nil }

type brokenOutput struct{}

func (brokenOutput) Write([]byte) (int, error) { return 0, errors.New("synthetic error") }

func TestLoopbackAuthorizationChecksStateAndPKCE(t *testing.T) {
	for _, provider := range []string{mail.ProviderGmail, mail.ProviderOutlook} {
		t.Run(provider, func(t *testing.T) {
			g := NewWithT(t)
			a := gmail()
			a.Provider = provider
			cfg, _ := Settings(a)
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			g.Expect(err).NotTo(HaveOccurred())
			cfg.RedirectURL = "http://" + l.Addr().String() + "/oauth/callback"
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			prompt := make(output, 1)
			type answer struct {
				code, verifier string
				err            error
			}
			done := make(chan answer, 1)
			go func() {
				code, verifier, err := authorizeCode(ctx, l, cfg, a, prompt)
				done <- answer{code, verifier, err}
			}()
			var printed string
			g.Eventually(prompt).WithTimeout(time.Second).Should(Receive(&printed))
			auth, err := url.Parse(strings.Fields(printed)[len(strings.Fields(printed))-1])
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(auth.Query().Get("code_challenge_method")).To(Equal("S256"))
			g.Expect(auth.Query().Get("login_hint")).To(Equal(a.User))
			client := &http.Client{Timeout: time.Second}
			do := func(path string, method string, code int) {
				r, err := http.NewRequestWithContext(ctx, method, cfg.RedirectURL+path, nil)
				g.Expect(err).NotTo(HaveOccurred())
				resp, err := client.Do(r)
				g.Expect(err).NotTo(HaveOccurred())
				defer resp.Body.Close()
				g.Expect(resp.StatusCode).To(Equal(code))
			}
			do("?state=wrong&code=synthetic", http.MethodGet, 400)
			do("", http.MethodPost, 404)
			state := url.QueryEscape(auth.Query().Get("state"))
			if provider == mail.ProviderGmail {
				g.Expect(auth.Query().Get("access_type")).To(Equal("offline"))
				do("?state="+state+"&code=synthetic", http.MethodGet, 200)
				got := <-done
				g.Expect(got.err).NotTo(HaveOccurred())
				g.Expect(got.code).To(Equal("synthetic"))
				g.Expect(oauth2.S256ChallengeFromVerifier(got.verifier)).To(Equal(auth.Query().Get("code_challenge")))
			} else {
				g.Expect(auth.Query().Get("prompt")).To(Equal("select_account"))
				do("?state="+state+"&error=access_denied", http.MethodGet, 400)
				got := <-done
				g.Expect(got.err).To(MatchError(ContainSubstring("did not grant")))
			}
		})
	}
	g := NewWithT(t)
	a := gmail()
	cfg, _ := Settings(a)
	for _, failOutput := range []bool{true, false} {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		g.Expect(err).NotTo(HaveOccurred())
		ctx, stop := context.WithCancel(t.Context())
		stop()
		var out io.Writer = io.Discard
		if failOutput {
			out = brokenOutput{}
		}
		_, _, err = authorizeCode(ctx, l, cfg, a, out)
		if failOutput {
			g.Expect(err).To(MatchError(ContainSubstring("cannot display")))
		} else {
			g.Expect(err).To(MatchError(context.Canceled))
		}
	}
	m := New(nil, time.Second)
	g.Expect(m.Authorize(t.Context(), mail.Account{}, io.Discard, nil)).To(MatchError(mail.ErrOAuthRequired))
}
