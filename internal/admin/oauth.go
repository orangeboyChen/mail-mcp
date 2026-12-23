package admin

import (
	"context"

	"net/http"
	"net/url"

	"crypto/subtle"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
	"golang.org/x/oauth2"
)

type oauthFlow struct {
	Account  string
	Version  int64
	Session  []byte
	Verifier string
}

func (s *Server) beginOAuth(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.check(r.Context(), id)
	if err != nil {
		mailboxError(w, err)
		return
	}
	account := rec.Account
	cfg, err := mailauth.Settings(account)
	if err != nil {
		problem(w, 409, "This mailbox does not use OAuth.")
		return
	}
	cfg.RedirectURL = s.origin + "/admin/oauth/callback"
	proof := oauth2.GenerateVerifier()
	state, err := s.saveFlow(r.Context(), "provider-oauth", oauthFlow{
		Account: id, Version: rec.Version, Session: hash(s.cookie(r, "session")), Verifier: proof,
	})
	if err != nil {
		problem(w, 503, "Could not start mailbox authorization.")
		return
	}
	options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(proof), oauth2.SetAuthURLParam("login_hint", account.User)}
	if account.Provider == mail.ProviderGmail {
		options = append(options, oauth2.AccessTypeOffline, oauth2.ApprovalForce)
	} else {
		options = append(options, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	jsonReply(w, 200, map[string]string{"url": cfg.AuthCodeURL(state, options...)})
}

func (s *Server) finishOAuth(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["state"]) != 1 {
		problem(w, 400, "Invalid mailbox authorization state.")
		return
	}
	ctx := r.Context()
	var flow oauthFlow
	err = s.consumeFlow(ctx, query.Get("state"), "provider-oauth", &flow)
	if err != nil || subtle.ConstantTimeCompare(flow.Session, hash(s.cookie(r, "session"))) != 1 {
		problem(w, 400, "Mailbox authorization expired. Try again from the mailbox page.")
		return
	}
	result := url.Values{"mailbox": {flow.Account}}
	rec, err := s.check(ctx, flow.Account)
	if err == nil && rec.Version == flow.Version && query.Get("error") == "" && len(query["code"]) == 1 && query.Get("code") != "" {
		err = s.oauth.ExchangeAt(ctx, rec.Account, query.Get("code"), flow.Verifier, s.origin+"/admin/oauth/callback",
			func(ctx context.Context, token mail.AccessToken) error {
				return s.imap.CheckOAuth(ctx, rec.Account, token)
			})
		if err == nil {
			result.Set("connected", "1")
			http.Redirect(w, r, "/admin/?"+result.Encode(), http.StatusSeeOther)
			return
		}
	}
	result.Set("authorization_error", "1")
	http.Redirect(w, r, "/admin/?"+result.Encode(), http.StatusSeeOther)
}
