package mailauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"golang.org/x/oauth2"
)

var (
	ErrInvalidToken = errors.New("invalid mailbox OAuth token")
	errUnavailable  = errors.New("mailbox OAuth service unavailable")
)

const RedirectURL = "http://localhost:53682/oauth/callback"

type Vault interface {
	Update(context.Context, string, string, func([]byte) ([]byte, error)) error
}

type Manager struct {
	Vault  Vault
	Client *http.Client
}

func New(vault Vault, timeout time.Duration) *Manager {
	return &Manager{Vault: vault, Client: &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func Settings(a mail.Account) (oauth2.Config, error) {
	cfg := oauth2.Config{ClientID: a.OAuth.ID, ClientSecret: a.OAuth.Secret, RedirectURL: RedirectURL}
	if a.OAuth.ID == "" {
		return cfg, mail.ErrOAuthRequired
	}
	switch a.Provider {
	case mail.ProviderGmail:
		cfg.Endpoint = oauth2.Endpoint{AuthURL: "https://accounts.google.com/o/oauth2/v2/auth", TokenURL: "https://oauth2.googleapis.com/token", AuthStyle: oauth2.AuthStyleInParams}
		cfg.Scopes = []string{"https://mail.google.com/"}
	case mail.ProviderOutlook:
		cfg.Endpoint = oauth2.Endpoint{
			AuthURL:   "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize",
			TokenURL:  "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
			AuthStyle: oauth2.AuthStyleInParams,
		}
		cfg.Scopes = []string{"offline_access", "https://outlook.office.com/IMAP.AccessAsUser.All"}
		for _, p := range a.Access {
			if p.Send {
				cfg.Scopes = append(cfg.Scopes, "https://outlook.office.com/SMTP.Send")
				break
			}
		}
	default:
		return cfg, mail.ErrOAuthRequired
	}
	return cfg, nil
}

func key(a mail.Account, cfg oauth2.Config) string {
	data, _ := json.Marshal([]any{a.Provider, a.ID, a.Address, a.User, cfg.ClientID, cfg.Scopes})
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func authError(err error) error {
	var response *oauth2.RetrieveError
	if errors.As(err, &response) && (response.ErrorCode == "invalid_grant" || response.ErrorCode == "invalid_client" || response.ErrorCode == "interaction_required") {
		return mail.ErrOAuthRequired
	}
	return errUnavailable
}

func (m *Manager) Token(ctx context.Context, a mail.Account) (mail.AccessToken, error) {
	var result mail.AccessToken
	cfg, err := Settings(a)
	if err != nil {
		return result, err
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, m.Client)
	err = m.Vault.Update(ctx, a.ID, key(a, cfg), func(data []byte) ([]byte, error) {
		var old oauth2.Token
		if len(data) == 0 {
			return nil, mail.ErrOAuthRequired
		}
		if json.Unmarshal(data, &old) != nil || old.RefreshToken == "" {
			return nil, ErrInvalidToken
		}
		// Refresh before expiry to allow the TLS handshake and IMAP auth.
		if !old.Expiry.After(time.Now().Add(45 * time.Second)) {
			refresh := old
			refresh.AccessToken = ""
			current, err := cfg.TokenSource(ctx, &refresh).Token()
			if err != nil {
				return nil, authError(err)
			}
			if !valid(current) {
				return nil, ErrInvalidToken
			}
			result = mail.AccessToken{Value: current.AccessToken, Expiry: current.Expiry}
			return json.Marshal(current)
		}
		if !valid(&old) {
			return nil, ErrInvalidToken
		}
		result = mail.AccessToken{Value: old.AccessToken, Expiry: old.Expiry}
		return nil, nil
	})
	return result, err
}

func valid(t *oauth2.Token) bool {
	return t.AccessToken != "" && t.RefreshToken != "" && t.Expiry.After(time.Now()) && t.Type() == "Bearer"
}

// Exchange persists the initial grant only after the configured mailbox
// authenticates successfully with it.
func (m *Manager) Exchange(ctx context.Context, a mail.Account, code, verifier string, check func(context.Context, mail.AccessToken) error) error {
	return m.ExchangeAt(ctx, a, code, verifier, RedirectURL, check)
}

func (m *Manager) ExchangeAt(ctx context.Context, a mail.Account, code, verifier, redirect string, check func(context.Context, mail.AccessToken) error) error {
	cfg, err := Settings(a)
	if err != nil {
		return err
	}
	cfg.RedirectURL = redirect
	ctx = context.WithValue(ctx, oauth2.HTTPClient, m.Client)
	t, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return authError(err)
	}
	if !valid(t) {
		return ErrInvalidToken
	}
	if err = check(ctx, mail.AccessToken{Value: t.AccessToken, Expiry: t.Expiry}); err != nil {
		return err
	}
	return m.Vault.Update(ctx, a.ID, key(a, cfg), func([]byte) ([]byte, error) { return json.Marshal(t) })
}

func GrantKey(a mail.Account) (string, error) {
	cfg, err := Settings(a)
	if err != nil {
		return "", err
	}
	return key(a, cfg), nil
}
