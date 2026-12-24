// Package mcpoauth authenticates clients of the Mail MCP's private mailbox tools.
package mcpoauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"golang.org/x/oauth2"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	metadataPath = "/.well-known/oauth-protected-resource"
	authPath     = "/.idp/auth"
	tokenPath    = "/.idp/token"
	callbackPath = "/.auth/oidc/callback"
)

type Config struct {
	Issuer, ClientID, ClientSecret, Email string
	Transport                             http.RoundTripper
}

func (c Config) Enabled() bool {
	return c.Issuer != "" || c.ClientID != "" || c.ClientSecret != "" || c.Email != ""
}

func (c Config) Validate(origin string) error {
	if !c.Enabled() {
		return nil
	}
	email, err := mail.ParseAddress(c.Email)
	if err != nil || email.Address != c.Email || c.ClientID == "" || c.ClientSecret == "" {
		return errors.New("set OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET and one exact OAUTH_ALLOWED_EMAIL")
	}
	for _, raw := range []string{c.Issuer, origin} {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") ||
			(raw == origin && u.EscapedPath() != "" && u.EscapedPath() != "/") {
			return errors.New("MCP requires an HTTPS OAUTH_ISSUER and an HTTPS origin in MCP_PUBLIC_ORIGIN or MAIL_MCP_ADMIN_ORIGIN")
		}
	}
	return nil
}

type server struct {
	origin, issuer, email, binding string
	upstream                       oauth2.Config
	providers                      providerCache
	client                         *http.Client
	db                             *gorm.DB
}

func (c Config) newServer(origin string, db *gorm.DB) *server {
	origin = strings.TrimSuffix(origin, "/")
	issuer := c.Issuer
	return &server{
		origin: origin, issuer: issuer, email: c.Email, db: db,
		binding: digest(strings.Join([]string{origin, issuer, c.ClientID, c.ClientSecret, c.Email}, "\x00")),
		client: &http.Client{
			Transport: c.Transport, Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		upstream: oauth2.Config{
			ClientID: c.ClientID, ClientSecret: c.ClientSecret, RedirectURL: origin + callbackPath,
			Scopes: []string{"openid", "email"},
		},
	}
}

// New creates the native authorization server for the configured HTTPS origin.
func (c Config) New(origin string, db *gorm.DB) *server {
	return c.newServer(origin, db)
}

func (s *server) ResourceMetadataURL() string {
	return s.origin + metadataPath + "/mcp"
}

func (s *server) Mount(mux *http.ServeMux) {
	resource := auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource: s.origin + "/mcp", AuthorizationServers: []string{s.origin}, BearerMethodsSupported: []string{"header"},
	})
	mux.Handle(metadataPath, resource)
	mux.Handle(metadataPath+"/mcp", resource)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.discovery)
	mux.Handle("GET "+authPath, private(s.authorize))
	mux.Handle("POST "+authPath, private(s.authorize))
	mux.Handle("GET "+callbackPath, private(s.callback))
	mux.Handle("POST "+tokenPath, private(s.token))
	mux.Handle("POST /.idp/revoke", private(s.revoke))
}

func private(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		next(w, r)
	}
}

func (s *server) discovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                 s.origin,
		"authorization_endpoint": s.origin + authPath,
		"token_endpoint":         s.origin + tokenPath,
		"revocation_endpoint":    s.origin + "/.idp/revoke",
		"revocation_endpoint_auth_methods_supported": []string{"none"},
		"client_id_metadata_document_supported":      true,
		"response_types_supported":                   []string{"code"},
		"grant_types_supported":                      []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":      []string{"none"},
		"code_challenge_methods_supported":           []string{"S256"},
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (s *server) validParams(q url.Values) bool {
	for _, values := range q {
		if len(values) != 1 {
			return false
		}
	}
	return (!q.Has("resource") || q.Get("resource") == s.origin+"/mcp") && q.Get("scope") == ""
}

func eq(column string, value any) clause.Eq {
	return clause.Eq{Column: clause.Column{Name: column}, Value: value}
}

func after(column string, value time.Time) clause.Gt {
	return clause.Gt{Column: clause.Column{Name: column}, Value: value}
}

func (s *server) identity(hash string) mcpauth.Identity {
	return mcpauth.Identity{Principal: "oauth:" + s.binding, Grant: "oauth:" + hash}
}

// Verify checks the access token and its authorization-code family.
func (s *server) Verify(ctx context.Context, token string) (mcpauth.Identity, error) {
	var grant Grant
	result := s.db.WithContext(ctx).Select("access_until", "hash").
		Where(eq("kind", "active"), eq("binding", s.binding), eq("access_hash", digest(token)),
			after("expires_at", time.Now()), after("access_until", time.Now())).Take(&grant)
	if errors.Is(result.Error, gorm.ErrRecordNotFound) {
		return mcpauth.Identity{}, nil
	}
	if result.Error != nil {
		return mcpauth.Identity{}, errors.New("token store unavailable")
	}
	return s.identity(grant.Hash), nil
}

// Active checks the grant family in the same PostgreSQL transaction as a
// subscription or event delivery. An access token may rotate without ending it.
func (s *server) Active(ctx context.Context, tx *gorm.DB, id mcpauth.Identity) (bool, error) {
	hash, ok := strings.CutPrefix(id.Grant, "oauth:")
	if !ok || id != s.identity(hash) || hash == "" {
		return false, nil
	}
	var row Grant
	err := tx.WithContext(ctx).Select("hash").Where(eq("kind", "active"), eq("binding", s.binding), eq("hash", hash),
		after("expires_at", time.Now())).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	return err == nil, err
}
