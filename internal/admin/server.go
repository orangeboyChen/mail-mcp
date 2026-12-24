package admin

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"gorm.io/gorm"
)

//go:embed assets/*
var assets embed.FS

type mailboxCheck interface {
	Check(context.Context, mail.Account) error
	Folders(context.Context, mail.Account) ([]mail.FolderInfo, error)
	CheckOAuth(context.Context, mail.Account, mail.AccessToken) error
}

type Server struct {
	store        *postgres.Store
	db           *gorm.DB
	directory    *postgres.Directory
	imap         mailboxCheck
	oauth        *mailauth.Manager
	vault        *postgres.ProviderVault
	engine       *webauthn.WebAuthn
	host, origin string
	secure       bool
}

func New(origin string, store *postgres.Store, directory *postgres.Directory, imap mailboxCheck, oauth *mailauth.Manager, vault *postgres.ProviderVault) (*Server, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(origin, "#") || (u.Path != "" && u.Path != "/") ||
		(u.Scheme != "https" && (u.Scheme != "http" || !strings.EqualFold(u.Hostname(), "localhost"))) {
		return nil, errors.New("the console origin must be HTTPS or HTTP localhost")
	}
	if store == nil || directory == nil || imap == nil || oauth == nil || vault == nil {
		return nil, errors.New("mailbox administration requires configured PostgreSQL and encryption")
	}
	host := strings.ToLower(u.Host)
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		host = strings.TrimSuffix(host, ":"+u.Port())
	}
	origin = u.Scheme + "://" + host
	engine, err := webauthn.New(&webauthn.Config{
		RPID: strings.ToLower(u.Hostname()), RPDisplayName: "Mail MCP", RPOrigins: []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
	})
	if err != nil {
		return nil, errors.New("cannot configure the administration Passkey origin")
	}
	return &Server{store: store, db: store.DB, directory: directory, imap: imap, oauth: oauth, vault: vault, engine: engine,
		host: host, origin: origin, secure: u.Scheme == "https"}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("GET /admin/{$}", s.asset("index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /admin/app.js", s.asset("app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /admin/styles.css", s.asset("styles.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /admin/api/session", s.status)
	mux.HandleFunc("POST /admin/api/passkeys/register/begin", s.beginPasskey(true))
	mux.HandleFunc("POST /admin/api/passkeys/register/finish", s.finishPasskey(true))
	mux.HandleFunc("POST /admin/api/passkeys/login/begin", s.beginPasskey(false))
	mux.HandleFunc("POST /admin/api/passkeys/login/finish", s.finishPasskey(false))
	mux.HandleFunc("POST /admin/api/logout", s.logout)
	mux.HandleFunc("GET /admin/api/settings", s.signedIn(s.settings))
	mux.HandleFunc("PUT /admin/api/settings", s.signedIn(s.saveSettings))
	mux.HandleFunc("POST /admin/api/settings/token", s.signedIn(s.generateToken))
	mux.HandleFunc("DELETE /admin/api/settings/token", s.signedIn(s.revokeToken))
	mux.HandleFunc("GET /admin/api/mailboxes", s.signedIn(s.listMailboxes))
	mux.HandleFunc("POST /admin/api/mailboxes", s.signedIn(s.createMailbox))
	mux.HandleFunc("GET /admin/api/mailboxes/{id}/folders", s.signedIn(s.listFolders))
	mux.HandleFunc("PUT /admin/api/mailboxes/{id}", s.signedIn(s.updateMailbox))
	mux.HandleFunc("DELETE /admin/api/mailboxes/{id}", s.signedIn(s.deleteMailbox))
	mux.HandleFunc("POST /admin/api/mailboxes/{id}/check", s.signedIn(s.checkMailbox))
	mux.HandleFunc("POST /admin/api/mailboxes/{id}/authorize", s.signedIn(s.beginOAuth))
	mux.HandleFunc("GET /admin/oauth/callback", s.signedIn(s.finishOAuth))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !strings.EqualFold(r.Host, s.host) {
			problem(w, 403, "Admin hostname is invalid.")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != s.origin {
				problem(w, 403, "Admin request origin is invalid.")
				return
			}
			media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if media != "application/json" {
				problem(w, 415, "Expected a JSON request.")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) asset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		b, err := fs.ReadFile(assets, "assets/"+name)
		if err != nil {
			problem(w, 503, "Build the administration web assets before starting the server.")
			return
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(b)
	}
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		problem(w, 400, "Invalid request parameters.")
		return false
	}
	return true
}

func jsonReply(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

func problem(w http.ResponseWriter, code int, message string) {
	jsonReply(w, code, map[string]string{"error": message})
}

func (s *Server) signedIn(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ok, err := s.session(r.Context(), s.cookie(r, "session"))
		if err != nil {
			problem(w, 503, "Admin session storage is unavailable.")
			return
		}
		if !ok {
			problem(w, 401, "Sign in with your Passkey.")
			return
		}
		next(w, r)
	}
}

func (s *Server) check(ctx context.Context, id string) (postgres.MailboxRecord, error) {
	return s.directory.Get(ctx, s.db, id, false)
}
