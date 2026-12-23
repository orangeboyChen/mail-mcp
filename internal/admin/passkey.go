package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
)

const (
	flowDuration    = 5 * time.Minute
	sessionDuration = 8 * time.Hour
)

var (
	errInvalidFlow = errors.New("authorization challenge expired or already used")
	errNoSetup     = errors.New("a Passkey is already registered")
	errDenied      = errors.New("admin authorization failed")
	errStorage     = errors.New("admin storage unavailable")
	errFlowLimit   = errors.New("too many pending challenges")
)

type administrator struct{ keys []webauthn.Credential }

func (administrator) WebAuthnID() []byte                           { return []byte("mail-mcp-administrator") }
func (administrator) WebAuthnName() string                         { return "admin" }
func (administrator) WebAuthnDisplayName() string                  { return "Mail MCP administrator" }
func (u administrator) WebAuthnCredentials() []webauthn.Credential { return u.keys }

func hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func SetupToken(ctx context.Context, store *postgres.Store) (string, error) {
	token := rand.Text()
	err := pgx.BeginFunc(ctx, store.Pool, func(tx pgx.Tx) error {
		if err := lockAdmin(ctx, tx); err != nil {
			return err
		}
		ok, err := enrolled(ctx, tx)
		if err != nil {
			return err
		}
		if ok {
			return errNoSetup
		}
		_, err = tx.Exec(ctx, `INSERT INTO mail_mcp_admin_bootstrap(token_hash,expires) VALUES($1,clock_timestamp()+interval '15 minutes')
		 ON CONFLICT (singleton) DO UPDATE SET token_hash=excluded.token_hash,expires=excluded.expires`, hash(token))
		return err
	})
	if errors.Is(err, errNoSetup) {
		return "", err
	}
	if err != nil {
		return "", errStorage
	}
	return token, nil
}

func lockAdmin(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(4227149983)")
	return err
}

func enrolled(ctx context.Context, q postgres.Query) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM mail_mcp_admin_passkeys)").Scan(&ok)
	return ok, err
}

func setupValid(ctx context.Context, q postgres.Query, proof []byte) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM mail_mcp_admin_bootstrap WHERE token_hash=$1 AND expires>clock_timestamp())", proof).Scan(&ok)
	return ok, err
}

func sessionValid(ctx context.Context, q postgres.Query, digest []byte) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM mail_mcp_admin_sessions WHERE token_hash=$1 AND expires>clock_timestamp())", digest).Scan(&ok)
	return ok, err
}

func (s *Server) session(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	return sessionValid(ctx, s.pool, hash(token))
}

func (s *Server) cookieName(kind string) string {
	if s.secure {
		return "__Host-mail-mcp-" + kind
	}
	return "mail-mcp-local-" + kind
}

func (s *Server) cookie(r *http.Request, kind string) string {
	c, err := r.Cookie(s.cookieName(kind))
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Server) setCookie(w http.ResponseWriter, kind, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(kind), Value: value, Path: "/", MaxAge: age, Secure: s.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	signedIn, err := s.session(ctx, s.cookie(r, "session"))
	if err != nil {
		problem(w, 503, "Admin session storage is unavailable.")
		return
	}
	registered, err := enrolled(ctx, s.pool)
	if err != nil {
		problem(w, 503, "Passkey storage is unavailable.")
		return
	}
	jsonReply(w, 200, map[string]bool{"signed_in": signedIn, "registered": registered})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if _, err := s.pool.Exec(r.Context(), "DELETE FROM mail_mcp_admin_sessions WHERE token_hash=$1", hash(s.cookie(r, "session"))); err != nil {
		problem(w, 503, "Admin session storage is unavailable.")
		return
	}
	s.setCookie(w, "session", "", -1)
	w.WriteHeader(204)
}

func readAdministrator(ctx context.Context, q postgres.Query) (administrator, error) {
	rows, err := q.Query(ctx, "SELECT credential FROM mail_mcp_admin_passkeys ORDER BY id")
	if err != nil {
		return administrator{}, err
	}
	keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (webauthn.Credential, error) {
		var raw []byte
		var key webauthn.Credential
		if err := row.Scan(&raw); err != nil {
			return key, err
		}
		err := json.Unmarshal(raw, &key)
		return key, err
	})
	return administrator{keys: keys}, err
}

func (s *Server) saveFlow(ctx context.Context, kind string, data any) (string, error) {
	token := rand.Text()
	raw, err := json.Marshal(data)
	if err != nil {
		return "", errStorage
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAdmin(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM mail_mcp_admin_flows WHERE expires<=clock_timestamp();
		 DELETE FROM mail_mcp_admin_sessions WHERE expires<=clock_timestamp()`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO mail_mcp_admin_flows(token_hash,kind,data,expires)
		 SELECT $1,$2,$3,clock_timestamp()+interval '5 minutes' WHERE (SELECT count(*) FROM mail_mcp_admin_flows)<128`,
			hash(token), kind, raw)
		if err == nil && tag.RowsAffected() == 0 {
			return errFlowLimit
		}
		return err
	})
	if errors.Is(err, errFlowLimit) {
		return "", err
	}
	if err != nil {
		return "", errStorage
	}
	return token, nil
}

func (s *Server) consumeFlow(ctx context.Context, token, kind string, dst any) error {
	var raw []byte
	err := s.pool.QueryRow(ctx, `DELETE FROM mail_mcp_admin_flows WHERE token_hash=$1 AND kind=$2 AND expires>clock_timestamp()
	 RETURNING data`, hash(token), kind).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return errInvalidFlow
	}
	if err != nil || json.Unmarshal(raw, dst) != nil {
		return errStorage
	}
	return nil
}

type passkeyFlow struct {
	Session      *webauthn.SessionData
	Bootstrap    []byte
	AdminSession []byte
}

func passkeyKind(register bool) string {
	if register {
		return "register"
	}
	return "login"
}

func (s *Server) beginPasskey(register bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var input struct {
			SetupToken string `json:"setup_token"`
		}
		if !decode(w, r, &input) {
			return
		}
		u, err := readAdministrator(ctx, s.pool)
		if err != nil {
			problem(w, 503, "Passkey storage is unavailable.")
			return
		}
		var flow passkeyFlow
		var options any
		if register {
			token := s.cookie(r, "session")
			signedIn, err := s.session(ctx, token)
			if err != nil {
				problem(w, 503, "Admin session storage is unavailable.")
				return
			}
			if signedIn {
				flow.AdminSession = hash(token)
			} else {
				proof := hash(input.SetupToken)
				setup, err := setupValid(ctx, s.pool, proof)
				if err != nil {
					problem(w, 503, "Setup token storage is unavailable.")
					return
				}
				if len(u.keys) != 0 || !setup {
					problem(w, 401, "A valid setup token is required.")
					return
				}
				flow.Bootstrap = proof
			}
			exclusions := make([]protocol.CredentialDescriptor, 0, len(u.keys))
			for _, credential := range u.keys {
				exclusions = append(exclusions, credential.Descriptor())
			}
			options, flow.Session, err = s.engine.BeginRegistration(u,
				webauthn.WithExclusions(exclusions), webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
		} else {
			if len(u.keys) == 0 {
				problem(w, 409, "Register the first Passkey before signing in.")
				return
			}
			options, flow.Session, err = s.engine.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
		}
		if err != nil {
			problem(w, 400, "Could not start Passkey verification.")
			return
		}
		token, err := s.saveFlow(ctx, passkeyKind(register), flow)
		if errors.Is(err, errFlowLimit) {
			problem(w, 429, "Too many pending sign-ins. Try again in a few minutes.")
			return
		}
		if err != nil {
			problem(w, 503, "Passkey challenge storage is unavailable.")
			return
		}
		s.setCookie(w, "flow", token, int(flowDuration.Seconds()))
		jsonReply(w, 200, options)
	}
}

func (s *Server) finishPasskey(register bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var flow passkeyFlow
		err := s.consumeFlow(ctx, s.cookie(r, "flow"), passkeyKind(register), &flow)
		s.setCookie(w, "flow", "", -1)
		if errors.Is(err, errInvalidFlow) {
			problem(w, 400, "Start Passkey verification again.")
			return
		}
		if err != nil {
			problem(w, 503, "Passkey challenge storage is unavailable.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		token := rand.Text()
		err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if err := lockAdmin(ctx, tx); err != nil {
				return err
			}
			u, err := readAdministrator(ctx, tx)
			if err != nil {
				return err
			}
			if register {
				if len(flow.Bootstrap) > 0 {
					if len(u.keys) != 0 {
						return errDenied
					}
					ok, err := setupValid(ctx, tx, flow.Bootstrap)
					if err != nil {
						return err
					}
					if !ok {
						return errDenied
					}
				} else {
					ok, err := sessionValid(ctx, tx, flow.AdminSession)
					if err != nil {
						return err
					}
					if !ok || subtle.ConstantTimeCompare(flow.AdminSession, hash(s.cookie(r, "session"))) != 1 {
						return errDenied
					}
				}
			}
			if flow.Session == nil {
				return errDenied
			}
			var key *webauthn.Credential
			if register {
				key, err = s.engine.FinishRegistration(u, *flow.Session, r)
			} else {
				key, err = s.engine.FinishLogin(u, *flow.Session, r)
			}
			if err != nil || key.Authenticator.CloneWarning {
				return errDenied
			}
			encoded, err := json.Marshal(key)
			if err != nil {
				return err
			}
			if register {
				if _, err := tx.Exec(ctx, "INSERT INTO mail_mcp_admin_passkeys(id,credential) VALUES($1,$2)", key.ID, encoded); err != nil {
					return err
				}
				if len(flow.Bootstrap) > 0 {
					if _, err := tx.Exec(ctx, "DELETE FROM mail_mcp_admin_bootstrap"); err != nil {
						return err
					}
				}
			} else {
				if _, err := tx.Exec(ctx, "UPDATE mail_mcp_admin_passkeys SET credential=$2 WHERE id=$1", key.ID, encoded); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, "DELETE FROM mail_mcp_admin_sessions WHERE token_hash=$1", hash(s.cookie(r, "session"))); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, "INSERT INTO mail_mcp_admin_sessions(token_hash,expires) VALUES($1,clock_timestamp()+interval '8 hours')", hash(token))
			return err
		})
		if errors.Is(err, errDenied) {
			problem(w, 401, "Passkey verification failed.")
			return
		}
		if err != nil {
			problem(w, 503, "Could not save Passkey verification.")
			return
		}
		s.setCookie(w, "session", token, int(sessionDuration.Seconds()))
		w.WriteHeader(204)
	}
}
