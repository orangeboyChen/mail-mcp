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
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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
	err := store.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := postgres.Lock(tx, "admin"); err != nil {
			return err
		}
		ok, err := enrolled(ctx, tx)
		if err != nil {
			return err
		}
		if ok {
			return errNoSetup
		}
		row := postgres.AdminBootstrap{Singleton: true, TokenHash: hash(token), Expires: time.Now().UTC().Add(15 * time.Minute)}
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "singleton"}},
			DoUpdates: clause.AssignmentColumns([]string{"token_hash", "expires"})}).Create(&row).Error
	})
	if errors.Is(err, errNoSetup) {
		return "", err
	}
	if err != nil {
		return "", errStorage
	}
	return token, nil
}

func enrolled(ctx context.Context, q *gorm.DB) (bool, error) {
	return postgres.Exists(q.WithContext(ctx), &postgres.AdminPasskey{})
}

func setupValid(ctx context.Context, q *gorm.DB, proof []byte) (bool, error) {
	return postgres.Exists(q.WithContext(ctx).Where(postgres.Eq("token_hash", proof)).
		Where(clause.Gt{Column: "expires", Value: postgres.DatabaseNow()}), &postgres.AdminBootstrap{})
}

func sessionValid(ctx context.Context, q *gorm.DB, digest []byte) (bool, error) {
	return postgres.Exists(q.WithContext(ctx).Where(postgres.Eq("token_hash", digest)).
		Where(clause.Gt{Column: "expires", Value: postgres.DatabaseNow()}), &postgres.AdminSession{})
}

func (s *Server) session(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	return sessionValid(ctx, s.db, hash(token))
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
	registered, err := enrolled(ctx, s.db)
	if err != nil {
		problem(w, 503, "Passkey storage is unavailable.")
		return
	}
	jsonReply(w, 200, map[string]bool{"signed_in": signedIn, "registered": registered})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := revokeSession(s.db.WithContext(r.Context()), hash(s.cookie(r, "session"))); err != nil {
		problem(w, 503, "Admin session storage is unavailable.")
		return
	}
	s.setCookie(w, "session", "", -1)
	w.WriteHeader(204)
}

func revokeSession(db *gorm.DB, digest []byte) error {
	return db.Where(postgres.Eq("token_hash", digest)).Delete(&postgres.AdminSession{}).Error
}

func readAdministrator(ctx context.Context, q *gorm.DB) (administrator, error) {
	var rows []postgres.AdminPasskey
	if err := q.WithContext(ctx).Order(postgres.Order("id", false)).Find(&rows).Error; err != nil {
		return administrator{}, err
	}
	keys := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		var key webauthn.Credential
		if err := json.Unmarshal(row.Credential, &key); err != nil {
			return administrator{}, err
		}
		keys = append(keys, key)
	}
	return administrator{keys: keys}, nil
}

func (s *Server) saveFlow(ctx context.Context, kind string, data any) (string, error) {
	token := rand.Text()
	raw, err := json.Marshal(data)
	if err != nil {
		return "", errStorage
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := postgres.Lock(tx, "admin"); err != nil {
			return err
		}
		now := time.Now().UTC()
		for _, model := range []any{&postgres.AdminFlow{}, &postgres.AdminSession{}} {
			if err := tx.Where(clause.Lte{Column: "expires", Value: now}).Delete(model).Error; err != nil {
				return err
			}
		}
		var count int64
		if err := tx.Model(&postgres.AdminFlow{}).Count(&count).Error; err != nil {
			return err
		}
		if count >= 128 {
			return errFlowLimit
		}
		return tx.Create(&postgres.AdminFlow{TokenHash: hash(token), Kind: kind, Data: raw, Expires: now.Add(flowDuration)}).Error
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
	var row postgres.AdminFlow
	result := s.db.WithContext(ctx).Clauses(clause.Returning{}).Where(postgres.Eq("token_hash", hash(token)),
		postgres.Eq("kind", kind), clause.Gt{Column: "expires", Value: postgres.DatabaseNow()}).Delete(&row)
	if result.Error == nil && result.RowsAffected == 0 {
		return errInvalidFlow
	}
	if result.Error != nil || json.Unmarshal(row.Data, dst) != nil {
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
		u, err := readAdministrator(ctx, s.db)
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
				setup, err := setupValid(ctx, s.db, proof)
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
		err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := postgres.Lock(tx, "admin"); err != nil {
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
				if err := tx.Create(&postgres.AdminPasskey{ID: key.ID, Credential: encoded}).Error; err != nil {
					return err
				}
				if len(flow.Bootstrap) > 0 {
					if err := tx.Where(postgres.Eq("singleton", true)).Delete(&postgres.AdminBootstrap{}).Error; err != nil {
						return err
					}
				}
			} else {
				if err := tx.Model(&postgres.AdminPasskey{}).Where(postgres.Eq("id", key.ID)).Update("credential", json.RawMessage(encoded)).Error; err != nil {
					return err
				}
			}
			if err := revokeSession(tx, hash(s.cookie(r, "session"))); err != nil {
				return err
			}
			return tx.Create(&postgres.AdminSession{TokenHash: hash(token), Expires: time.Now().UTC().Add(sessionDuration)}).Error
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
