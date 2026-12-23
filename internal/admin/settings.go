package admin

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
)

type settingsView struct {
	postgres.SettingsRevision
	TokenConfigured bool `json:"token_configured"`
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	revision, err := s.store.Settings(r.Context())
	if err != nil {
		problem(w, 503, "Service settings are unavailable.")
		return
	}
	configured, err := s.store.TokenConfigured(r.Context())
	if err != nil {
		problem(w, 503, "MCP token status is unavailable.")
		return
	}
	jsonReply(w, 200, settingsView{revision, configured})
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	var input postgres.SettingsRevision
	if !decode(w, r, &input) {
		return
	}
	if err := input.Settings.Validate(); err != nil {
		problem(w, 400, err.Error())
		return
	}
	saved, err := s.store.SaveSettings(r.Context(), input)
	switch {
	case errors.Is(err, postgres.ErrSettingsConflict):
		problem(w, 409, "Settings changed. Reopen Settings and try again.")
	case err != nil:
		problem(w, 503, "Could not save service settings.")
	default:
		jsonReply(w, 200, saved)
	}
}

func (s *Server) generateToken(w http.ResponseWriter, r *http.Request) {
	var entropy [32]byte
	rand.Read(entropy[:])
	token := base64.RawURLEncoding.EncodeToString(entropy[:])
	if err := s.store.SetTokenGrant(r.Context(), mcpauth.DirectGrant(token)); err != nil {
		problem(w, 503, "Could not issue the MCP token.")
		return
	}
	jsonReply(w, 200, struct {
		Token string `json:"token"`
	}{token})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	if err := s.store.SetTokenGrant(r.Context(), ""); err != nil {
		problem(w, 503, "Could not revoke the MCP token.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
