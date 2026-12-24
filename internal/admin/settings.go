package admin

import (
	"errors"
	"net/http"

	"github.com/orangeboyChen/mail-mcp/internal/postgres"
)

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	revision, err := s.store.Settings(r.Context())
	if err != nil {
		problem(w, 503, "Service settings are unavailable.")
		return
	}
	jsonReply(w, 200, revision)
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
