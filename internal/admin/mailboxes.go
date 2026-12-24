package admin

import (
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/config"
	"github.com/orangeboyChen/mail-mcp/internal/imapmail"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
)

type mailboxInput struct {
	Account config.AccountInput `json:"account"`
	Enabled bool                `json:"enabled"`
	Version int64               `json:"version"`
}

type mailboxView struct {
	DisplayName   string                      `json:"display_name"`
	Notifications *mail.NotificationPolicy    `json:"notifications,omitempty"`
	ID            string                      `json:"id"`
	Address       string                      `json:"address"`
	Provider      string                      `json:"provider"`
	User          string                      `json:"user"`
	Enabled       bool                        `json:"enabled"`
	Version       int64                       `json:"version"`
	Configured    bool                        `json:"configured"`
	Linked        bool                        `json:"linked"`
	ClientID      string                      `json:"oauth_client_id,omitempty"`
	IMAP          string                      `json:"imap"`
	SMTP          string                      `json:"smtp"`
	SMTPTLS       string                      `json:"smtp_tls"`
	EventSource   string                      `json:"event_source,omitempty"`
	Drafts        string                      `json:"drafts,omitempty"`
	Trash         string                      `json:"trash,omitempty"`
	EASURL        string                      `json:"eas_url,omitempty"`
	EASUser       string                      `json:"eas_user,omitempty"`
	EASVersion    string                      `json:"eas_version,omitempty"`
	Access        map[string]mail.Permissions `json:"access"`
}

func (s *Server) view(r *http.Request, rec postgres.MailboxRecord) (mailboxView, error) {
	a := rec.Account
	out := mailboxView{DisplayName: a.Name(), Notifications: a.Notifications, ID: a.ID, Address: a.Address, Provider: a.Provider, User: a.User, Enabled: rec.Enabled, Version: rec.Version,
		Configured: a.Password != "" || a.OAuth.ID != "", ClientID: a.OAuth.ID, IMAP: a.IMAP, SMTP: a.SMTP, SMTPTLS: a.SMTPTLS,
		EventSource: a.EventSource, Drafts: a.Drafts, Trash: a.Trash, EASURL: a.EASURL, EASUser: a.EASUser, EASVersion: a.EASVersion, Access: a.Access}
	if a.OAuth.ID != "" {
		key, err := mailauth.GrantKey(a)
		if err != nil {
			return out, err
		}
		out.Linked, err = s.vault.Linked(r.Context(), key)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func (s *Server) listMailboxes(w http.ResponseWriter, r *http.Request) {
	records, err := s.directory.List(r.Context(), s.db, false)
	if err != nil {
		mailboxError(w, err)
		return
	}
	list := make([]mailboxView, 0, len(records))
	for _, rec := range records {
		view, err := s.view(r, rec)
		if err != nil {
			mailboxError(w, err)
			return
		}
		list = append(list, view)
	}
	jsonReply(w, 200, map[string]any{"mailboxes": list})
}

func (s *Server) createMailbox(w http.ResponseWriter, r *http.Request) {
	var input mailboxInput
	if !decode(w, r, &input) {
		return
	}
	if input.Account.ID == "" {
		input.Account.ID = "mb_" + strings.ToLower(rand.Text())
	}
	if input.Account.Notifications == nil {
		input.Account.Notifications = &mail.NotificationPolicy{Enabled: true, Folders: []string{"INBOX"}}
	}
	account, err := input.Account.Account()
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	rec, err := s.directory.Create(r.Context(), account, input.Enabled)
	s.writeMailbox(w, r, 201, rec, err)
}

func (s *Server) updateMailbox(w http.ResponseWriter, r *http.Request) {
	var input mailboxInput
	if !decode(w, r, &input) {
		return
	}
	old, err := s.check(r.Context(), r.PathValue("id"))
	if err != nil {
		mailboxError(w, err)
		return
	}
	current := old.Account
	next := &input.Account
	if next.Notifications == nil {
		next.Notifications = current.Notifications
	}
	if next.ID != current.ID || next.Provider != current.Provider || next.Address != current.Address ||
		next.User != current.User || next.IMAP != current.IMAP {
		problem(w, 400, "Mailbox identity is fixed. Add another mailbox to use a different account or IMAP host.")
		return
	}
	if current.OAuth.ID == "" && next.OAuth.ID == "" && next.AuthorizationCode == "" {
		if next.SMTP != current.SMTP || next.SMTPTLS != current.SMTPTLS {
			problem(w, 400, "Re-enter the authorization code when changing the SMTP endpoint or security.")
			return
		}
		next.AuthorizationCode = current.Password
	}
	if next.OAuth.ID == current.OAuth.ID && next.OAuth.Secret == "" {
		next.OAuth.Secret = current.OAuth.Secret
	}
	if next.EASURL == current.EASURL && next.EASUser == current.EASUser && next.EASPassword == "" {
		next.EASPassword = current.EASPassword
	}
	account, err := next.Account()
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	rec, err := s.directory.Update(r.Context(), account, input.Version, input.Enabled)
	s.writeMailbox(w, r, 200, rec, err)
}

func (s *Server) writeMailbox(w http.ResponseWriter, r *http.Request, code int, rec postgres.MailboxRecord, err error) {
	if err != nil {
		mailboxError(w, err)
		return
	}
	out, err := s.view(r, rec)
	if err != nil {
		mailboxError(w, err)
		return
	}
	jsonReply(w, code, out)
}

func (s *Server) deleteMailbox(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Version int64 `json:"version"`
	}
	if !decode(w, r, &input) {
		return
	}
	if err := s.directory.Delete(r.Context(), r.PathValue("id"), input.Version); err != nil {
		mailboxError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) checkMailbox(w http.ResponseWriter, r *http.Request) {
	rec, err := s.check(r.Context(), r.PathValue("id"))
	if err != nil {
		mailboxError(w, err)
		return
	}
	start := time.Now()
	err = s.imap.Check(r.Context(), rec.Account)
	if s.imapResult(w, r, rec.Account, "test_connection", start, err) {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) listFolders(w http.ResponseWriter, r *http.Request) {
	rec, err := s.check(r.Context(), r.PathValue("id"))
	if err != nil {
		mailboxError(w, err)
		return
	}
	start := time.Now()
	folders, err := s.imap.Folders(r.Context(), rec.Account)
	if !s.imapResult(w, r, rec.Account, "sync_folders", start, err, "folder_count", len(folders)) {
		return
	}
	names, junk := []string{}, []string{}
	for _, folder := range folders {
		if !folder.Selectable() {
			continue
		}
		if folder.Junk() {
			junk = append(junk, mail.Folder(folder.Name))
			continue
		}
		names = append(names, mail.Folder(folder.Name))
	}
	slices.Sort(names)
	slices.Sort(junk)
	jsonReply(w, 200, map[string]any{"folders": slices.Compact(names), "junk_folders": slices.Compact(junk)})
}

func (s *Server) imapResult(w http.ResponseWriter, r *http.Request, account mail.Account, operation string, start time.Time, err error, attrs ...any) bool {
	id := rand.Text()
	w.Header().Set("X-Request-Id", id)
	attrs = append(attrs, "request_id", id, "operation", operation, "provider", account.Provider, "account_id", account.ID, "duration", time.Since(start))
	if err == nil {
		s.log.InfoContext(r.Context(), "Admin IMAP operation succeeded", attrs...)
		return true
	}
	status, message := http.StatusBadGateway, "The IMAP operation failed."
	phase, reason := operation, "unavailable"
	var detail *imapmail.Failure
	switch {
	case errors.Is(err, mail.ErrOAuthRequired):
		status, message = http.StatusConflict, "Authorize this mailbox with its provider first."
		phase, reason = "authenticate", "oauth_required"
	case errors.As(err, &detail):
		phase, reason = detail.Phase, detail.Reason
		attrs = append(attrs, "imap_status", detail.Status, "imap_code", detail.Code)
		if detail.AuthMethod != "" {
			attrs = append(attrs, "imap_auth_method", detail.AuthMethod)
		}
		switch {
		case reason == "authentication_rejected" && account.Provider == mail.ProviderQQ:
			message = "QQ Mail rejected the IMAP login. Look up this request in the server logs for the authentication method and IMAP status."
		case reason == "authentication_rejected":
			message = "The mail provider rejected the IMAP login. Check the mailbox credentials."
		case reason == "timeout":
			message = "The IMAP server timed out. Check connectivity from Mail MCP."
		case reason == "dns_lookup_failed":
			message = "Mail MCP could not resolve the IMAP server hostname."
		case phase == "tls":
			message = "Mail MCP could not establish a verified TLS connection to the IMAP server."
		case phase == "list_folders":
			message = "The IMAP server could not list the mailbox folders."
		case phase == "connect":
			message = "Mail MCP could not connect to the IMAP server."
		}
	}
	s.log.WarnContext(r.Context(), "Admin IMAP operation failed", append(attrs, "phase", phase, "reason", reason)...)
	problem(w, status, message+" Request ID "+id+".")
	return false
}

func mailboxError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, postgres.ErrMailboxMissing):
		problem(w, 404, "Mailbox not found.")
	case errors.Is(err, postgres.ErrMailboxConflict):
		problem(w, 409, "Mailbox changed or its ID was already used. Reload and try again.")
	case errors.Is(err, postgres.ErrMailboxLimit):
		problem(w, 409, "The limit of 32 configured mailboxes has been reached.")
	default:
		problem(w, 503, "Mailbox configuration storage is unavailable.")
	}
}
