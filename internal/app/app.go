package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	domain "github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
)

type Service struct {
	Accounts  []domain.Account
	Directory *postgres.Directory
	Mailbox   domain.Mailbox
	Sender    domain.Sender
	Store     *postgres.Store
	Events    bool
}

type AccountInfo struct {
	Name        string             `json:"name"`
	ID          string             `json:"id"`
	Address     string             `json:"address"`
	Provider    string             `json:"provider,omitempty"`
	Permissions domain.Permissions `json:"permissions"`
}

func (s *Service) currentAccounts(ctx context.Context) ([]domain.Account, error) {
	if s.Directory != nil {
		return s.Directory.Active(ctx, s.Store.DB)
	}
	return s.Accounts, nil
}

func (s *Service) List(ctx context.Context) ([]AccountInfo, error) {
	id := mcpauth.From(ctx)
	out := []AccountInfo{}
	accounts, err := s.currentAccounts(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range accounts {
		if p, ok := a.Access[mcpauth.AccessPrincipal(id.Principal)]; ok {
			out = append(out, AccountInfo{Name: a.Name(), ID: a.ID, Address: a.Address, Provider: a.Provider, Permissions: p})
		}
	}
	return out, nil
}

func (s *Service) Account(ctx context.Context, id string) (domain.Account, domain.Permissions, error) {
	principal := mcpauth.From(ctx).Principal
	accounts := s.Accounts
	if s.Directory != nil {
		rec, err := s.Directory.Get(ctx, s.Store.DB, id, true)
		if err != nil {
			return domain.Account{}, domain.Permissions{}, err
		}
		accounts = []domain.Account{rec.Account}
	}
	for _, a := range accounts {
		if a.ID == id {
			if p, ok := a.Access[mcpauth.AccessPrincipal(principal)]; ok {
				return a, p, nil
			}
		}
	}
	return domain.Account{}, domain.Permissions{}, errors.New("account is unavailable")
}

func (s *Service) Location(ctx context.Context, id string) (domain.Account, domain.Location, error) {
	loc, err := domain.ParseID(id)
	if err != nil {
		return domain.Account{}, loc, err
	}
	a, _, err := s.Account(ctx, loc.Account)
	return a, loc, err
}

type Mutation struct {
	Action      string         `json:"action" jsonschema:"One of draft, send, reply, reply_all, forward, move, or trash"`
	Account     string         `json:"account_id" jsonschema:"Configured account ID"`
	Message     string         `json:"message_id,omitempty" jsonschema:"Source message ID for reply, forward, move, trash, or draft replacement"`
	Folder      string         `json:"folder,omitempty" jsonschema:"Destination folder for move"`
	MessageData domain.Compose `json:"message,omitempty" jsonschema:"Outgoing message fields. For replies use text; recipients are derived from the source."`
}

type Preview struct {
	Confirmation string    `json:"confirmation_id"`
	State        string    `json:"state"`
	Expires      time.Time `json:"expires_at"`
	Action       string    `json:"action"`
	Account      string    `json:"account_id"`
	Recipients   []string  `json:"recipients,omitempty"`
	Subject      string    `json:"subject,omitempty"`
	Text         string    `json:"text,omitempty"`
	Source       string    `json:"source_message_id,omitempty"`
	Destination  string    `json:"destination,omitempty"`
}

type MutationResult struct {
	State      string `json:"state"`
	Message    string `json:"message_id,omitempty"`
	InternetID string `json:"internet_message_id,omitempty"`
}

type plan struct {
	account  domain.Account
	loc      domain.Location
	to       string
	data     domain.Compose
	thread   domain.Message
	originID string
	send     bool
}

func (s *Service) plan(ctx context.Context, m Mutation) (plan, error) {
	out := plan{data: m.MessageData}
	a, access, err := s.Account(ctx, m.Account)
	if err != nil {
		return out, err
	}
	out.account = a
	switch m.Action {
	case "send", "reply", "reply_all", "forward":
		out.send = true
		if !access.Send {
			return out, errors.New("send permission is disabled")
		}
	case "draft", "move", "trash":
		if !access.Organize {
			return out, errors.New("organize permission is disabled")
		}
	default:
		return out, errors.New("unknown mutation action")
	}
	if s.Store == nil || mcpauth.From(ctx).Grant == "" {
		return out, errors.New("operation requires authenticated durable state")
	}
	if m.Message != "" {
		loc, err := domain.ParseID(m.Message)
		if err != nil || loc.Account != a.ID {
			return out, errors.New("message ID is invalid for the account")
		}
		out.loc = loc
	}
	switch m.Action {
	case "draft":
		out.to = a.Drafts
		if out.to == "" {
			return out, errors.New("configure the account drafts folder")
		}
		if m.Message != "" && out.loc.Folder != out.to {
			return out, errors.New("message ID does not belong to the drafts folder")
		}
	case "move", "trash":
		out.to = domain.Folder(m.Folder)
		if m.Action == "trash" {
			out.to = a.Trash
		}
		if m.Message == "" || !domain.ValidFolder(out.to) || out.to == out.loc.Folder ||
			(m.Action == "move" && !domain.ValidFolder(m.Folder)) {
			return out, errors.New("a message and a different destination folder are required")
		}
		if s.Events {
			msg, err := s.Mailbox.Read(ctx, a, out.loc, 0)
			if err != nil {
				return out, err
			}
			out.originID = msg.Message.MessageID
			if out.originID == "" {
				return out, errors.New("message has no Internet Message-ID for event suppression")
			}
		}
	case "send":
		if m.Message != "" {
			return out, errors.New("send does not accept a source message")
		}
	default:
		if m.Message == "" {
			return out, errors.New("source message is required")
		}
		msg, err := s.Mailbox.Read(ctx, a, out.loc, 0)
		if err != nil {
			return out, err
		}
		if m.Action == "forward" {
			if msg.MIMEIncomplete {
				return out, errors.New("cannot forward an incomplete MIME message")
			}
			if out.data.Subject == "" {
				out.data.Subject = prefix("Fwd: ", SafeSubject(msg.Message.Subject))
			}
			out.data.Text += "\n\nForwarded message\nFrom: " + strings.Join(msg.Message.From, ", ") + "\nSubject: " + msg.Message.Subject + "\n\n" + msg.Text
		} else {
			out.thread = msg.Message
			out.data.To = msg.Message.ReplyTo
			if len(out.data.To) == 0 {
				out.data.To = msg.Message.From
			}
			out.data.Cc = nil
			out.data.Bcc = nil
			if m.Action == "reply_all" {
				seen := append(append([]string{}, out.data.To...), a.Address)
				for _, candidate := range append(append([]string{}, msg.Message.To...), msg.Message.Cc...) {
					if !slices.ContainsFunc(seen, func(x string) bool { return strings.EqualFold(x, candidate) }) {
						out.data.Cc = append(out.data.Cc, candidate)
						seen = append(seen, candidate)
					}
				}
			}
			out.data.Subject = prefix("Re: ", SafeSubject(msg.Message.Subject))
		}
	}
	return out, nil
}

func prefix(p, s string) string {
	if strings.HasPrefix(strings.ToLower(s), strings.ToLower(p)) {
		return s
	}
	return p + s
}

func requestDigest(m Mutation) []byte {
	body, _ := json.Marshal(m)
	sum := sha256.Sum256(body)
	return sum[:]
}

func isSend(action string) bool {
	return slices.Contains([]string{"send", "reply", "reply_all", "forward"}, action)
}

func digestMutation(m Mutation, p plan) []byte {
	data, _ := json.Marshal([]any{m, p.data, p.to, p.originID, p.thread.MessageID, p.thread.References})
	sum := sha256.Sum256(data)
	return sum[:]
}

func (s *Service) Preview(ctx context.Context, m Mutation, idempotency string) (Preview, error) {
	if len(idempotency) > 128 {
		return Preview{}, errors.New("idempotency key exceeds 128 bytes")
	}
	p, err := s.plan(ctx, m)
	if err != nil {
		return Preview{}, err
	}
	id := mcpauth.From(ctx)
	if idempotency == "" {
		idempotency = rand.Text()
	}
	input, _ := json.Marshal([]string{id.Principal, m.Account, idempotency})
	digest := sha256.Sum256(input)
	key := "confirm_" + hex.EncodeToString(digest[:])
	out := Preview{Confirmation: key, Action: m.Action, Account: m.Account, Destination: p.to, Subject: p.data.Subject, Text: p.data.Text, Source: m.Message}
	if p.send || m.Action == "draft" {
		mail, err := domain.Encode(p.account.Address, p.data, key+"@mail-mcp.invalid", time.Now(), p.thread, !p.send)
		if err != nil {
			return Preview{}, err
		}
		if p.send && len(mail.Recipients) == 0 {
			return Preview{}, errors.New("an outgoing message requires at least one recipient")
		}
		out.Recipients = mail.Recipients
	}
	c, err := s.Store.Preview(ctx, id, m.Account, key, digestMutation(m, p), requestDigest(m))
	if err != nil {
		return Preview{}, safeConfirmation(err)
	}
	out.State, out.Expires = c.State, c.Created.Add(10*time.Minute)
	return out, nil
}

func (s *Service) Confirm(ctx context.Context, m Mutation, key string) (MutationResult, error) {
	if !validConfirmation(key) {
		return MutationResult{}, errors.New("invalid confirmation ID")
	}
	if s.Store == nil {
		return MutationResult{}, errors.New("operation requires authenticated durable state")
	}
	if _, _, err := s.Account(ctx, m.Account); err != nil {
		return MutationResult{}, err
	}
	id := mcpauth.From(ctx)
	previous, err := s.Store.ConfirmationStatus(ctx, id, m.Account, key, requestDigest(m))
	if err != nil {
		return MutationResult{}, safeConfirmation(err)
	}
	if previous.State != "pending" {
		out := MutationResult{State: previous.State, Message: previous.Result}
		if isSend(m.Action) {
			out.InternetID = key + "@mail-mcp.invalid"
		}
		return out, nil
	}
	p, err := s.plan(ctx, m)
	if err != nil {
		return MutationResult{}, err
	}
	digest := digestMutation(m, p)
	c, claimed, err := s.Store.Claim(ctx, id, m.Account, key, digest)
	if err != nil {
		return MutationResult{}, safeConfirmation(err)
	}
	out := MutationResult{State: c.State, Message: c.Result}
	if p.send {
		out.InternetID = key + "@mail-mcp.invalid"
	}
	if !claimed {
		return out, nil
	}
	state, result, err := s.execute(ctx, key, c.Created, m, p)
	if err != nil {
		state = "failed"
		if errors.Is(err, domain.ErrAmbiguous) {
			state = "uncertain"
		}
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if dbErr := s.Store.Complete(writeCtx, key, state, result); dbErr != nil {
		return out, nil
	}
	out.State, out.Message = state, result
	if state == "failed" {
		return out, err
	}
	return out, nil
}

func (s *Service) execute(ctx context.Context, key string, date time.Time, m Mutation, p plan) (string, string, error) {
	if m.Action == "move" || m.Action == "trash" {
		if s.Events {
			if err := s.Store.Suppress(ctx, p.account.ID, p.originID); err != nil {
				return "failed", "", errors.New("event suppression storage unavailable")
			}
		}
		return "completed", "", s.Mailbox.Move(ctx, p.account, p.loc, p.to)
	}
	internetID := key + "@mail-mcp.invalid"
	prepared, err := domain.Encode(p.account.Address, p.data, internetID, date, p.thread, !p.send)
	if err != nil {
		return "failed", "", err
	}
	if s.Events {
		accounts, err := s.currentAccounts(ctx)
		if err != nil {
			return "failed", "", err
		}
		for _, a := range accounts {
			// Suppress our originated messages even when the provider routes them
			// into another locally configured account by forwarding or alias.
			if err := s.Store.Suppress(ctx, a.ID, internetID); err != nil {
				return "failed", "", errors.New("event suppression storage unavailable")
			}
		}
	}
	if p.send {
		return "completed", "", s.Sender.Send(ctx, p.account, prepared)
	}
	var previous *domain.Location
	if m.Message != "" {
		previous = &p.loc
	}
	result, err := s.Mailbox.Draft(ctx, p.account, p.to, previous, prepared.Raw)
	if err != nil {
		return "failed", result, err
	}
	return "completed", result, nil
}

func validConfirmation(key string) bool {
	if len(key) != len("confirm_")+64 || !strings.HasPrefix(key, "confirm_") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(key, "confirm_"))
	return err == nil
}

func safeConfirmation(err error) error {
	if err.Error() == "idempotency key already used for a different operation" ||
		err.Error() == "confirmation is invalid, expired, or does not match the operation" {
		return err
	}
	return errors.New("confirmation storage unavailable")
}

func (s *Service) Flag(ctx context.Context, id, flag string, value bool) error {
	a, l, err := s.Location(ctx, id)
	if err != nil {
		return err
	}
	if mcpauth.From(ctx).Grant == "" || s.Store == nil || !a.Access[mcpauth.AccessPrincipal(mcpauth.From(ctx).Principal)].Organize {
		return errors.New("organize permission is disabled")
	}
	return s.Mailbox.Flag(ctx, a, l, flag, value)
}

func SafeSubject(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, s)
}
