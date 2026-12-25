package events

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
	"gorm.io/gorm"
)

const Name = "email.received"

var definition = json.RawMessage(`{"events":[{"name":"email.received","description":"A new incoming email was received. Call read_message with message_id to retrieve its contents.","delivery":["webhook"],"inputSchema":{"type":"object","additionalProperties":false,"properties":{"account":{"type":"string","description":"Configured account ID; omit for all authorized accounts"},"folder":{"type":"string","description":"Incoming IMAP folder; omit to use the administrator-selected folders (Inbox by default)"},"sender":{"type":"string","description":"Case-insensitive sender address substring"},"subject":{"type":"string","description":"Case-insensitive subject substring"}}},"payloadSchema":{"type":"object","additionalProperties":false,"required":["message_id","account_id","folder","received_at"],"properties":{"message_id":{"type":"string"},"account_id":{"type":"string"},"folder":{"type":"string"},"received_at":{"type":"string","format":"date-time"}}}}]}`)

type Service struct {
	Store                                   *postgres.Store
	Accounts                                []mail.Account
	Directory                               *postgres.Directory
	IMAP                                    mail.Incoming
	Idle, EAS                               mail.WakeSource
	Strategy                                string
	Polling                                 bool
	PollInterval                            time.Duration
	MaxWatchers                             int
	Client                                  *http.Client
	Log                                     *slog.Logger
	Reconnects, Delivered, Retried, Dropped atomic.Uint64
	Watchers                                atomic.Int64
}

type Filter struct {
	Account string `json:"account,omitempty"`
	Folder  string `json:"folder,omitempty"`
	Sender  string `json:"sender,omitempty"`
	Subject string `json:"subject,omitempty"`
}

type params struct {
	Meta      map[string]json.RawMessage `json:"_meta"`
	Name      string                     `json:"name"`
	Arguments Filter                     `json:"arguments"`
	Delivery  struct {
		Mode   string `json:"mode"`
		URL    string `json:"url"`
		Secret string `json:"secret"`
	} `json:"delivery"`
	TTL    *int64  `json:"ttlMs"`
	MaxAge *int64  `json:"maxAgeMs"`
	Cursor *string `json:"cursor"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func rpcError(code int, msg string) *RPCError { return &RPCError{Code: code, Message: msg} }

func (s *Service) accounts(ctx context.Context) ([]mail.Account, error) {
	if s.Directory != nil {
		return s.Directory.Active(ctx, s.Store.DB)
	}
	return s.Accounts, nil
}

func (s *Service) account(ctx context.Context, q *gorm.DB, principal, id string) (mail.Account, bool, error) {
	accounts := s.Accounts
	if s.Directory != nil {
		record, err := s.Directory.Get(ctx, q, id, true)
		if errors.Is(err, postgres.ErrMailboxMissing) {
			return mail.Account{}, false, nil
		}
		if err != nil {
			return mail.Account{}, false, err
		}
		accounts = []mail.Account{record.Account}
	}
	for _, a := range accounts {
		if a.ID == id {
			_, ok := a.Access[mcpauth.AccessPrincipal(principal)]
			return a, ok, nil
		}
	}
	return mail.Account{}, false, nil
}

func available(id mcpauth.Identity, accounts []mail.Account) bool {
	if id.Grant == "" {
		return false
	}
	for _, a := range accounts {
		if _, ok := a.Access[mcpauth.AccessPrincipal(id.Principal)]; ok {
			return true
		}
	}
	return false
}

func (s *Service) Available(ctx context.Context, id mcpauth.Identity) bool {
	enabled, err := s.Store.EventsEnabled(ctx)
	if err != nil || !enabled {
		return false
	}
	accounts, err := s.accounts(ctx)
	return err == nil && available(id, accounts)
}

func (s *Service) Request(ctx context.Context, id mcpauth.Identity, method string, raw json.RawMessage) (any, *RPCError) {
	if method != "events/unsubscribe" {
		enabled, err := s.Store.EventsEnabled(ctx)
		if err != nil {
			return nil, rpcError(-32603, "Event settings unavailable")
		}
		if !enabled {
			return nil, rpcError(-32601, "Events are disabled")
		}
	}
	all, err := s.accounts(ctx)
	if err != nil {
		return nil, rpcError(-32603, "Mailbox configuration storage unavailable")
	}
	if id.Grant == "" || (method != "events/unsubscribe" && !available(id, all)) {
		return nil, rpcError(-32601, "Mail events are unavailable for this principal")
	}
	if method == "events/list" {
		var list struct {
			Meta   map[string]json.RawMessage `json:"_meta"`
			Cursor *string                    `json:"cursor"`
		}
		if len(raw) > 0 && (!decode(raw, &list) || list.Cursor != nil) {
			return nil, rpcError(-32602, "Invalid event catalog parameters")
		}
		return definition, nil
	}
	p := params{}
	unsubscribe := method == "events/unsubscribe"
	if !decode(raw, &p) || p.Name != Name || p.Cursor != nil || (p.MaxAge != nil && *p.MaxAge < 0) ||
		(!unsubscribe && p.Delivery.Mode != "webhook") || (unsubscribe && p.Delivery.Mode != "" && p.Delivery.Mode != "webhook") {
		return nil, rpcError(-32602, "Invalid event subscription parameters")
	}
	if p.Arguments.Folder != "" {
		p.Arguments.Folder = mail.Folder(p.Arguments.Folder)
	}
	p.Arguments.Sender = strings.ToLower(strings.TrimSpace(p.Arguments.Sender))
	p.Arguments.Subject = strings.ToLower(strings.TrimSpace(p.Arguments.Subject))
	if (p.Arguments.Folder != "" && !mail.ValidFolder(p.Arguments.Folder)) || len(p.Arguments.Sender) > 256 || len(p.Arguments.Subject) > 256 {
		return nil, rpcError(-32602, "Invalid event filters")
	}
	target, err := webhook.URL(p.Delivery.URL)
	if err != nil {
		return nil, rpcError(-32602, err.Error())
	}
	var accounts []mail.Account
	for _, a := range all {
		if _, ok := a.Access[mcpauth.AccessPrincipal(id.Principal)]; ok && (p.Arguments.Account == "" || p.Arguments.Account == a.ID) {
			accounts = append(accounts, a)
		}
	}
	if len(accounts) == 0 && !unsubscribe {
		return nil, rpcError(-32602, "Account is unavailable")
	}
	slices.SortFunc(accounts, func(a, b mail.Account) int { return strings.Compare(a.ID, b.ID) })
	filters, _ := json.Marshal(p.Arguments)
	subID := "sub_" + stable(id.Principal, Name, string(filters), target)
	var signingKey []byte
	if !unsubscribe {
		signingKey, err = webhook.Secret(p.Delivery.Secret)
		if err != nil {
			return nil, rpcError(-32602, err.Error())
		}
		if p.TTL != nil && *p.TTL <= 0 {
			return nil, rpcError(-32602, "ttlMs must be positive or null")
		}
	}
	ttl := 24 * time.Hour
	if p.TTL != nil && *p.TTL < ttl.Milliseconds() {
		ttl = time.Duration(*p.TTL) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var problem *RPCError
	var expires time.Time
	err = s.Store.SubscriptionTx(ctx, subID, func(tx *gorm.DB) error {
		active, err := s.Store.ActiveTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if !active {
			problem = rpcError(-32601, "Authorization is no longer active")
			return nil
		}
		if unsubscribe {
			return s.Store.Unsubscribe(ctx, tx, subID)
		}
		old, err := s.Store.Subscription(ctx, tx, subID)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		reset := old.ID != "" && !old.Expires.After(now)
		if old.ID != "" && !reset && old.Grant != id.Grant {
			active, err := s.Store.ActiveTx(ctx, tx, old.Identity())
			if err != nil {
				return err
			}
			reset = !active
		}
		sub := postgres.Subscription{ID: subID, Principal: id.Principal, Grant: id.Grant, URL: target, Filters: filters}
		if old.ID != "" && !reset {
			sub.Previous, sub.Rotation = old.Previous, old.Rotation
			key, err := s.Store.Decrypt(old.ID, old.Secret)
			if err != nil {
				return err
			}
			if !bytes.Equal(key, signingKey) {
				rotation := now.Add(5 * time.Minute)
				sub.Previous, sub.Rotation = old.Secret, &rotation
			}
		}
		sub.Secret, err = s.Store.Encrypt(subID, signingKey)
		if err != nil {
			return err
		}
		verified, err := s.Store.Verified(ctx, tx, id, target)
		if err != nil {
			return err
		}
		for _, v := range verified {
			key, err := s.Store.Decrypt(v.ID, v.Secret)
			if err == nil && bytes.Equal(key, signingKey) {
				sub.Verified = v.Verified
				break
			}
		}
		if sub.Verified.IsZero() {
			challenge := rand.Text()
			body, _ := json.Marshal(map[string]string{"type": "verification", "challenge": challenge})
			out := s.post(ctx, "verification", sub, "msg_"+rand.Text(), [][]byte{signingKey}, body, challenge)
			if out.Reason != "success" {
				problem = &RPCError{-32015, "Callback endpoint verification failed", map[string]any{"reason": out.Reason, "detail": out.Detail, "httpStatus": out.Status}}
				return nil
			}
			sub.Verified = time.Now().UTC().Add(15 * time.Minute)
		}
		var existing map[postgres.Target]bool
		if !reset {
			existing, err = s.Store.ExistingTargets(ctx, tx, subID)
			if err != nil {
				return err
			}
		}
		var targets []postgres.Baseline
		scoped := false
		for _, a := range accounts {
			a, ok, err := s.account(ctx, tx, id.Principal, a.ID)
			if err != nil {
				return err
			}
			if !ok {
				problem = rpcError(-32602, "Account is unavailable")
				return nil
			}
			folders := a.NotificationFolders(p.Arguments.Folder)
			start := len(targets)
			for _, folder := range folders {
				t := postgres.Target{Account: a.ID, Folder: folder}
				if existing[t] {
					scoped = true
					continue
				}
				baseline, err := s.baseline(ctx, tx, a, t)
				if errors.Is(err, errJunkFolder) {
					continue
				}
				if errors.Is(err, errBaseline) {
					problem = rpcError(-32603, "Could not establish the mailbox UID baseline")
					return nil
				}
				if err != nil {
					return err
				}
				scoped = true
				targets = append(targets, baseline)
			}
			if s.Directory != nil && len(targets) > start {
				record, err := s.Directory.LockEnabled(ctx, tx, a.ID)
				if err != nil {
					return err
				}
				_, allowed := record.Account.Access[mcpauth.AccessPrincipal(id.Principal)]
				if !allowed || !slices.Equal(folders, record.Account.NotificationFolders(p.Arguments.Folder)) {
					problem = rpcError(-32602, "Mailbox notifications changed; retry the subscription")
					return nil
				}
			}
		}
		if !scoped && (old.ID == "" || reset) {
			problem = rpcError(-32602, "No authorized mailbox has notifications enabled for this folder")
			return nil
		}
		expires = time.Now().UTC().Add(ttl)
		sub.Expires = expires
		if err := s.Store.PutSubscription(ctx, tx, sub, targets, reset); err != nil {
			return err
		}
		return s.Store.CheckWatcherCapacity(ctx, tx, s.watcherLimit())
	})
	if errors.Is(err, postgres.ErrWatcherCapacity) {
		return nil, &RPCError{
			Code: -32000, Message: "Mail watcher capacity exceeded",
			Data: map[string]any{"reason": "watcher_capacity", "limit": s.watcherLimit(),
				"detail": "Narrow the account or folder filter, or ask the operator to increase MAIL_MCP_WATCHERS and restart all replicas."},
		}
	}
	if err != nil {
		return nil, rpcError(-32603, "Subscription storage unavailable")
	}
	if problem != nil {
		return nil, problem
	}
	if unsubscribe {
		return struct{}{}, nil
	}
	return map[string]any{"id": subID, "refreshBefore": expires, "cursor": nil, "truncated": false}, nil
}

func decode(raw json.RawMessage, dst any) bool {
	if len(raw) == 0 || raw[0] != '{' {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil && d.Decode(new(any)) == io.EOF
}

func stable(parts ...string) string {
	body, _ := json.Marshal(parts)
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func (s *Service) post(ctx context.Context, phase string, sub postgres.Subscription, id string, keys [][]byte, body []byte, challenge string) webhook.Outcome {
	start := time.Now()
	out := webhook.Post(ctx, s.Client, sub.URL, sub.ID, id, keys, body, challenge)
	s.Log.InfoContext(ctx, "MCP callback", "request_id", mcpauth.RequestID(ctx), "callback_phase", phase, "http_status", out.Status, "outcome", out.Reason, "error_detail", out.Detail, "duration", time.Since(start))
	return out
}

func (s *Service) Deliver(ctx context.Context) (bool, error) {
	enabled, err := s.Store.EventsEnabled(ctx)
	if err != nil || !enabled {
		return false, err
	}
	worked, err := s.Store.Deliver(ctx, func(tx *gorm.DB, d postgres.Delivery) error {
		enabled, err := s.Store.EventsEnabledTx(ctx, tx)
		if err != nil {
			return err
		}
		if !enabled {
			return errPaused
		}
		if time.Now().After(d.Expires) || time.Since(d.Created) > 24*time.Hour {
			s.Dropped.Add(1)
			return s.Store.Finish(ctx, tx, d, 0)
		}
		active, err := s.Store.ActiveTx(ctx, tx, d.Identity())
		if err != nil {
			if mcpauth.IsSidecarGrant(d.Identity()) {
				return s.Store.Postpone(ctx, tx, d, time.Minute)
			}
			return err
		}
		a, authorized, err := s.account(ctx, tx, d.Principal, d.Account)
		if err != nil {
			return err
		}
		if !active || !authorized || len(a.NotificationFolders(d.Folder)) == 0 {
			s.Dropped.Add(1)
			return s.Store.Finish(ctx, tx, d, 0)
		}
		junk, err := s.IMAP.JunkFolder(ctx, a, d.Folder)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return s.retryDelivery(ctx, tx, d)
		}
		if junk {
			s.Dropped.Add(1)
			return s.Store.Finish(ctx, tx, d, 0)
		}
		key, err := s.Store.Decrypt(d.ID, d.Secret)
		if err != nil {
			return err
		}
		keys := [][]byte{key}
		if d.Rotation != nil && time.Now().Before(*d.Rotation) {
			previous, err := s.Store.Decrypt(d.ID, d.Previous)
			if err != nil {
				return err
			}
			keys = append(keys, previous)
		}
		if mcpauth.IsSidecarGrant(d.Identity()) {
			// Mailbox access may take time. Check the live family again
			// immediately before making the public callback.
			active, err = s.Store.ActiveTx(ctx, tx, d.Identity())
			if err != nil {
				return s.Store.Postpone(ctx, tx, d, time.Minute)
			}
			a, allowed, err := s.account(ctx, tx, d.Principal, d.Account)
			if err != nil {
				return err
			}
			if !active || !allowed || len(a.NotificationFolders(d.Folder)) == 0 {
				s.Dropped.Add(1)
				return s.Store.Finish(ctx, tx, d, 0)
			}
		}
		out := s.post(ctx, "delivery", d.Subscription, d.EventID, keys, d.Body, "")
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if out.Status == http.StatusGone {
			s.Dropped.Add(1)
			return s.Store.Unsubscribe(ctx, tx, d.ID)
		}
		if out.Reason == "success" {
			s.Delivered.Add(1)
		} else if out.Status == 0 || out.Status == 408 || out.Status == 429 || out.Status >= 500 {
			return s.retryDelivery(ctx, tx, d)
		} else {
			s.Dropped.Add(1)
		}
		return s.Store.Finish(ctx, tx, d, 0)
	})
	if errors.Is(err, errPaused) {
		return false, nil
	}
	return worked, err
}

func (s *Service) retryDelivery(ctx context.Context, tx *gorm.DB, d postgres.Delivery) error {
	if d.Attempts >= 5 {
		s.Dropped.Add(1)
		return s.Store.Finish(ctx, tx, d, 0)
	}
	s.Retried.Add(1)
	return s.Store.Finish(ctx, tx, d, time.Minute<<d.Attempts)
}

var errPaused = errors.New("event delivery paused")

var errLease = errors.New("no active watcher lease")
