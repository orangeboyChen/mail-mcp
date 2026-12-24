package events

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"gorm.io/gorm"
)

var errBaseline = errors.New("could not establish the mailbox UID baseline")
var errJunkFolder = errors.New("junk folders do not send notifications")

func (s *Service) baseline(ctx context.Context, tx *gorm.DB, a mail.Account, t postgres.Target) (postgres.Baseline, error) {
	junk, err := s.IMAP.JunkFolder(ctx, a, t.Folder)
	if err != nil {
		return postgres.Baseline{}, errBaseline
	}
	if junk {
		return postgres.Baseline{}, errJunkFolder
	}
	if err := s.Store.LockTarget(ctx, tx, t); err != nil {
		return postgres.Baseline{}, err
	}
	snap, err := s.IMAP.Snapshot(ctx, a, t.Folder)
	if err != nil {
		return postgres.Baseline{}, errBaseline
	}
	return postgres.Baseline{Target: t, Epoch: snap.Epoch, First: snap.Next}, nil
}

func (s *Service) runScopeSync(ctx context.Context) {
	for ctx.Err() == nil {
		if err := s.syncScopes(ctx); err != nil && ctx.Err() == nil {
			s.Log.Warn("mail notification folder sync failed")
		}
		if !pause(ctx, 30*time.Second) {
			return
		}
	}
}

func (s *Service) syncScopes(ctx context.Context) error {
	enabled, err := s.Store.EventsEnabled(ctx)
	if err != nil || !enabled {
		return err
	}
	accounts, err := s.accounts(ctx)
	if err != nil {
		return err
	}
	deferred := 0
	for _, a := range accounts {
		if a.Notifications == nil || !a.Notifications.Enabled {
			continue
		}
		subs, err := s.Store.MissingTargets(ctx, a.ID, a.Notifications.Folders)
		if err != nil {
			return err
		}
		for _, sub := range subs {
			if _, authorized := a.Access[mcpauth.AccessPrincipal(sub.Principal)]; !authorized {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := s.syncTarget(attempt, sub.ID, postgres.Target{Account: a.ID, Folder: sub.Folder})
			cancel()
			switch {
			case errors.Is(err, postgres.ErrWatcherCapacity):
				deferred++
			case err != nil && ctx.Err() == nil:
				s.Log.Warn("could not activate mail notification folder")
			}
		}
	}
	if deferred > 0 && ctx.Err() == nil {
		s.Log.Warn("mail notification folder activation deferred", "outcome", "watcher_capacity",
			"pending_activations", deferred, "watcher_limit", s.watcherLimit())
	}
	return ctx.Err()
}

func (s *Service) syncTarget(ctx context.Context, id string, t postgres.Target) error {
	return s.Store.SubscriptionTx(ctx, id, func(tx *gorm.DB) error {
		sub, err := s.Store.Subscription(ctx, tx, id)
		if err != nil || sub.ID == "" || !sub.Expires.After(time.Now()) {
			return err
		}
		active, err := s.Store.ActiveTx(ctx, tx, sub.Identity())
		if err != nil {
			return err
		}
		if !active {
			return nil
		}
		existing, err := s.Store.ExistingTargets(ctx, tx, id)
		if err != nil || existing[t] {
			return err
		}
		a, ok, err := s.account(ctx, tx, sub.Principal, t.Account)
		if err != nil || !ok {
			return err
		}
		var f Filter
		if err := json.Unmarshal(sub.Filters, &f); err != nil {
			return err
		}
		if (f.Account != "" && f.Account != t.Account) || !slices.Contains(a.NotificationFolders(f.Folder), t.Folder) {
			return nil
		}
		baseline, err := s.baseline(ctx, tx, a, t)
		if errors.Is(err, errJunkFolder) {
			return nil
		}
		if err != nil {
			return err
		}
		// Recheck policy under a shared row lock before writing a new target.
		rec, err := s.Directory.LockEnabled(ctx, tx, t.Account)
		if errors.Is(err, postgres.ErrMailboxMissing) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, ok := rec.Account.Access[mcpauth.AccessPrincipal(sub.Principal)]; !ok || !slices.Contains(rec.Account.NotificationFolders(f.Folder), t.Folder) {
			return nil
		}
		if err := s.Store.AddTargets(ctx, tx, id, []postgres.Baseline{baseline}); err != nil {
			return err
		}
		return s.Store.CheckWatcherCapacity(ctx, tx, s.watcherLimit())
	})
}
