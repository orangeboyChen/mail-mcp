package events

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/imapmail"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"gorm.io/gorm"
)

const leaseTime = 45 * time.Second

type payload struct {
	MessageID string    `json:"message_id"`
	AccountID string    `json:"account_id"`
	Folder    string    `json:"folder"`
	Received  time.Time `json:"received_at"`
}
type envelope struct {
	EventID   string    `json:"eventId"`
	Name      string    `json:"name"`
	Timestamp time.Time `json:"timestamp"`
	Data      payload   `json:"data"`
	Cursor    *string   `json:"cursor"`
}

func (s *Service) Reconcile(ctx context.Context, w postgres.Watch, a mail.Account) error {
	_, err := s.reconcile(ctx, w, a)
	return err
}

func (s *Service) reconcile(ctx context.Context, w postgres.Watch, a mail.Account) (int, error) {
	found := 0
	snap, err := s.IMAP.Snapshot(ctx, a, w.Folder)
	if err != nil {
		return found, err
	}
	if snap.Epoch != w.Epoch {
		var next uint32
		err = s.Store.Checkpoint(ctx, w, func(tx *gorm.DB) (uint32, uint32, error) {
			next, err = s.Store.Baselines(ctx, tx, w, snap.Epoch, snap.Next)
			return snap.Epoch, next, err
		})
		if err != nil {
			return found, err
		}
		w.Epoch, w.Next = snap.Epoch, next
	}
	for w.Next < snap.Next {
		end := w.Next + 127
		if end < w.Next || end >= snap.Next {
			end = snap.Next - 1
		}
		rows, observed, err := s.IMAP.Scan(ctx, a, w.Folder, w.Epoch, w.Next, end)
		if err != nil {
			return found, err
		}
		if observed.Epoch != w.Epoch || observed.Next <= end {
			return found, errors.New("mailbox UID generation changed during reconciliation")
		}
		err = s.Store.Checkpoint(ctx, w, func(tx *gorm.DB) (uint32, uint32, error) {
			return w.Epoch, end + 1, s.enqueue(ctx, tx, w, end, rows)
		})
		if err != nil {
			return found, err
		}
		found += len(rows)
		w.Next = end + 1
	}
	return found, nil
}

func (s *Service) enqueue(ctx context.Context, tx *gorm.DB, w postgres.Watch, last uint32, rows []mail.Arrival) error {
	if len(rows) == 0 {
		return nil
	}
	subs, err := s.Store.Eligible(ctx, tx, w, last)
	if err != nil {
		return err
	}
	if len(subs) == 0 {
		return nil
	}
	accounts := s.Accounts
	if s.Directory != nil {
		rec, err := s.Directory.LockEnabled(ctx, tx, w.Account)
		if errors.Is(err, postgres.ErrMailboxMissing) {
			return nil
		}
		if err != nil {
			return err
		}
		accounts = []mail.Account{rec.Account}
	}
	var account mail.Account
	for _, a := range accounts {
		if a.ID == w.Account {
			account = a
			break
		}
	}
	if account.ID == "" || len(account.NotificationFolders(w.Folder)) == 0 {
		return nil
	}
	for _, sub := range subs {
		if _, ok := account.Access[mcpauth.AccessPrincipal(sub.Principal)]; !ok {
			continue
		}
		active, err := s.Store.ActiveTx(ctx, tx, sub.Identity())
		if err != nil {
			return err
		}
		if !active {
			continue
		}
		first, err := s.Store.FirstUID(ctx, tx, sub.ID, w)
		if err != nil {
			return err
		}
		var f Filter
		if err = json.Unmarshal(sub.Filters, &f); err != nil {
			return err
		}
		for _, r := range rows {
			if r.UID < max(first, w.Next) || r.UID > last || r.Message.Junk() || !f.match(r.Message) {
				continue
			}
			suppressed, err := s.Store.Suppressed(ctx, tx, w.Account, r.Message.MessageID)
			if err != nil {
				return err
			}
			if suppressed {
				continue
			}
			timestamp := r.Message.Received.UTC()
			if timestamp.IsZero() {
				timestamp = time.Now().UTC()
			}
			id := "evt_" + stable(Name, r.Message.ID)
			body, err := json.Marshal(envelope{id, Name, timestamp, payload{r.Message.ID, w.Account, w.Folder, timestamp}, nil})
			if err != nil {
				return err
			}
			if err = s.Store.Enqueue(ctx, tx, sub.ID, w.Account, w.Folder, id, body); err != nil {
				return err
			}
		}
	}
	return nil
}

func (f Filter) match(m mail.Message) bool {
	if f.Subject != "" && !strings.Contains(strings.ToLower(m.Subject), f.Subject) {
		return false
	}
	if f.Sender == "" {
		return true
	}
	for _, sender := range m.From {
		if strings.Contains(strings.ToLower(sender), f.Sender) {
			return true
		}
	}
	return false
}

type worker struct {
	cancel  context.CancelFunc
	done    chan struct{}
	account mail.Account
}

func (s *Service) watcherLimit() int {
	return max(1, s.MaxWatchers)
}

func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { s.runQueue(ctx) })
	if s.Directory != nil {
		wg.Go(func() { s.runScopeSync(ctx) })
	}
	defer wg.Wait()
	workers := map[postgres.Target]worker{}
	defer func() {
		for _, w := range workers {
			w.cancel()
			<-w.done
		}
	}()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	overCapacity := false
	for ctx.Err() == nil {
		enabled, err := s.Store.EventsEnabled(ctx)
		var targets []postgres.AuthTarget
		if err == nil && enabled {
			targets, err = s.Store.Targets(ctx)
		}
		if err != nil {
			s.Log.Warn("watcher target lookup failed")
		}
		active := map[postgres.Target]mail.Account{}
		for _, t := range targets {
			a, ok, err := s.account(ctx, s.Store.DB, t.Principal, t.Account)
			if err != nil || !ok || len(a.NotificationFolders(t.Folder)) == 0 {
				continue
			}
			if granted, err := s.Store.Active(ctx, t.Identity); err == nil && granted {
				active[t.Target] = a
			}
		}
		if exceeded := len(active) > s.watcherLimit(); exceeded != overCapacity && err == nil {
			overCapacity = exceeded
			if exceeded {
				s.Log.Error("active mail targets exceed configured watcher capacity",
					"outcome", "watcher_capacity", "active_targets", len(active), "watcher_limit", s.watcherLimit())
			}
		}
		for target, w := range workers {
			if a, ok := active[target]; !ok || !reflect.DeepEqual(a, w.account) {
				w.cancel()
			}
			select {
			case <-w.done:
				delete(workers, target)
			default:
			}
		}
		for target, a := range active {
			if len(workers) >= s.watcherLimit() {
				break
			}
			if _, ok := workers[target]; ok {
				continue
			}
			child, cancel := context.WithCancel(ctx)
			w := worker{cancel, make(chan struct{}), a}
			workers[target] = w
			go func() {
				defer close(w.done)
				defer cancel()
				s.watch(child, target, a)
			}()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) runQueue(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var clean time.Time
	for ctx.Err() == nil {
		if time.Now().After(clean) {
			if err := s.Store.Clean(ctx); err != nil {
				s.Log.Warn("event retention cleanup failed")
			}
			clean = time.Now().Add(time.Minute)
		}
		worked, err := s.Deliver(ctx)
		if worked && err == nil {
			continue
		}
		if err != nil && ctx.Err() == nil {
			s.Log.Warn("event outbox delivery will retry")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) watch(ctx context.Context, t postgres.Target, a mail.Account) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	owner := rand.Text()
	w, ok, err := s.Store.Lease(ctx, t, owner, leaseTime)
	if ok || err != nil {
		// A cancellation can hide the result of a lease already committed by PostgreSQL.
		defer func() {
			rctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer stop()
			s.Store.Release(rctx, w)
		}()
	}
	if err != nil || !ok {
		return
	}
	s.Watchers.Add(1)
	defer s.Watchers.Add(-1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		renew := time.NewTicker(12 * time.Second)
		defer renew.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-renew.C:
			}
			check, stop := context.WithTimeout(ctx, 5*time.Second)
			_, ok, err := s.Store.Lease(check, t, owner, leaseTime)
			stop()
			if !ok || err != nil {
				cancel()
				return
			}
		}
	}()
	defer func() { cancel(); <-done }()
	delay := time.Second
	failures := 0
	unreliable := false
	strategy := a.EventSource
	if strategy == "" {
		strategy = s.Strategy
	}
	for ctx.Err() == nil {
		var listener mail.Listener
		mode := "imap-idle"
		switch {
		case strategy == "eas":
			mode = "eas"
			listener, err = s.EAS.Open(ctx, a, t.Folder)
		case strategy == "polling":
			mode = "polling"
			listener, err = poller{s.PollInterval}, nil
		default:
			listener, err = s.Idle.Open(ctx, a, t.Folder)
			if strategy == "auto" && (errors.Is(err, imapmail.ErrNoIdle) || failures >= 3 || unreliable) && a.EASURL != "" {
				if listener != nil {
					listener.Close()
				}
				mode = "eas"
				listener, err = s.EAS.Open(ctx, a, t.Folder)
			}
		}
		if err != nil && s.Polling {
			mode = "polling"
			listener = poller{s.PollInterval}
			err = nil
		}
		if err == nil {
			s.Log.Info("mail watcher started", "source", mode)
			err = s.watchSession(ctx, w, a, listener, mode, strategy)
			listener.Close()
		}
		if ctx.Err() != nil {
			return
		}
		failures++
		unreliable = unreliable || errors.Is(err, errMissingPush)
		s.Reconnects.Add(1)
		reason := "push provider unavailable or disconnected"
		if errors.Is(err, errMissingPush) {
			reason = errMissingPush.Error()
		}
		if errors.Is(err, mail.ErrOAuthRequired) {
			reason = mail.ErrOAuthRequired.Error()
		}
		if errors.Is(err, imapmail.ErrNoIdle) {
			reason = "IMAP server does not advertise IDLE; configure EAS or enable explicit polling"
		}
		s.Log.Warn("mail watcher reconnecting", "source", mode, "outcome", reason, "backoff", delay)
		if !pause(ctx, delay) {
			return
		}
		delay = min(delay*2, time.Minute)
	}
}

var errMissingPush = errors.New("IMAP IDLE missed repeated arrival notifications")

func (s *Service) watchSession(ctx context.Context, w postgres.Watch, a mail.Account, l mail.Listener, mode, strategy string) error {
	heartbeat := false
	missed := 0
	for ctx.Err() == nil {
		check, stop := context.WithTimeout(ctx, 5*time.Second)
		fresh, ok, err := s.Store.Lease(check, w.Target, w.Owner, leaseTime)
		stop()
		if err != nil || !ok {
			return errLease
		}
		found, err := s.reconcile(ctx, fresh, a)
		if err != nil {
			return err
		}
		if found > 0 {
			s.Log.Info("mail arrival reconciliation committed", "source", mode, "arrival_count", found)
			if heartbeat && mode == "imap-idle" {
				missed++
				if missed >= 2 && strategy == "auto" && a.EASURL != "" {
					return errMissingPush
				}
			} else {
				missed = 0
			}
		}
		err = l.Wait(ctx)
		heartbeat = errors.Is(err, mail.ErrHeartbeat)
		if err != nil && !heartbeat {
			return err
		}
	}
	return ctx.Err()
}

type poller struct{ interval time.Duration }

func (p poller) Close()                         {}
func (p poller) Wait(ctx context.Context) error { pause(ctx, p.interval); return ctx.Err() }
func pause(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
