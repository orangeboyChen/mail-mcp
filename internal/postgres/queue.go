package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"gorm.io/gen/field"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Watch struct {
	Target
	Epoch, Next uint32
	Owner       string
}

type AuthTarget struct {
	Target
	mcpauth.Identity
}

func (s *Store) Targets(ctx context.Context) ([]AuthTarget, error) {
	return readTargets(ctx, s.DB)
}

func readTargets(ctx context.Context, q *gorm.DB) ([]AuthTarget, error) {
	var out []AuthTarget
	q = q.WithContext(ctx)
	targets := (targetRow{}).TableName()
	const sub = "Subscription"
	active := q.Where(clause.Gt{Column: clause.Column{Table: sub, Name: "expires"}, Value: DatabaseNow()})
	columns := clause.Select{Distinct: true, Columns: []clause.Column{
		{Table: targets, Name: "account"}, {Table: targets, Name: "folder"},
		{Table: sub, Name: "principal"}, {Table: sub, Name: "grant_id", Alias: "grant"},
	}}
	err := q.Model(&targetRow{}).InnerJoins(sub, active).Clauses(columns).Find(&out).Error
	return out, err
}

var ErrWatcherCapacity = errors.New("mail watcher capacity exceeded")

func (s *Store) CheckWatcherCapacity(ctx context.Context, tx *gorm.DB, limit int) error {
	if err := Lock(tx, "watcher-capacity"); err != nil {
		return err
	}
	targets, err := readTargets(ctx, tx)
	if err != nil {
		return err
	}
	checked := map[mcpauth.Identity]bool{}
	unique := map[Target]struct{}{}
	for _, t := range targets {
		if _, ok := unique[t.Target]; ok {
			continue
		}
		active, known := checked[t.Identity]
		if !known {
			active, err = s.ActiveTx(ctx, tx, t.Identity)
			if err != nil {
				return err
			}
			checked[t.Identity] = active
		}
		if active {
			unique[t.Target] = struct{}{}
			if len(unique) > limit {
				return ErrWatcherCapacity
			}
		}
	}
	return nil
}

func targetQuery(db *gorm.DB, t Target) *gorm.DB {
	return db.Where(Eq("account", t.Account), Eq("folder", t.Folder))
}

func databaseTime(db *gorm.DB) (time.Time, error) {
	var now time.Time
	query := db.Model(&transactionLock{}).Where(Eq("key", "schema")).
		Clauses(clause.Select{Expression: DatabaseNow()})
	err := query.Take(&now).Error
	return now, err
}

func (s *Store) Lease(ctx context.Context, t Target, owner string, duration time.Duration) (Watch, bool, error) {
	w := Watch{Target: t, Owner: owner}
	db := s.DB.WithContext(ctx)
	now, err := databaseTime(db)
	if err != nil {
		return w, false, err
	}
	row := checkpointRow{Account: t.Account, Folder: t.Folder, NextUID: 1, Owner: owner, LeaseUntil: now.Add(duration)}
	opts := clause.OnConflict{
		Columns:   []clause.Column{{Name: "account"}, {Name: "folder"}},
		DoUpdates: clause.AssignmentColumns([]string{"owner", "lease_until"}),
		Where: clause.Where{Exprs: []clause.Expression{clause.Or(
			clause.Lte{Column: clause.Column{Table: row.TableName(), Name: "lease_until"}, Value: DatabaseNow()},
			clause.Eq{Column: clause.Column{Table: row.TableName(), Name: "owner"}, Value: owner})}},
	}
	result := db.Clauses(opts, clause.Returning{Columns: []clause.Column{{Name: "epoch"}, {Name: "next_uid"}}}).Create(&row)
	w.Epoch, w.Next = row.Epoch, row.NextUID
	return w, result.RowsAffected > 0 && result.Error == nil, result.Error
}

func (s *Store) Release(ctx context.Context, w Watch) {
	_ = targetQuery(s.DB.WithContext(ctx).Model(&checkpointRow{}), w.Target).Where(Eq("owner", w.Owner)).
		Updates(map[string]any{"owner": "", "lease_until": time.Unix(0, 0).UTC()}).Error
}

func (s *Store) Checkpoint(ctx context.Context, w Watch, fn func(*gorm.DB) (uint32, uint32, error)) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var row checkpointRow
		db := targetQuery(tx.Model(&checkpointRow{}), w.Target)
		err := db.Session(&gorm.Session{}).Select("account").Where(Eq("owner", w.Owner), Eq("epoch", w.Epoch), Eq("next_uid", w.Next),
			clause.Gt{Column: "lease_until", Value: DatabaseNow()}).Clauses(clause.Locking{Strength: "UPDATE"}).Take(&row).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return errors.New("checkpoint lease or generation changed")
		}
		if err != nil {
			return err
		}
		epoch, next, err := fn(tx)
		if err != nil {
			return err
		}
		return db.Updates(map[string]any{"epoch": epoch, "next_uid": next}).Error
	})
}

func (s *Store) Baselines(ctx context.Context, tx *gorm.DB, w Watch, epoch, next uint32) (uint32, error) {
	db := targetQuery(tx.WithContext(ctx).Model(&targetRow{}), w.Target)
	if w.Epoch != 0 {
		err := db.Where(clause.Neq{Column: "epoch", Value: epoch}).Updates(map[string]any{"epoch": epoch, "first_uid": next}).Error
		return next, err
	}
	active := tx.Model(&Subscription{}).Select("id").Where(clause.Gt{Column: "expires", Value: DatabaseNow()})
	var row targetRow
	err := db.Where(Eq("epoch", epoch), field.ContainsSubQuery([]field.Expr{field.NewString("", "sub_id")}, active)).
		Select("first_uid").Order(Order("first_uid", false)).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return next, nil
	}
	return row.FirstUID, err
}

func (s *Store) Eligible(ctx context.Context, tx *gorm.DB, w Watch, last uint32) ([]Subscription, error) {
	db := tx.WithContext(ctx)
	eligible := targetQuery(db.Model(&targetRow{}), w.Target).Where(Eq("epoch", w.Epoch), clause.Lte{Column: "first_uid", Value: last}).
		Select("sub_id")
	var subs []Subscription
	err := db.Where(field.ContainsSubQuery([]field.Expr{field.NewString("", "id")}, eligible)).
		Where(clause.Gt{Column: "expires", Value: DatabaseNow()}).Find(&subs).Error
	return subs, err
}

func (s *Store) FirstUID(ctx context.Context, tx *gorm.DB, sub string, w Watch) (uint32, error) {
	var row targetRow
	err := targetQuery(tx.WithContext(ctx), w.Target).Where(Eq("sub_id", sub)).Select("first_uid").Take(&row).Error
	return row.FirstUID, err
}

func (s *Store) Enqueue(ctx context.Context, tx *gorm.DB, sub, account, folder, event string, body []byte) error {
	db := tx.WithContext(ctx)
	var subscription Subscription
	err := db.Select("id").Where(Eq("id", sub), clause.Gt{Column: "expires", Value: DatabaseNow()}).
		Clauses(clause.Locking{Strength: "KEY SHARE"}).Take(&subscription).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	// Use the same clock that determines when a worker can claim the row.
	now, err := databaseTime(tx.WithContext(ctx))
	if err != nil {
		return err
	}
	return db.Clauses(clause.OnConflict{DoNothing: true}).Create(&outboxRow{
		SubID: sub, Account: account, Folder: folder, EventID: event, Body: body, Created: now, NextAttempt: now}).Error
}

type Delivery struct {
	Subscription
	EventID, Account, Folder string
	Body                     []byte
	Created                  time.Time
	Attempts                 int
}

func (s *Store) Deliver(ctx context.Context, fn func(*gorm.DB, Delivery) error) (bool, error) {
	worked := false
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var row outboxRow
		err := tx.InnerJoins("Subscription").Where(clause.Lte{Column: clause.Column{Table: row.TableName(), Name: "next_attempt"}, Value: DatabaseNow()}).
			Order(Order("next_attempt", false)).Order(Order("event_id", false)).
			Clauses(clause.Locking{Strength: "UPDATE", Table: clause.Table{Name: "Subscription"}, Options: "SKIP LOCKED"}).Take(&row).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		worked = true
		return fn(tx, Delivery{Subscription: *row.Subscription, EventID: row.EventID, Account: row.Account, Folder: row.Folder,
			Body: row.Body, Created: row.Created, Attempts: int(row.Attempts)})
	})
	return worked, err
}

func (s *Store) Finish(ctx context.Context, tx *gorm.DB, d Delivery, delay time.Duration) error {
	db := tx.WithContext(ctx).Where(Eq("sub_id", d.ID), Eq("event_id", d.EventID))
	if delay > 0 {
		now, err := databaseTime(tx.WithContext(ctx))
		if err != nil {
			return err
		}
		return db.Model(&outboxRow{}).Updates(map[string]any{"attempts": d.Attempts + 1, "next_attempt": now.Add(delay)}).Error
	}
	return db.Delete(&outboxRow{}).Error
}

// Postpone retries after an authorization service outage without consuming a
// callback attempt.
func (s *Store) Postpone(ctx context.Context, tx *gorm.DB, d Delivery, delay time.Duration) error {
	now, err := databaseTime(tx.WithContext(ctx))
	if err != nil {
		return err
	}
	return tx.WithContext(ctx).Model(&outboxRow{}).Where(Eq("sub_id", d.ID), Eq("event_id", d.EventID)).
		Update("next_attempt", now.Add(delay)).Error
}

func (s *Store) QueueStats(ctx context.Context) (subscriptions, queue int, lag float64, err error) {
	db := s.DB.WithContext(ctx)
	var count int64
	if err = db.Model(&Subscription{}).Where(clause.Gt{Column: "expires", Value: DatabaseNow()}).Count(&count).Error; err != nil {
		return
	}
	subscriptions = int(count)
	if err = db.Model(&outboxRow{}).Count(&count).Error; err != nil {
		return
	}
	queue = int(count)
	var oldest outboxRow
	err = db.Select("created").Order(Order("created", false)).Take(&oldest).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = nil
	} else if err == nil {
		lag = time.Since(oldest.Created).Seconds()
	}
	return
}

func (s *Store) LockTarget(ctx context.Context, tx *gorm.DB, t Target) error {
	db := tx.WithContext(ctx)
	row := checkpointRow{Account: t.Account, Folder: t.Folder, NextUID: 1, LeaseUntil: time.Unix(0, 0).UTC()}
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
		return err
	}
	return targetQuery(db, t).Select("account").Clauses(clause.Locking{Strength: "UPDATE"}).Take(&row).Error
}

func (s *Store) ExistingTargets(ctx context.Context, tx *gorm.DB, id string) (map[Target]bool, error) {
	var rows []targetRow
	err := tx.WithContext(ctx).Where(Eq("sub_id", id)).Select("account", "folder").Find(&rows).Error
	out := make(map[Target]bool, len(rows))
	for _, row := range rows {
		out[Target{row.Account, row.Folder}] = true
	}
	return out, err
}

type TargetSubscription struct {
	ID, Principal, Folder string
}

func (s *Store) MissingTargets(ctx context.Context, account string, folders []string) ([]TargetSubscription, error) {
	var subs []Subscription
	err := s.DB.WithContext(ctx).Select("id", "principal", "filters").Where(clause.Gt{Column: "expires", Value: DatabaseNow()}).Find(&subs).Error
	if err != nil {
		return nil, err
	}
	var existing []targetRow
	err = s.DB.WithContext(ctx).Where(Eq("account", account), Eq("folder", folders)).Select("sub_id", "folder").Find(&existing).Error
	if err != nil {
		return nil, err
	}
	seen := make(map[[2]string]bool, len(existing))
	for _, row := range existing {
		seen[[2]string{row.SubID, row.Folder}] = true
	}
	var out []TargetSubscription
	for _, sub := range subs {
		var filter struct{ Account, Folder string }
		if err := json.Unmarshal(sub.Filters, &filter); err != nil {
			return nil, err
		}
		if filter.Account != "" && filter.Account != account {
			continue
		}
		for _, folder := range folders {
			if (filter.Folder == "" || filter.Folder == folder) && !seen[[2]string{sub.ID, folder}] {
				out = append(out, TargetSubscription{sub.ID, sub.Principal, folder})
			}
		}
	}
	return out, nil
}
