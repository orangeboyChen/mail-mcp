package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/orangeboyChen/mail-mcp/internal/gateway"
)

type Watch struct {
	Target
	Epoch, Next uint32
	Owner       string
}

type AuthTarget struct {
	Target
	gateway.Identity
}

func (s *Store) Targets(ctx context.Context) ([]AuthTarget, error) {
	return readTargets(ctx, s.Pool)
}

func readTargets(ctx context.Context, q Query) ([]AuthTarget, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT t.account,t.folder,s.principal,s.grant_id
		FROM mail_mcp_targets t JOIN mail_mcp_subscriptions s ON s.id=t.sub_id WHERE s.expires>clock_timestamp()`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuthTarget, error) {
		var t AuthTarget
		err := row.Scan(&t.Account, &t.Folder, &t.Principal, &t.Grant)
		return t, err
	})
}

var ErrWatcherCapacity = errors.New("mail watcher capacity exceeded")

// CheckWatcherCapacity runs after the tentative target writes. A transaction
// holding the admission lock must commit or roll back without further writes.
func (s *Store) CheckWatcherCapacity(ctx context.Context, tx pgx.Tx, limit int) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(4227149983)"); err != nil {
		return err
	}
	targets, err := readTargets(ctx, tx)
	if err != nil {
		return err
	}
	checked := map[gateway.Identity]bool{}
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

func (s *Store) Lease(ctx context.Context, t Target, owner string, duration time.Duration) (Watch, bool, error) {
	w := Watch{Target: t, Owner: owner}
	err := s.Pool.QueryRow(ctx, `INSERT INTO mail_mcp_checkpoints(account,folder,owner,lease_until)
	VALUES ($1,$2,$3,clock_timestamp()+$4::bigint*interval '1 millisecond')
	ON CONFLICT(account,folder) DO UPDATE SET owner=excluded.owner,lease_until=excluded.lease_until
	WHERE mail_mcp_checkpoints.lease_until<=clock_timestamp() OR mail_mcp_checkpoints.owner=$3
	RETURNING epoch,next_uid`, t.Account, t.Folder, owner, duration.Milliseconds()).Scan(&w.Epoch, &w.Next)
	if errors.Is(err, pgx.ErrNoRows) {
		return w, false, nil
	}
	return w, err == nil, err
}

func (s *Store) Release(ctx context.Context, w Watch) {
	_, _ = s.Pool.Exec(ctx, `UPDATE mail_mcp_checkpoints SET owner='',lease_until='-infinity'
		WHERE account=$1 AND folder=$2 AND owner=$3`, w.Account, w.Folder, w.Owner)
}

func (s *Store) Checkpoint(ctx context.Context, w Watch, fn func(pgx.Tx) (uint32, uint32, error)) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var valid bool
		err := tx.QueryRow(ctx, `SELECT owner=$3 AND lease_until>clock_timestamp() AND epoch=$4 AND next_uid=$5
			FROM mail_mcp_checkpoints WHERE account=$1 AND folder=$2 FOR UPDATE`, w.Account, w.Folder, w.Owner, w.Epoch, w.Next).Scan(&valid)
		if err != nil {
			return err
		}
		if !valid {
			return errors.New("checkpoint lease or generation changed")
		}
		epoch, next, err := fn(tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE mail_mcp_checkpoints SET epoch=$3,next_uid=$4 WHERE account=$1 AND folder=$2`, w.Account, w.Folder, epoch, next)
		return err
	})
}

func (s *Store) Baselines(ctx context.Context, tx pgx.Tx, w Watch, epoch, next uint32) (uint32, error) {
	if w.Epoch != 0 {
		_, err := tx.Exec(ctx, `UPDATE mail_mcp_targets SET epoch=$3,first_uid=$4 WHERE account=$1 AND folder=$2 AND epoch<>$3`, w.Account, w.Folder, epoch, next)
		return next, err
	}
	err := tx.QueryRow(ctx, `SELECT COALESCE(min(t.first_uid),$4) FROM mail_mcp_targets t JOIN mail_mcp_subscriptions s ON s.id=t.sub_id
	  WHERE t.account=$1 AND t.folder=$2 AND t.epoch=$3 AND s.expires>clock_timestamp()`, w.Account, w.Folder, epoch, next).Scan(&next)
	return next, err
}

func (s *Store) Eligible(ctx context.Context, tx pgx.Tx, w Watch, last uint32) ([]Subscription, error) {
	rows, err := tx.Query(ctx, `SELECT s.id,s.principal,s.grant_id,s.filters,s.url,s.secret,s.previous_secret,s.rotation_until,s.verified_until,s.expires
	FROM mail_mcp_subscriptions s JOIN mail_mcp_targets t ON t.sub_id=s.id
	WHERE t.account=$1 AND t.folder=$2 AND t.epoch=$3 AND t.first_uid<=$4 AND s.expires>clock_timestamp()`, w.Account, w.Folder, w.Epoch, last)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Subscription, error) { return scanSub(row) })
}

func (s *Store) FirstUID(ctx context.Context, tx pgx.Tx, sub string, w Watch) (uint32, error) {
	var n uint32
	err := tx.QueryRow(ctx, "SELECT first_uid FROM mail_mcp_targets WHERE sub_id=$1 AND account=$2 AND folder=$3", sub, w.Account, w.Folder).Scan(&n)
	return n, err
}

func (s *Store) Enqueue(ctx context.Context, tx pgx.Tx, sub, account, event string, body []byte) error {
	_, err := tx.Exec(ctx, `INSERT INTO mail_mcp_outbox(sub_id,event_id,account,body)
	 SELECT id,$3,$2,$4 FROM mail_mcp_subscriptions WHERE id=$1 AND expires>clock_timestamp()
	 ON CONFLICT DO NOTHING`, sub, account, event, body)
	return err
}

type Delivery struct {
	Subscription
	EventID, Account, Folder string
	Body                     []byte
	Created                  time.Time
	Attempts                 int
}

func (s *Store) Deliver(ctx context.Context, fn func(pgx.Tx, Delivery) error) (bool, error) {
	worked := false
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		sub, err := scanSub(tx.QueryRow(ctx, `SELECT `+subscriptionColumns+` FROM mail_mcp_subscriptions s
			WHERE EXISTS (SELECT 1 FROM mail_mcp_outbox o WHERE o.sub_id=s.id AND o.next_attempt<=clock_timestamp())
			ORDER BY (SELECT min(o.next_attempt) FROM mail_mcp_outbox o WHERE o.sub_id=s.id)
			LIMIT 1 FOR UPDATE SKIP LOCKED`))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		d := Delivery{Subscription: sub}
		err = tx.QueryRow(ctx, `SELECT event_id,account,COALESCE(convert_from(body, 'UTF8')::jsonb #>> '{data,folder}', ''),body,created,attempts FROM mail_mcp_outbox WHERE sub_id=$1 AND next_attempt<=clock_timestamp()
		ORDER BY next_attempt,event_id LIMIT 1`, sub.ID).Scan(&d.EventID, &d.Account, &d.Folder, &d.Body, &d.Created, &d.Attempts)
		if err != nil {
			return err
		}
		worked = true
		return fn(tx, d)
	})
	return worked, err
}

func (s *Store) Finish(ctx context.Context, tx pgx.Tx, d Delivery, delay time.Duration) error {
	if delay > 0 {
		_, err := tx.Exec(ctx, `UPDATE mail_mcp_outbox SET attempts=attempts+1,next_attempt=clock_timestamp()+$3::bigint*interval '1 millisecond'
			WHERE sub_id=$1 AND event_id=$2`, d.ID, d.EventID, delay.Milliseconds())
		return err
	}
	_, err := tx.Exec(ctx, "DELETE FROM mail_mcp_outbox WHERE sub_id=$1 AND event_id=$2", d.ID, d.EventID)
	return err
}

func (s *Store) QueueStats(ctx context.Context) (subscriptions, queue int, lag float64, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mail_mcp_subscriptions WHERE expires>clock_timestamp()),
	 count(*),COALESCE(extract(epoch from clock_timestamp()-min(created)),0) FROM mail_mcp_outbox`).Scan(&subscriptions, &queue, &lag)
	return
}

func (s *Store) LockTarget(ctx context.Context, tx pgx.Tx, t Target) error {
	if _, err := tx.Exec(ctx, `INSERT INTO mail_mcp_checkpoints(account,folder) VALUES($1,$2) ON CONFLICT DO NOTHING`, t.Account, t.Folder); err != nil {
		return err
	}
	var found string
	return tx.QueryRow(ctx, `SELECT account FROM mail_mcp_checkpoints WHERE account=$1 AND folder=$2 FOR UPDATE`, t.Account, t.Folder).Scan(&found)
}

func (s *Store) ExistingTargets(ctx context.Context, tx pgx.Tx, id string) (map[Target]bool, error) {
	rows, err := tx.Query(ctx, "SELECT account,folder FROM mail_mcp_targets WHERE sub_id=$1", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[Target]bool{}
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.Account, &t.Folder); err != nil {
			return nil, err
		}
		out[t] = true
	}
	return out, rows.Err()
}

func (s *Store) ActiveTx(ctx context.Context, tx pgx.Tx, id gateway.Identity) (bool, error) {
	return s.active(ctx, tx, id)
}

type TargetSubscription struct {
	ID, Principal, Folder string
}

func (s *Store) MissingTargets(ctx context.Context, account string, folders []string) ([]TargetSubscription, error) {
	rows, err := s.Pool.Query(ctx, `SELECT s.id,s.principal,f.folder
		FROM mail_mcp_subscriptions s
		CROSS JOIN unnest($2::text[]) f(folder)
		WHERE s.expires>clock_timestamp()
		  AND COALESCE(s.filters->>'account',$1)=$1 AND COALESCE(s.filters->>'folder',f.folder)=f.folder
		  AND NOT EXISTS (
		    SELECT 1 FROM mail_mcp_targets t WHERE t.sub_id=s.id AND t.account=$1 AND t.folder=f.folder
		  )`, account, folders)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (TargetSubscription, error) {
		var sub TargetSubscription
		err := row.Scan(&sub.ID, &sub.Principal, &sub.Folder)
		return sub, err
	})
}
