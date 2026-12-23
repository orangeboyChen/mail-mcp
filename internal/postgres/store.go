package postgres

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/orangeboyChen/mail-mcp/internal/gateway"
)

//go:embed schema.sql
var schema string

type Store struct {
	Pool             *pgxpool.Pool
	issuer, resource string
	direct           gateway.Identity
	seal             cipher.AEAD
}

type Query interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func Open(ctx context.Context, url string, max int, key []byte, issuer, resource string, direct gateway.Identity) (*Store, error) {
	conf, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL configuration")
	}
	conf.MaxConns = int32(max)
	p, err := pgxpool.NewWithConfig(ctx, conf)
	if err != nil {
		return nil, errors.New("cannot initialize PostgreSQL pool")
	}
	s := &Store{Pool: p, issuer: issuer, resource: resource, direct: direct}
	err = pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(4227149981)"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
	if err != nil {
		p.Close()
		return nil, errors.New("cannot migrate PostgreSQL schema")
	}
	if len(key) != 0 {
		s.seal, err = makeSeal(key)
		if err != nil {
			p.Close()
			return nil, err
		}
	}
	return s, nil
}

func makeSeal(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encrypt(seal cipher.AEAD, id string, key []byte) ([]byte, error) {
	if seal == nil {
		return nil, errors.New("encryption unavailable")
	}
	nonce := make([]byte, seal.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return seal.Seal(nonce, nonce, key, []byte(id)), nil
}

func decrypt(seal cipher.AEAD, id string, encrypted []byte) ([]byte, error) {
	if seal == nil || len(encrypted) < seal.NonceSize() {
		return nil, errors.New("invalid stored secret")
	}
	n := seal.NonceSize()
	return seal.Open(nil, encrypted[:n], encrypted[n:], []byte(id))
}

func (s *Store) Encrypt(id string, key []byte) ([]byte, error) {
	return encrypt(s.seal, id, key)
}

func (s *Store) Decrypt(id string, encrypted []byte) ([]byte, error) {
	return decrypt(s.seal, id, encrypted)
}

func (s *Store) Active(ctx context.Context, id gateway.Identity) (bool, error) {
	return s.active(ctx, s.Pool, id)
}

func (s *Store) active(ctx context.Context, q Query, id gateway.Identity) (bool, error) {
	if id.Grant == "" {
		return false, nil
	}
	if id.Principal == s.direct.Principal && s.direct.Grant != "" && gateway.CredentialEqual(id.Grant, s.direct.Grant) {
		return true, nil
	}
	if s.issuer == "" {
		return false, nil
	}
	var ok bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mail_mcp_oauth_grants
		WHERE id=$1 AND subject=$2 AND issuer=$3 AND resource=$4 AND expires_at>clock_timestamp())`,
		id.Grant, id.Principal, s.issuer, s.resource).Scan(&ok)
	return ok, err
}

type Target struct{ Account, Folder string }
type Baseline struct {
	Target
	Epoch, First uint32
}
type Subscription struct {
	ID string
	gateway.Identity
	Filters           json.RawMessage
	URL               string
	Secret, Previous  []byte
	Rotation          *time.Time
	Verified, Expires time.Time
}

const subscriptionColumns = "id,principal,grant_id,filters,url,secret,previous_secret,rotation_until,verified_until,expires"

func scanSub(row pgx.Row) (Subscription, error) {
	var s Subscription
	err := row.Scan(&s.ID, &s.Principal, &s.Grant, &s.Filters, &s.URL, &s.Secret, &s.Previous, &s.Rotation, &s.Verified, &s.Expires)
	return s, err
}

func (s *Store) Subscription(ctx context.Context, tx pgx.Tx, id string) (Subscription, error) {
	sub, err := scanSub(tx.QueryRow(ctx, "SELECT "+subscriptionColumns+" FROM mail_mcp_subscriptions WHERE id=$1 FOR UPDATE", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Subscription{}, nil
	}
	return sub, err
}

func (s *Store) PutSubscription(ctx context.Context, tx pgx.Tx, sub Subscription, targets []Baseline, reset bool) error {
	if reset {
		if _, err := tx.Exec(ctx, "DELETE FROM mail_mcp_subscriptions WHERE id=$1", sub.ID); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO mail_mcp_subscriptions(`+subscriptionColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(id) DO UPDATE SET grant_id=excluded.grant_id,secret=excluded.secret,
		previous_secret=excluded.previous_secret,rotation_until=excluded.rotation_until,verified_until=excluded.verified_until,expires=excluded.expires`,
		sub.ID, sub.Principal, sub.Grant, sub.Filters, sub.URL, sub.Secret, sub.Previous, sub.Rotation, sub.Verified, sub.Expires)
	if err != nil {
		return err
	}
	return s.AddTargets(ctx, tx, sub.ID, targets)
}

func (s *Store) AddTargets(ctx context.Context, tx pgx.Tx, id string, targets []Baseline) error {
	for _, t := range targets {
		if _, err := tx.Exec(ctx, `INSERT INTO mail_mcp_targets(sub_id,account,folder,epoch,first_uid)
		 VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, id, t.Account, t.Folder, t.Epoch, t.First); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Unsubscribe(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, "DELETE FROM mail_mcp_subscriptions WHERE id=$1", id)
	return err
}

func (s *Store) SubscriptionTx(ctx context.Context, id string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,42))", id); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s *Store) Verified(ctx context.Context, tx pgx.Tx, id gateway.Identity, url string) ([]Subscription, error) {
	rows, err := tx.Query(ctx, "SELECT "+subscriptionColumns+` FROM mail_mcp_subscriptions
		WHERE principal=$1 AND url=$2 AND verified_until>clock_timestamp() AND expires>clock_timestamp() LIMIT 100`, id.Principal, url)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Subscription, error) { return scanSub(row) })
}

func (s *Store) Clean(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM mail_mcp_subscriptions WHERE expires<=clock_timestamp();
		DELETE FROM mail_mcp_confirmations WHERE created<clock_timestamp()-interval '30 days';
		DELETE FROM mail_mcp_suppressions WHERE expires<=clock_timestamp();
		UPDATE mail_mcp_subscriptions SET previous_secret=NULL,rotation_until=NULL WHERE rotation_until<=clock_timestamp()`)
	return err
}

func (s *Store) Suppress(ctx context.Context, account, id string) error {
	hash := sha256.Sum256([]byte(id))
	_, err := s.Pool.Exec(ctx, `INSERT INTO mail_mcp_suppressions(account,message_hash) VALUES ($1,$2)
		ON CONFLICT(account,message_hash) DO UPDATE SET expires=excluded.expires`, account, hash[:])
	return err
}

func (s *Store) Suppressed(ctx context.Context, tx pgx.Tx, account, id string) (bool, error) {
	if id == "" {
		return false, nil
	}
	hash := sha256.Sum256([]byte(id))
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mail_mcp_suppressions WHERE account=$1 AND message_hash=$2 AND expires>clock_timestamp())`, account, hash[:]).Scan(&ok)
	return ok, err
}
