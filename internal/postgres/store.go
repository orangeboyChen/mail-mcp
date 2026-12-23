package postgres

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/gateway"
	"gorm.io/driver/postgres"
	"gorm.io/gen/field"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

type Store struct {
	DB               *gorm.DB
	pool             *sql.DB
	issuer, resource string
	direct           gateway.Identity
	seal             cipher.AEAD
}

func connect(ctx context.Context, url string) (*gorm.DB, error) {
	db, err := gorm.Open(postgres.Open(url), &gorm.Config{DisableAutomaticPing: true,
		Logger: logger.Default.LogMode(logger.Silent), NowFunc: func() time.Time { return time.Now().UTC() }})
	if err != nil {
		return nil, errors.New("invalid PostgreSQL configuration")
	}
	return db.WithContext(ctx), nil
}

func Open(ctx context.Context, url string, max int, key []byte, issuer, resource string, direct gateway.Identity) (*Store, error) {
	db, err := connect(ctx, url)
	if err != nil {
		return nil, err
	}
	pool, err := db.DB()
	if err != nil {
		return nil, errors.New("cannot initialize PostgreSQL pool")
	}
	pool.SetMaxOpenConns(max)
	pool.SetMaxIdleConns(max)
	s := &Store{DB: db.WithContext(context.Background()), pool: pool, issuer: issuer, resource: resource, direct: direct}
	if err := migrate(db); err != nil {
		pool.Close()
		return nil, errors.New("cannot migrate PostgreSQL schema")
	}
	if len(key) != 0 {
		s.seal, err = makeSeal(key)
		if err != nil {
			pool.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) Close() error                   { return s.pool.Close() }
func (s *Store) Ping(ctx context.Context) error { return s.pool.PingContext(ctx) }

func migrate(db *gorm.DB) error {
	m := db.Migrator()
	if !m.HasTable(&transactionLock{}) {
		if err := m.CreateTable(&transactionLock{}); err != nil && !m.HasTable(&transactionLock{}) {
			return err
		}
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := Lock(tx, "schema"); err != nil {
			return err
		}
		return tx.AutoMigrate(&Subscription{}, &targetRow{}, &checkpointRow{}, &outboxRow{},
			&suppressionRow{}, &confirmationRow{}, &providerToken{}, &mailboxRow{}, &mailboxImport{},
			&AdminBootstrap{}, &AdminPasskey{}, &AdminSession{}, &AdminFlow{})
	})
}

func Lock(tx *gorm.DB, key string) error {
	row := transactionLock{Key: key}
	if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
		return err
	}
	return tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where(Eq("key", key)).Take(&row).Error
}

// Bucket partitioning bounds the number of durable lock rows under repeated requests.
func lockBucket(kind, key string) string {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(key))
	return fmt.Sprintf("%s/%d", kind, hash.Sum32()%256)
}

// DatabaseNow returns the PostgreSQL transaction time as a typed query expression.
func DatabaseNow() clause.Expression { return field.Time{}.Now() }

func Eq(column string, value any) clause.Eq {
	return clause.Eq{Column: clause.Column{Name: column}, Value: value}
}

func Order(column string, descending bool) clause.OrderByColumn {
	return clause.OrderByColumn{Column: clause.Column{Name: column}, Desc: descending}
}

func Exists(db *gorm.DB, model any) (bool, error) {
	var n int64
	err := db.Model(model).Limit(1).Count(&n).Error
	return n != 0, err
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
	return s.ActiveTx(ctx, s.DB, id)
}

func (s *Store) ActiveTx(ctx context.Context, tx *gorm.DB, id gateway.Identity) (bool, error) {
	if id.Grant == "" {
		return false, nil
	}
	if id.Principal == s.direct.Principal && s.direct.Grant != "" && gateway.CredentialEqual(id.Grant, s.direct.Grant) {
		return true, nil
	}
	if s.issuer == "" {
		return false, nil
	}
	return Exists(tx.WithContext(ctx).Where(OAuthGrant{ID: id.Grant, Subject: id.Principal, Issuer: s.issuer, Resource: s.resource}).
		Where(clause.Gt{Column: "expires_at", Value: DatabaseNow()}), &OAuthGrant{})
}

func InstallGrantView(ctx context.Context, url string) error {
	db, err := connect(ctx, url)
	if err != nil {
		return err
	}
	pool, err := db.DB()
	if err != nil {
		return err
	}
	defer pool.Close()
	query := db.Table("token_families").Select("id", "subject", "issuer", "resource", "expires_at").Where(Eq("revoked", false))
	return db.Migrator().CreateView((OAuthGrant{}).TableName(), gorm.ViewOption{Query: query, Replace: true})
}

type Target struct{ Account, Folder string }

type Baseline struct {
	Target
	Epoch, First uint32
}

func (s Subscription) Identity() gateway.Identity {
	return gateway.Identity{Principal: s.Principal, Grant: s.Grant}
}

func (s *Store) Subscription(ctx context.Context, tx *gorm.DB, id string) (Subscription, error) {
	var sub Subscription
	err := tx.WithContext(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).Where(Eq("id", id)).Take(&sub).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Subscription{}, nil
	}
	return sub, err
}

func (s *Store) PutSubscription(ctx context.Context, tx *gorm.DB, sub Subscription, targets []Baseline, reset bool) error {
	if reset {
		if err := s.Unsubscribe(ctx, tx, sub.ID); err != nil {
			return err
		}
	}
	conflict := clause.OnConflict{Columns: []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{"grant_id", "secret", "previous_secret", "rotation_until", "verified_until", "expires"})}
	if err := tx.WithContext(ctx).Clauses(conflict).Create(&sub).Error; err != nil {
		return err
	}
	return s.AddTargets(ctx, tx, sub.ID, targets)
}

func (s *Store) AddTargets(ctx context.Context, tx *gorm.DB, id string, targets []Baseline) error {
	for _, t := range targets {
		row := targetRow{SubID: id, Account: t.Account, Folder: t.Folder, Epoch: t.Epoch, FirstUID: t.First}
		if err := tx.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Unsubscribe(ctx context.Context, tx *gorm.DB, id string) error {
	return tx.WithContext(ctx).Where(Eq("id", id)).Delete(&Subscription{}).Error
}

func (s *Store) SubscriptionTx(ctx context.Context, id string, fn func(*gorm.DB) error) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := Lock(tx, lockBucket("subscription", id)); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s *Store) Verified(ctx context.Context, tx *gorm.DB, id gateway.Identity, url string) ([]Subscription, error) {
	var subs []Subscription
	err := tx.WithContext(ctx).Where(Subscription{Principal: id.Principal, URL: url}).
		Where(clause.Gt{Column: "verified_until", Value: DatabaseNow()}, clause.Gt{Column: "expires", Value: DatabaseNow()}).Limit(100).Find(&subs).Error
	return subs, err
}

func (s *Store) Clean(ctx context.Context) error {
	now := time.Now().UTC()
	db := s.DB.WithContext(ctx)
	for _, item := range []struct {
		model  any
		column string
		cutoff time.Time
	}{
		{&Subscription{}, "expires", now},
		{&confirmationRow{}, "created", now.Add(-30 * 24 * time.Hour)},
		{&suppressionRow{}, "expires", now},
	} {
		if err := db.Where(clause.Lte{Column: item.column, Value: item.cutoff}).Delete(item.model).Error; err != nil {
			return err
		}
	}
	return db.Model(&Subscription{}).Where(clause.Lte{Column: "rotation_until", Value: now}).
		Updates(map[string]any{"previous_secret": nil, "rotation_until": nil}).Error
}

func (s *Store) Suppress(ctx context.Context, account, id string) error {
	hash := sha256.Sum256([]byte(id))
	row := suppressionRow{Account: account, MessageHash: hash[:], Expires: time.Now().UTC().Add(7 * 24 * time.Hour)}
	return s.DB.WithContext(ctx).Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "account"}, {Name: "message_hash"}},
		DoUpdates: clause.AssignmentColumns([]string{"expires"})}).Create(&row).Error
}

func (s *Store) Suppressed(ctx context.Context, tx *gorm.DB, account, id string) (bool, error) {
	if id == "" {
		return false, nil
	}
	hash := sha256.Sum256([]byte(id))
	return Exists(tx.WithContext(ctx).Where(suppressionRow{Account: account, MessageHash: hash[:]}).
		Where(clause.Gt{Column: "expires", Value: DatabaseNow()}), &suppressionRow{})
}
