package postgres

import (
	"context"
	"crypto/cipher"
	"errors"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrProviderStore = errors.New("mailbox OAuth storage unavailable")

type ProviderVault struct {
	store   *Store
	seal    cipher.AEAD
	Managed bool
}

func NewProviderVault(store *Store, key []byte) (*ProviderVault, error) {
	if store == nil || len(key) != 32 {
		return nil, ErrProviderStore
	}
	seal, err := makeSeal(key)
	if err != nil {
		return nil, ErrProviderStore
	}
	return &ProviderVault{store: store, seal: seal}, nil
}

// Update serializes refresh token rotation across replicas.
func (v *ProviderVault) Update(ctx context.Context, mailbox, key string, apply func([]byte) ([]byte, error)) error {
	var operationError error
	err := v.store.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if v.Managed {
			var row mailboxRow
			err := tx.Select("id").Where(Eq("id", mailbox), Eq("deleted", false)).
				Clauses(clause.Locking{Strength: "SHARE"}).Take(&row).Error
			if err != nil {
				return err
			}
		}
		if err := Lock(tx, lockBucket("provider", key)); err != nil {
			return err
		}
		var row providerToken
		var plain []byte
		err := tx.Where(Eq("account_key", key)).Take(&row).Error
		switch {
		case err == nil:
			plain, err = decrypt(v.seal, key, row.Credential)
			if err != nil {
				return err
			}
		case !errors.Is(err, gorm.ErrRecordNotFound):
			return err
		}
		next, err := apply(plain)
		if err != nil {
			operationError = err
			return err
		}
		if next == nil {
			if row.MailboxID == "" && row.Credential != nil {
				return tx.Model(&row).Update("mailbox_id", mailbox).Error
			}
			return nil
		}
		sealed, err := encrypt(v.seal, key, next)
		if err != nil {
			return err
		}
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "account_key"}},
			DoUpdates: clause.AssignmentColumns([]string{"credential", "mailbox_id"})}).
			Create(&providerToken{AccountKey: key, Credential: sealed, MailboxID: mailbox}).Error
	})
	if operationError != nil {
		return operationError
	}
	if err != nil {
		return ErrProviderStore
	}
	return nil
}

func (v *ProviderVault) Linked(ctx context.Context, key string) (bool, error) {
	found, err := Exists(v.store.DB.WithContext(ctx).Where(Eq("account_key", key)), &providerToken{})
	if err != nil {
		return false, ErrProviderStore
	}
	return found, nil
}
