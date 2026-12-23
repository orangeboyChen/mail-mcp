package postgres

import (
	"context"
	"crypto/cipher"
	"errors"

	"github.com/jackc/pgx/v5"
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

// Update serializes a mailbox grant across replicas, including when the
// provider invalidates the previous refresh token as part of rotation.
func (v *ProviderVault) Update(ctx context.Context, mailbox, key string, apply func([]byte) ([]byte, error)) error {
	var operationError error
	err := pgx.BeginFunc(ctx, v.store.Pool, func(tx pgx.Tx) error {
		if v.Managed {
			var id string
			if err := tx.QueryRow(ctx, "SELECT id FROM mail_mcp_mailboxes WHERE id=$1 AND NOT deleted FOR SHARE", mailbox).Scan(&id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,89))", key); err != nil {
			return err
		}
		var sealed, plain []byte
		var savedMailbox string
		err := tx.QueryRow(ctx, "SELECT credential,mailbox_id FROM mail_mcp_provider_tokens WHERE account_key=$1", key).Scan(&sealed, &savedMailbox)
		switch {
		case err == nil:
			plain, err = decrypt(v.seal, key, sealed)
			if err != nil {
				return err
			}
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		next, err := apply(plain)
		if err != nil {
			operationError = err
			return err
		}
		if next == nil {
			if savedMailbox == "" && sealed != nil {
				_, err = tx.Exec(ctx, "UPDATE mail_mcp_provider_tokens SET mailbox_id=$2 WHERE account_key=$1", key, mailbox)
				return err
			}
			return nil
		}
		sealed, err = encrypt(v.seal, key, next)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO mail_mcp_provider_tokens (account_key,credential,mailbox_id) VALUES($1,$2,$3)
		 ON CONFLICT(account_key) DO UPDATE SET credential=excluded.credential,mailbox_id=excluded.mailbox_id`, key, sealed, mailbox)
		return err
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
	var found bool
	err := v.store.Pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM mail_mcp_provider_tokens WHERE account_key=$1)", key).Scan(&found)
	if err != nil {
		return false, ErrProviderStore
	}
	return found, nil
}
