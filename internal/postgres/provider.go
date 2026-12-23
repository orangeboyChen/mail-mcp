package postgres

import (
	"context"
	"crypto/cipher"
	"errors"

	"github.com/jackc/pgx/v5"
)

var ErrProviderStore = errors.New("mailbox OAuth storage unavailable")

type ProviderVault struct {
	store *Store
	seal  cipher.AEAD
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
func (v *ProviderVault) Update(ctx context.Context, key string, apply func([]byte) ([]byte, error)) error {
	var operationError error
	err := pgx.BeginFunc(ctx, v.store.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,89))", key); err != nil {
			return err
		}
		var sealed, plain []byte
		err := tx.QueryRow(ctx, "SELECT credential FROM mail_mcp_provider_tokens WHERE account_key=$1", key).Scan(&sealed)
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
			return nil
		}
		sealed, err = encrypt(v.seal, key, next)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO mail_mcp_provider_tokens (account_key,credential) VALUES($1,$2)
		 ON CONFLICT(account_key) DO UPDATE SET credential=excluded.credential`, key, sealed)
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
