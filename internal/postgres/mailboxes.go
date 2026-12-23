package postgres

import (
	"context"
	"crypto/cipher"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
)

var (
	ErrMailboxMissing  = errors.New("mailbox is unavailable")
	ErrMailboxConflict = errors.New("mailbox changed or its ID has already been used")
	ErrMailboxLimit    = errors.New("the mailbox limit of 32 has been reached")
	ErrMailboxStorage  = errors.New("mailbox configuration storage unavailable")
)

type MailboxRecord struct {
	Account mail.Account
	Enabled bool
	Version int64
}

type Directory struct {
	store *Store
	seal  cipher.AEAD
}

func NewDirectory(store *Store, key []byte) (*Directory, error) {
	if store == nil || len(key) != 32 {
		return nil, ErrMailboxStorage
	}
	seal, err := makeSeal(key)
	if err != nil {
		return nil, ErrMailboxStorage
	}
	return &Directory{store: store, seal: seal}, nil
}

func (d *Directory) scan(row pgx.Row) (MailboxRecord, error) {
	var rec MailboxRecord
	var id string
	var sealed []byte
	err := row.Scan(&id, &sealed, &rec.Enabled, &rec.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return rec, ErrMailboxMissing
	}
	if err != nil {
		return rec, ErrMailboxStorage
	}
	body, err := decrypt(d.seal, "mailbox:"+id, sealed)
	if err != nil || json.Unmarshal(body, &rec.Account) != nil {
		return rec, ErrMailboxStorage
	}
	return rec, nil
}

const mailboxColumns = "id,encrypted,enabled,version"

func (d *Directory) List(ctx context.Context, q Query, onlyEnabled bool) ([]MailboxRecord, error) {
	rows, err := q.Query(ctx, "SELECT "+mailboxColumns+" FROM mail_mcp_mailboxes WHERE NOT deleted AND (enabled OR NOT $1) ORDER BY id", onlyEnabled)
	if err != nil {
		return nil, ErrMailboxStorage
	}
	records, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MailboxRecord, error) { return d.scan(row) })
	if err != nil {
		return nil, ErrMailboxStorage
	}
	return records, nil
}

func (d *Directory) Active(ctx context.Context, q Query) ([]mail.Account, error) {
	records, err := d.List(ctx, q, true)
	if err != nil {
		return nil, err
	}
	accounts := make([]mail.Account, 0, len(records))
	for _, r := range records {
		accounts = append(accounts, r.Account)
	}
	return accounts, nil
}

func (d *Directory) Get(ctx context.Context, q Query, id string, onlyEnabled bool) (MailboxRecord, error) {
	return d.scan(q.QueryRow(ctx, "SELECT "+mailboxColumns+" FROM mail_mcp_mailboxes WHERE id=$1 AND NOT deleted AND (enabled OR NOT $2)", id, onlyEnabled))
}

func (d *Directory) pack(a mail.Account) ([]byte, error) {
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, ErrMailboxStorage
	}
	encrypted, err := encrypt(d.seal, "mailbox:"+a.ID, raw)
	if err != nil {
		return nil, ErrMailboxStorage
	}
	return encrypted, nil
}

func (d *Directory) Import(ctx context.Context, accounts []mail.Account) error {
	return d.write(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "INSERT INTO mail_mcp_mailbox_import DEFAULT VALUES ON CONFLICT DO NOTHING")
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		for _, a := range accounts {
			if _, err = d.insert(ctx, tx, a, true); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *Directory) insert(ctx context.Context, tx pgx.Tx, a mail.Account, enabled bool) (MailboxRecord, error) {
	var count int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM mail_mcp_mailboxes WHERE NOT deleted").Scan(&count); err != nil {
		return MailboxRecord{}, err
	}
	if count >= 32 {
		return MailboxRecord{}, ErrMailboxLimit
	}
	sealed, err := d.pack(a)
	if err != nil {
		return MailboxRecord{}, err
	}
	created, err := d.scan(tx.QueryRow(ctx, "INSERT INTO mail_mcp_mailboxes(id,encrypted,enabled) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING "+mailboxColumns, a.ID, sealed, enabled))
	if errors.Is(err, ErrMailboxMissing) {
		err = ErrMailboxConflict
	}
	return created, err
}

func (d *Directory) Create(ctx context.Context, a mail.Account, enabled bool) (rec MailboxRecord, err error) {
	err = d.write(ctx, func(tx pgx.Tx) error {
		var err error
		rec, err = d.insert(ctx, tx, a, enabled)
		return err
	})
	return
}

func (d *Directory) Update(ctx context.Context, a mail.Account, version int64, enabled bool) (rec MailboxRecord, err error) {
	err = d.write(ctx, func(tx pgx.Tx) error {
		before, err := d.Get(ctx, tx, a.ID, false)
		if err != nil {
			return err
		}
		if before.Version != version {
			return ErrMailboxConflict
		}
		sealed, err := d.pack(a)
		if err != nil {
			return err
		}
		rec, err = d.scan(tx.QueryRow(ctx, "UPDATE mail_mcp_mailboxes SET encrypted=$2,enabled=$3,version=version+1 WHERE id=$1 RETURNING "+mailboxColumns, a.ID, sealed, enabled))
		if err != nil {
			return err
		}
		if before.Account.OAuth != a.OAuth {
			if _, err = tx.Exec(ctx, "DELETE FROM mail_mcp_provider_tokens WHERE mailbox_id=$1", a.ID); err != nil {
				return err
			}
		}
		principals := make([]string, 0, len(a.Access))
		if enabled {
			for name := range a.Access {
				principals = append(principals, name)
			}
		}
		var folders []string
		if a.Notifications != nil {
			folders = append([]string{}, a.NotificationFolders("")...)
		}
		return detachMailbox(ctx, tx, a.ID, principals, folders)
	})
	return
}

func (d *Directory) Delete(ctx context.Context, id string, version int64) error {
	return d.write(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE mail_mcp_mailboxes SET encrypted=''::bytea,enabled=false,deleted=true,version=version+1 WHERE id=$1 AND version=$2 AND NOT deleted", id, version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrMailboxConflict
		}
		if err := detachMailbox(ctx, tx, id, []string{}, nil); err != nil {
			return err
		}
		for _, query := range []string{
			"DELETE FROM mail_mcp_provider_tokens WHERE mailbox_id=$1",
			"DELETE FROM mail_mcp_confirmations WHERE account=$1",
			"DELETE FROM mail_mcp_suppressions WHERE account=$1",
		} {
			if _, err := tx.Exec(ctx, query, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func detachMailbox(ctx context.Context, tx pgx.Tx, id string, principals, folders []string) error {
	for _, query := range []string{
		`DELETE FROM mail_mcp_outbox t USING mail_mcp_subscriptions s
			WHERE t.account=$1 AND t.sub_id=s.id AND
			(NOT (s.principal=ANY($2::text[])) OR
			($3::text[] IS NOT NULL AND NOT ((convert_from(t.body,'UTF8')::jsonb #>> '{data,folder}')=ANY($3))))`,
		`DELETE FROM mail_mcp_targets t USING mail_mcp_subscriptions s
			WHERE t.account=$1 AND t.sub_id=s.id AND
			(NOT (s.principal=ANY($2::text[])) OR ($3::text[] IS NOT NULL AND NOT (t.folder=ANY($3))))`,
	} {
		if _, err := tx.Exec(ctx, query, id, principals, folders); err != nil {
			return err
		}
	}
	return nil
}

func (d *Directory) write(ctx context.Context, run func(pgx.Tx) error) error {
	err := pgx.BeginFunc(ctx, d.store.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(4227149982)"); err != nil {
			return err
		}
		return run(tx)
	})
	if err == nil || errors.Is(err, ErrMailboxMissing) || errors.Is(err, ErrMailboxConflict) || errors.Is(err, ErrMailboxLimit) {
		return err
	}
	return ErrMailboxStorage
}

func (d *Directory) LockEnabled(ctx context.Context, tx pgx.Tx, id string) (MailboxRecord, error) {
	return d.scan(tx.QueryRow(ctx, "SELECT "+mailboxColumns+" FROM mail_mcp_mailboxes WHERE id=$1 AND NOT deleted AND enabled FOR SHARE", id))
}
