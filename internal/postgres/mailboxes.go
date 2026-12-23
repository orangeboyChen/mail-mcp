package postgres

import (
	"context"
	"crypto/cipher"
	"encoding/json"
	"errors"

	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"gorm.io/gen/field"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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

func (d *Directory) unpack(row mailboxRow) (MailboxRecord, error) {
	rec := MailboxRecord{Enabled: row.Enabled, Version: row.Version}
	body, err := decrypt(d.seal, "mailbox:"+row.ID, row.Encrypted)
	if err != nil || json.Unmarshal(body, &rec.Account) != nil {
		return rec, ErrMailboxStorage
	}
	return rec, nil
}

func mailboxQuery(db *gorm.DB, onlyEnabled bool) *gorm.DB {
	db = db.Model(&mailboxRow{}).Where(Eq("deleted", false))
	if onlyEnabled {
		db = db.Where(Eq("enabled", true))
	}
	return db
}

func (d *Directory) List(ctx context.Context, q *gorm.DB, onlyEnabled bool) ([]MailboxRecord, error) {
	var rows []mailboxRow
	if err := mailboxQuery(q.WithContext(ctx), onlyEnabled).Order(Order("id", false)).Find(&rows).Error; err != nil {
		return nil, ErrMailboxStorage
	}
	records := make([]MailboxRecord, 0, len(rows))
	for _, row := range rows {
		record, err := d.unpack(row)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func (d *Directory) Active(ctx context.Context, q *gorm.DB) ([]mail.Account, error) {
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

func (d *Directory) Get(ctx context.Context, q *gorm.DB, id string, onlyEnabled bool) (MailboxRecord, error) {
	var row mailboxRow
	err := mailboxQuery(q.WithContext(ctx), onlyEnabled).Where(Eq("id", id)).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return MailboxRecord{}, ErrMailboxMissing
	}
	if err != nil {
		return MailboxRecord{}, ErrMailboxStorage
	}
	return d.unpack(row)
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
	return d.write(ctx, func(tx *gorm.DB) error {
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&mailboxImport{Singleton: true})
		if result.Error != nil || result.RowsAffected == 0 {
			return result.Error
		}
		for _, a := range accounts {
			if _, err := d.insert(tx, a, true); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *Directory) insert(tx *gorm.DB, a mail.Account, enabled bool) (MailboxRecord, error) {
	var count int64
	if err := mailboxQuery(tx, false).Count(&count).Error; err != nil {
		return MailboxRecord{}, err
	}
	if count >= 32 {
		return MailboxRecord{}, ErrMailboxLimit
	}
	sealed, err := d.pack(a)
	if err != nil {
		return MailboxRecord{}, err
	}
	row := mailboxRow{ID: a.ID, Encrypted: sealed, Enabled: enabled, Version: 1}
	result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
	if result.Error != nil {
		return MailboxRecord{}, result.Error
	}
	if result.RowsAffected == 0 {
		return MailboxRecord{}, ErrMailboxConflict
	}
	return d.unpack(row)
}

func (d *Directory) Create(ctx context.Context, a mail.Account, enabled bool) (rec MailboxRecord, err error) {
	err = d.write(ctx, func(tx *gorm.DB) error {
		var err error
		rec, err = d.insert(tx, a, enabled)
		return err
	})
	return
}

func (d *Directory) Update(ctx context.Context, a mail.Account, version int64, enabled bool) (rec MailboxRecord, err error) {
	err = d.write(ctx, func(tx *gorm.DB) error {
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
		rec = MailboxRecord{Account: a, Enabled: enabled, Version: version + 1}
		err = tx.Model(&mailboxRow{}).Where(Eq("id", a.ID)).
			Updates(map[string]any{"encrypted": sealed, "enabled": enabled, "version": rec.Version}).Error
		if err != nil {
			return err
		}
		if before.Account.OAuth != a.OAuth {
			if err := tx.Where(Eq("mailbox_id", a.ID)).Delete(&providerToken{}).Error; err != nil {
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
		return detachMailbox(tx, a.ID, principals, folders)
	})
	return
}

func (d *Directory) Delete(ctx context.Context, id string, version int64) error {
	return d.write(ctx, func(tx *gorm.DB) error {
		result := mailboxQuery(tx, false).Where(Eq("id", id), Eq("version", version)).
			Updates(map[string]any{"encrypted": []byte{}, "enabled": false, "deleted": true, "version": version + 1})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return ErrMailboxConflict
		}
		if err := detachMailbox(tx, id, nil, nil); err != nil {
			return err
		}
		for _, model := range []any{&providerToken{}, &confirmationRow{}, &suppressionRow{}} {
			column := "account"
			if _, ok := model.(*providerToken); ok {
				column = "mailbox_id"
			}
			if err := tx.Where(Eq(column, id)).Delete(model).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func detachMailbox(tx *gorm.DB, id string, principals, folders []string) error {
	allowed := tx.Model(&Subscription{}).Where(Eq("principal", principals)).Select("id")
	unauthorized := field.Not(field.ContainsSubQuery([]field.Expr{field.NewString("", "sub_id")}, allowed))
	for _, model := range []any{&outboxRow{}, &targetRow{}} {
		db := tx.Where(Eq("account", id))
		if len(principals) == 0 {
			if err := db.Delete(model).Error; err != nil {
				return err
			}
			continue
		}
		if err := db.Session(&gorm.Session{}).Where(unauthorized).Delete(model).Error; err != nil {
			return err
		}
		if folders != nil {
			if len(folders) > 0 {
				db = db.Not(Eq("folder", folders))
			}
			if err := db.Delete(model).Error; err != nil {
				return err
			}
		}
	}

	return nil
}

func (d *Directory) write(ctx context.Context, run func(*gorm.DB) error) error {
	err := d.store.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := Lock(tx, "mailbox-directory"); err != nil {
			return err
		}
		return run(tx)
	})
	if err == nil || errors.Is(err, ErrMailboxMissing) || errors.Is(err, ErrMailboxConflict) || errors.Is(err, ErrMailboxLimit) {
		return err
	}
	return ErrMailboxStorage
}

func (d *Directory) LockEnabled(ctx context.Context, tx *gorm.DB, id string) (MailboxRecord, error) {
	return d.Get(ctx, tx.Clauses(clause.Locking{Strength: "SHARE"}), id, true)
}
