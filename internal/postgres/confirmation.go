package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Confirmation struct {
	ID, State, Result string
	Created           time.Time
}

func (r confirmationRow) confirmation() Confirmation {
	return Confirmation{ID: r.ID, State: r.State, Result: r.ResultID, Created: r.Created}
}

func (s *Store) Preview(ctx context.Context, id mcpauth.Identity, account, key string, digest, request []byte) (Confirmation, error) {
	now := time.Now().UTC()
	row := confirmationRow{ID: key, Principal: id.Principal, GrantID: id.Grant, Account: account,
		InputHash: digest, RequestHash: request, Created: now, Expires: now.Add(10 * time.Minute), State: "pending"}
	conflict := clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"id"}),
		Where: clause.Where{Exprs: []clause.Expression{
			clause.Eq{Column: clause.Column{Table: row.TableName(), Name: "input_hash"}, Value: clause.Column{Table: "excluded", Name: "input_hash"}},
			clause.Eq{Column: clause.Column{Table: row.TableName(), Name: "grant_id"}, Value: clause.Column{Table: "excluded", Name: "grant_id"}},
		}}}
	result := s.DB.WithContext(ctx).Clauses(conflict, clause.Returning{}).Create(&row)
	if result.Error == nil && result.RowsAffected == 0 {
		return Confirmation{ID: key}, errors.New("idempotency key already used for a different operation")
	}
	return row.confirmation(), result.Error
}

func (s *Store) Claim(ctx context.Context, id mcpauth.Identity, account, key string, digest []byte) (Confirmation, bool, error) {
	var row confirmationRow
	match := confirmationRow{ID: key, Principal: id.Principal, GrantID: id.Grant, Account: account, InputHash: digest}
	db := s.DB.WithContext(ctx)
	result := db.Model(&row).Clauses(clause.Returning{}).Where(match).Where(Eq("state", "pending"),
		clause.Gt{Column: "expires", Value: DatabaseNow()}).Update("state", "uncertain")
	if result.RowsAffected > 0 || result.Error != nil {
		return row.confirmation(), result.Error == nil, result.Error
	}
	err := db.Where(match).Where(clause.Neq{Column: "state", Value: "pending"}).Take(&row).Error
	return row.confirmation(), false, confirmationError(err)
}

func (s *Store) Complete(ctx context.Context, key, state, result string) error {
	return s.DB.WithContext(ctx).Model(&confirmationRow{}).Where(Eq("id", key), Eq("state", "uncertain")).
		Updates(map[string]any{"state": state, "result_id": result}).Error
}

func (s *Store) ConfirmationStatus(ctx context.Context, id mcpauth.Identity, account, key string, digest []byte) (Confirmation, error) {
	var row confirmationRow
	err := s.DB.WithContext(ctx).Where(confirmationRow{ID: key, Principal: id.Principal, GrantID: id.Grant, Account: account, RequestHash: digest}).
		Where(clause.Or(clause.Neq{Column: "state", Value: "pending"}, clause.Gt{Column: "expires", Value: DatabaseNow()})).Take(&row).Error
	return row.confirmation(), confirmationError(err)
}

func confirmationError(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errors.New("confirmation is invalid, expired, or does not match the operation")
	}
	return err
}
