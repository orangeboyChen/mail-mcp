package postgres

import (
	"context"
	"errors"

	"github.com/orangeboyChen/mail-mcp/internal/config"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const singleton = 1

var ErrSettingsConflict = errors.New("settings have changed; reload and try again")

type settingsRow struct {
	ID              int `gorm:"primaryKey;autoIncrement:false"`
	Version         int64
	config.Settings `gorm:"embedded"`
}

func (settingsRow) TableName() string { return "mail_mcp_settings" }

type tokenRow struct {
	ID    int    `gorm:"primaryKey;autoIncrement:false"`
	Grant string `gorm:"not null"`
}

func (tokenRow) TableName() string { return "mail_mcp_access_token" }

func initializeSettings(tx *gorm.DB) error {
	return tx.Clauses(clause.OnConflict{DoNothing: true}).
		Create(&settingsRow{ID: singleton, Version: 1, Settings: config.DefaultSettings()}).Error
}

type SettingsRevision struct {
	Version  int64           `json:"version"`
	Settings config.Settings `json:"settings"`
}

func (s *Store) Settings(ctx context.Context) (SettingsRevision, error) {
	var row settingsRow
	err := s.DB.WithContext(ctx).Where(Eq("id", singleton)).Take(&row).Error
	return SettingsRevision{Version: row.Version, Settings: row.Settings}, err
}

func (s *Store) SaveSettings(ctx context.Context, revision SettingsRevision) (SettingsRevision, error) {
	if err := revision.Settings.Validate(); err != nil {
		return SettingsRevision{}, err
	}
	next := settingsRow{Version: revision.Version + 1, Settings: revision.Settings}
	result := s.DB.WithContext(ctx).Model(&settingsRow{}).Select("*").Omit("id").
		Where(Eq("id", singleton), Eq("version", revision.Version)).Updates(next)
	if result.Error != nil {
		return SettingsRevision{}, result.Error
	}
	if result.RowsAffected == 0 {
		return SettingsRevision{}, ErrSettingsConflict
	}
	return SettingsRevision{Version: next.Version, Settings: next.Settings}, nil
}

func (s *Store) EventsEnabled(ctx context.Context) (bool, error) {
	return s.EventsEnabledTx(ctx, s.DB)
}

func (s *Store) EventsEnabledTx(ctx context.Context, tx *gorm.DB) (bool, error) {
	var row settingsRow
	err := tx.WithContext(ctx).Select("events").Where(Eq("id", singleton)).Take(&row).Error
	return row.Events, err
}

func (s *Store) TokenConfigured(ctx context.Context) (bool, error) {
	return Exists(s.DB.WithContext(ctx).Where(Eq("id", singleton)), &tokenRow{})
}

// SetTokenGrant stores the token fingerprint. An empty fingerprint revokes access.
func (s *Store) SetTokenGrant(ctx context.Context, grant string) error {
	db := s.DB.WithContext(ctx)
	if grant == "" {
		return db.Where(Eq("id", singleton)).Delete(&tokenRow{}).Error
	}
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"grant"})}).
		Create(&tokenRow{ID: singleton, Grant: grant}).Error
}

func (s *Store) Active(ctx context.Context, id mcpauth.Identity) (bool, error) {
	return s.ActiveTx(ctx, s.DB, id)
}

func (s *Store) ActiveTx(ctx context.Context, tx *gorm.DB, id mcpauth.Identity) (bool, error) {
	if id.Principal != mcpauth.DirectPrincipal || id.Grant == "" {
		return false, nil
	}
	var row tokenRow
	err := tx.WithContext(ctx).Where(Eq("id", singleton)).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	return err == nil && mcpauth.CredentialEqual(row.Grant, id.Grant), err
}
