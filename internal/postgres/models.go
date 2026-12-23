package postgres

import (
	"encoding/json"
	"time"
)

type transactionLock struct {
	Key string `gorm:"primaryKey"`
}

func (transactionLock) TableName() string { return "mail_mcp_transaction_locks" }

type Subscription struct {
	ID        string          `gorm:"primaryKey"`
	Principal string          `gorm:"not null"`
	Grant     string          `gorm:"column:grant_id;not null"`
	Filters   json.RawMessage `gorm:"type:jsonb;not null"`
	URL       string          `gorm:"not null"`
	Secret    []byte          `gorm:"not null"`
	Previous  []byte          `gorm:"column:previous_secret"`
	Rotation  *time.Time      `gorm:"column:rotation_until"`
	Verified  time.Time       `gorm:"column:verified_until;not null"`
	Expires   time.Time       `gorm:"not null"`
}

func (Subscription) TableName() string { return "mail_mcp_subscriptions" }

type targetRow struct {
	SubID        string        `gorm:"primaryKey"`
	Account      string        `gorm:"primaryKey;index:mail_mcp_targets_folder,priority:1"`
	Folder       string        `gorm:"primaryKey;index:mail_mcp_targets_folder,priority:2"`
	Epoch        uint32        `gorm:"type:bigint;not null"`
	FirstUID     uint32        `gorm:"column:first_uid;type:bigint;not null"`
	Subscription *Subscription `gorm:"foreignKey:SubID;constraint:OnDelete:CASCADE"`
}

func (targetRow) TableName() string { return "mail_mcp_targets" }

type checkpointRow struct {
	Account    string    `gorm:"primaryKey"`
	Folder     string    `gorm:"primaryKey"`
	Epoch      uint32    `gorm:"type:bigint;not null"`
	NextUID    uint32    `gorm:"column:next_uid;type:bigint;not null"`
	Owner      string    `gorm:"not null"`
	LeaseUntil time.Time `gorm:"not null"`
}

func (checkpointRow) TableName() string { return "mail_mcp_checkpoints" }

type outboxRow struct {
	SubID        string        `gorm:"primaryKey"`
	EventID      string        `gorm:"primaryKey"`
	Account      string        `gorm:"not null"`
	Folder       string        `gorm:"not null"`
	Body         []byte        `gorm:"not null"`
	Created      time.Time     `gorm:"not null"`
	NextAttempt  time.Time     `gorm:"index:mail_mcp_outbox_due;not null"`
	Attempts     int32         `gorm:"not null"`
	Subscription *Subscription `gorm:"foreignKey:SubID;constraint:OnDelete:CASCADE"`
}

func (outboxRow) TableName() string { return "mail_mcp_outbox" }

type suppressionRow struct {
	Account     string    `gorm:"primaryKey"`
	MessageHash []byte    `gorm:"primaryKey"`
	Expires     time.Time `gorm:"not null"`
}

func (suppressionRow) TableName() string { return "mail_mcp_suppressions" }

type confirmationRow struct {
	ID          string    `gorm:"primaryKey"`
	Principal   string    `gorm:"not null"`
	GrantID     string    `gorm:"not null"`
	Account     string    `gorm:"not null"`
	InputHash   []byte    `gorm:"not null"`
	RequestHash []byte    `gorm:"not null"`
	Created     time.Time `gorm:"not null"`
	Expires     time.Time `gorm:"not null"`
	State       string    `gorm:"not null"`
	ResultID    string    `gorm:"not null"`
}

func (confirmationRow) TableName() string { return "mail_mcp_confirmations" }

type providerToken struct {
	AccountKey string `gorm:"primaryKey"`
	Credential []byte `gorm:"not null"`
	MailboxID  string `gorm:"index:mail_mcp_provider_tokens_mailbox;not null;default:''"`
}

func (providerToken) TableName() string { return "mail_mcp_provider_tokens" }

type mailboxRow struct {
	ID        string `gorm:"primaryKey"`
	Encrypted []byte `gorm:"not null"`
	Enabled   bool   `gorm:"not null"`
	Version   int64  `gorm:"not null"`
	Deleted   bool   `gorm:"not null"`
}

func (mailboxRow) TableName() string { return "mail_mcp_mailboxes" }

type mailboxImport struct {
	Singleton bool `gorm:"primaryKey"`
}

func (mailboxImport) TableName() string { return "mail_mcp_mailbox_import" }

type AdminBootstrap struct {
	Singleton bool      `gorm:"primaryKey"`
	TokenHash []byte    `gorm:"not null"`
	Expires   time.Time `gorm:"not null"`
}

func (AdminBootstrap) TableName() string { return "mail_mcp_admin_bootstrap" }

type AdminPasskey struct {
	ID         []byte          `gorm:"primaryKey"`
	Credential json.RawMessage `gorm:"type:jsonb;not null"`
}

func (AdminPasskey) TableName() string { return "mail_mcp_admin_passkeys" }

type AdminSession struct {
	TokenHash []byte    `gorm:"primaryKey"`
	Expires   time.Time `gorm:"index:mail_mcp_admin_sessions_expiry;not null"`
}

func (AdminSession) TableName() string { return "mail_mcp_admin_sessions" }

type AdminFlow struct {
	TokenHash []byte          `gorm:"primaryKey"`
	Kind      string          `gorm:"not null"`
	Data      json.RawMessage `gorm:"type:jsonb;not null"`
	Expires   time.Time       `gorm:"index:mail_mcp_admin_flows_expiry;not null"`
}

func (AdminFlow) TableName() string { return "mail_mcp_admin_flows" }

type OAuthGrant struct {
	ID        string `gorm:"primaryKey"`
	Subject   string
	Issuer    string
	Resource  string
	ExpiresAt time.Time
	Revoked   bool
}

func (OAuthGrant) TableName() string { return "mail_mcp_oauth_grants" }
