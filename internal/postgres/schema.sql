CREATE TABLE IF NOT EXISTS mail_mcp_subscriptions (
    id text PRIMARY KEY,
    principal text NOT NULL,
    grant_id text NOT NULL,
    filters jsonb NOT NULL,
    url text NOT NULL,
    secret bytea NOT NULL,
    previous_secret bytea,
    rotation_until timestamptz,
    verified_until timestamptz NOT NULL,
    expires timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS mail_mcp_targets (
    sub_id text NOT NULL REFERENCES mail_mcp_subscriptions(id) ON DELETE CASCADE,
    account text NOT NULL,
    folder text NOT NULL,
    epoch bigint NOT NULL,
    first_uid bigint NOT NULL,
    PRIMARY KEY (sub_id, account, folder)
);
CREATE INDEX IF NOT EXISTS mail_mcp_targets_folder ON mail_mcp_targets(account, folder);
CREATE TABLE IF NOT EXISTS mail_mcp_checkpoints (
    account text NOT NULL,
    folder text NOT NULL,
    epoch bigint NOT NULL DEFAULT 0,
    next_uid bigint NOT NULL DEFAULT 1,
    owner text NOT NULL DEFAULT '',
    lease_until timestamptz NOT NULL DEFAULT '-infinity',
    PRIMARY KEY (account, folder)
);
CREATE TABLE IF NOT EXISTS mail_mcp_outbox (
    sub_id text NOT NULL REFERENCES mail_mcp_subscriptions(id) ON DELETE CASCADE,
    event_id text NOT NULL,
    account text NOT NULL,
    body bytea NOT NULL,
    created timestamptz NOT NULL DEFAULT clock_timestamp(),
    next_attempt timestamptz NOT NULL DEFAULT clock_timestamp(),
    attempts integer NOT NULL DEFAULT 0,
    PRIMARY KEY (sub_id, event_id)
);
CREATE INDEX IF NOT EXISTS mail_mcp_outbox_due ON mail_mcp_outbox(next_attempt);
CREATE TABLE IF NOT EXISTS mail_mcp_suppressions (
    account text NOT NULL,
    message_hash bytea NOT NULL,
    expires timestamptz NOT NULL DEFAULT clock_timestamp() + interval '7 days',
    PRIMARY KEY (account, message_hash)
);
CREATE TABLE IF NOT EXISTS mail_mcp_confirmations (
    id text PRIMARY KEY,
    principal text NOT NULL,
    grant_id text NOT NULL,
    account text NOT NULL,
    input_hash bytea NOT NULL,
    request_hash bytea NOT NULL,
    created timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires timestamptz NOT NULL DEFAULT clock_timestamp() + interval '10 minutes',
    state text NOT NULL DEFAULT 'pending',
    result_id text NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS mail_mcp_provider_tokens (
    account_key text PRIMARY KEY,
    credential bytea NOT NULL
);

ALTER TABLE mail_mcp_provider_tokens ADD COLUMN IF NOT EXISTS mailbox_id text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS mail_mcp_provider_tokens_mailbox ON mail_mcp_provider_tokens(mailbox_id);

CREATE TABLE IF NOT EXISTS mail_mcp_mailboxes (
    id text PRIMARY KEY,
    encrypted bytea NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    version bigint NOT NULL DEFAULT 1,
    deleted boolean NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS mail_mcp_mailbox_import (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton)
);

CREATE TABLE IF NOT EXISTS mail_mcp_admin_bootstrap (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    token_hash bytea NOT NULL,
    expires timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS mail_mcp_admin_passkeys (
    id bytea PRIMARY KEY,
    credential jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS mail_mcp_admin_sessions (
    token_hash bytea PRIMARY KEY,
    expires timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS mail_mcp_admin_flows (
    token_hash bytea PRIMARY KEY,
    kind text NOT NULL,
    data jsonb NOT NULL,
    expires timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS mail_mcp_admin_sessions_expiry ON mail_mcp_admin_sessions(expires);
CREATE INDEX IF NOT EXISTS mail_mcp_admin_flows_expiry ON mail_mcp_admin_flows(expires);
