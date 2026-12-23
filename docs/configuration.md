# Configuration

Use the root [.env.example](../.env.example) as the starting point for process and Compose configuration.

| Environment variable | Default and behavior |
| --- | --- |
| `MAIL_MCP_ACCOUNTS_FILE` or `MAIL_MCP_ACCOUNTS` | Optional seed list for the console. Console-free setups require one source. Use the path to a private JSON Secret or the JSON array itself. |
| `MAIL_MCP_LISTEN` | `127.0.0.1:8081`. A non-loopback listener requires a direct bearer token. A trusted gateway requires loopback. |
| `MAIL_MCP_DIRECT_PRINCIPAL` | `direct`. Name this principal in each account access map for local use. |
| `MAIL_MCP_BEARER_TOKEN` | Required for direct HTTP MCP clients, including loopback. Leave blank for a gateway-only deployment. Use at least 32 bytes. Rotation invalidates subscriptions bound to the previous credential. |
| `MAIL_MCP_GATEWAY_KEY` | Shared secret of at least 32 bytes used only across the same-host gateway connection. |
| `MAIL_MCP_OAUTH_ISSUER`, `MAIL_MCP_OAUTH_RESOURCE` | HTTPS issuer and exact MCP resource accepted from the sidecar's grant view. Required with the gateway key. |
| `MAIL_MCP_DATABASE_URL` | PostgreSQL URL used for all backend durable state. Required with the OAuth gateway, mailbox OAuth, events, organize, or send. Use TLS and certificate verification across networks. |
| `MAIL_MCP_EVENT_KEY` | Required for events. Base64 encoding of a random 32-byte database encryption key. Keep it stable across replicas. |
| `MAIL_MCP_PROVIDER_KEY` | Required for mailbox OAuth or the web console. Base64 encoding of a stable 32-byte key for encrypted mailbox settings and provider credentials. |
| `MAIL_MCP_ADMIN_ORIGIN` | Enables PostgreSQL-managed mailboxes and the optional admin console. Use the exact HTTPS origin, or `http://localhost:8082` for local admin access. |
| `MAIL_MCP_ADMIN_LISTEN` | `127.0.0.1:8082`. An explicit non-loopback bind requires an HTTPS admin origin and a private TLS terminator. |
| `MAIL_MCP_EVENTS` | `false`. Requires durable state and authenticated access. |
| `MAIL_MCP_EVENT_SOURCE` | `auto`, `imap-idle`, or `eas`. Auto tries IDLE and can switch to configured EAS after unsupported IDLE or repeated errors. |
| `MAIL_MCP_POLLING_FALLBACK` | `false`. Explicitly permits a watcher to use indexed IMAP polling after push setup fails. Logs identify polling. |
| `MAIL_MCP_POLL_INTERVAL` | `1m`, range 10 seconds to 1 hour. |
| `MAIL_MCP_TIMEOUT` | `15s`, range 1 second to 2 minutes. Mail operation timeout and EAS network overhead. Callback attempts are capped at 10 seconds. |
| `MAIL_MCP_HEARTBEAT` | `4m`, range 10 seconds to 20 minutes. IDLE renews after a heartbeat and EAS can negotiate this value. |
| `MAIL_MCP_CONNECTIONS` | `8`, range 1–64. Concurrent TLS mail connections per operation adapter, separate from long-lived watchers. |
| `MAIL_MCP_WATCHERS` | `8`, range 1–64. All replicas must use the same value. This caps the distinct active account/folder targets across the deployment so one healthy replica can serve every admitted subscription. Multiple subscriptions can share a target. Watchers hold an expiring database lease per account/folder. |
| `MAIL_MCP_DB_CONNECTIONS` | `12`, range 1–100. Events require at least four connections. Use the same configuration across replicas. |
| `MCP_EVENTS_ALLOWED_CIDRS` | Empty. Comma-separated IPv4 and IPv6 exceptions for intentionally trusted egress routes. In a transparent proxy with Fake-IP DNS, use `198.18.0.0/15`. Every resolved address must pass the same policy. |
| `MAIL_MCP_LOG_LEVEL` | `info`. Also accepts `debug`, `warn`, and `error`. |
| `MAIL_MCP_METRICS` | `false`. Enables Prometheus exposition on the backend's `/metrics` with events enabled. Keep it on the private listener. |

## OAuth sidecar startup password

Compose and Kubernetes set `ADMIN_GENERATE_PASSWORD=true` on the patched OAuth sidecar. The standalone sidecar defaults it to `false`. For a standalone deployment, set the flag to `true` to let the sidecar generate its OAuth login password and print it once on first startup. PostgreSQL retains the bcrypt hash across restarts. An explicitly configured `ADMIN_PASSWORD_HASH` takes precedence in either mode and must be a valid bcrypt hash with cost 12 through 16. [Gateway deployment](deployment.md#compose-and-kubernetes)

## Mailbox configuration

The default deployments start with an empty mailbox list. Add addresses and provider credentials in the Passkey console. To seed the console or run without it, use a private copy of [accounts.example.json](../deploy/accounts.example.json) and set `MAIL_MCP_ACCOUNTS_FILE`. For one-time console imports, the database becomes the source of mailbox configuration afterward.

Each account has `id`, `address`, optional `display_name` and `user` (both default to the address), and an `access` map keyed by MCP principal. The admin console generates IDs for newly added mailboxes. The map values can enable `organize` and `send`. Set `drafts` and `trash` to exact IMAP folder names. Reconfigure server-side to add or revoke access, and roll all replicas together so they use consistent rules.

- `provider` defaults to `qq`; also accepts `gmail`, `outlook`, and `generic`. Outlook is the consumer profile for Outlook.com, Hotmail, and Live.com.
- Set `authorization_code` for QQ Mail or a generic account, or to an allowed Google app password for Gmail. Set `oauth.client_id` and optionally `oauth.client_secret` for provider OAuth. Outlook requires OAuth. [Mailbox authorization](mailbox-oauth.md)
- `imap` and `smtp` override mail endpoints. Generic accounts supply both. OAuth accounts use the provider's own mail hosts. `smtp_tls` accepts `implicit` or `starttls`. Outlook defaults to and requires STARTTLS. Both SMTP modes verify certificates and require TLS before sending credentials.
- Set `notifications` to `{"enabled":true,"folders":["INBOX","Orders"]}` to permit events from exact IMAP folder names, up to 32 per account. Set `enabled` to `false` to suspend events for that account. Imported or static accounts that omit the policy default to Inbox and allow explicit folder filters. Set `MAIL_MCP_WATCHERS` for the number of distinct concurrently watched account and folder pairs.
- `event_source` optionally overrides `MAIL_MCP_EVENT_SOURCE` per account. For example, a verified QQ mailbox can use `eas` while Gmail and Outlook.com use `imap-idle`. The default Inbox avoids duplicate observations from Gmail labels. Selecting several overlapping labels can produce an event for each selected folder.

EAS is opt-in at the account level. Set `eas_url` to the verified HTTPS endpoint, `eas_user` and `eas_password` to separately authorized credentials, and, optionally, `eas_version` to a mutually supported version. The adapter uses HTTPS Basic authentication, OPTIONS, FolderSync, read-only Sync, and Ping. It does not perform provisioning, device administration, or mail mutations through EAS. A provider requiring provisioning or another authentication method needs a compatible gateway or a verified adapter extension. EAS folder changes trigger rediscovery. Custom folder mapping supports a unique matching mail-folder display name. Use `INBOX` for localized Inbox names.

The message download ceiling is 8 MiB of raw MIME with a 2 MiB decoded part ceiling. The webhook ceiling is 256 KiB for the exact signed request body. Watcher state, subscriptions, and queue metadata reside in PostgreSQL. Mail content stays on the provider.
