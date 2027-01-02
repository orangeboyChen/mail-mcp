# Configuration

Copy [.env.example](../.env.example) and provide the database URL and encryption key. Set the console origin before the first Passkey enrollment if you access the console through HTTPS.

| Environment variable | Purpose |
| --- | --- |
| `MAIL_MCP_DATABASE_URL` | PostgreSQL URL. Use TLS with certificate verification across networks. |
| `MAIL_MCP_ENCRYPTION_KEY` | Base64 encoding of 32 random bytes. Keep it stable across replicas and restarts. Mail MCP derives separate keys for mailbox credentials and webhook secrets. |
| `MAIL_MCP_BEARER_TOKEN` | HTTP MCP and metrics access token. Use 32 to 512 bearer-token characters, such as the output of `openssl rand -hex 32`. An empty value disables direct bearer HTTP MCP access. |
| `MAIL_MCP_ADMIN_ORIGIN` | Browser-facing console origin, such as `https://mail-admin.example.com`. Defaults to `http://localhost:8081`. Use HTTPS for a custom hostname and include the port if it is nonstandard. |
| `MAIL_MCP_EVENT_SOURCE` | Default push strategy, either `auto`, `imap-idle`, or `eas`. Defaults to `auto`, which prefers IMAP IDLE and can switch to a configured ActiveSync endpoint. |
| `MAIL_MCP_POLLING_FALLBACK` | Permit IMAP polling when push is unavailable. Defaults to `false`. |
| `MAIL_MCP_POLL_INTERVAL` | Interval for per-mailbox IMAP polling and the service-wide polling fallback. Defaults to `1m`. |
| `MAIL_MCP_HEARTBEAT` | IMAP IDLE renewal interval and requested ActiveSync heartbeat. Defaults to `4m`. |
| `MAIL_MCP_TIMEOUT` | Mail network timeout. Defaults to `15s`. Webhook attempts are capped at 10 seconds. |
| `MAIL_MCP_CONNECTIONS` | Concurrent mail connections per operation adapter. Defaults to `8`. |
| `MAIL_MCP_WATCHERS` | Maximum distinct active mailbox and folder targets across replicas. Defaults to `8`. |
| `MAIL_MCP_DB_CONNECTIONS` | Maximum PostgreSQL connections per replica. Defaults to `12`. |
| `MAIL_MCP_LOG_LEVEL` | Minimum log level, either `debug`, `info`, `warn`, or `error`. Defaults to `info`. |
| `MAIL_MCP_METRICS` | Enable bearer-authenticated Prometheus metrics on `/metrics`. Defaults to `false`. |
| `MCP_EVENTS_ALLOWED_CIDRS` | Comma-separated IPv4 and IPv6 exceptions for webhook destinations. Defaults to an empty list. For an intentional Fake-IP route, use `198.18.0.0/15`. |
| `MCP_EVENTS_CALLBACK_ORIGINS` | Optional comma-separated exact trusted HTTPS callback origins, including port if nondefault, e.g. `https://receiver.example,https://agent.example:54443`. A configured list restricts new subscriptions and all deliveries; unset preserves existing behavior. Keep existing origins in this list to preserve delivery. |

Explicit administrator-configured `MCP_EVENTS_CALLBACK_ORIGINS` origins may resolve to ordinary private LAN addresses (RFC1918 IPv4 or IPv6 ULA). Each exact HTTPS hostname and effective port is checked before DNS resolution, each selected IP is validated, TLS verifies the original hostname, and redirects are refused. Loopback, link-local and other special addresses are not enabled by this policy. With no explicit origins the legacy public-address policy is unchanged. Only configure origins controlled and trusted by the operator.

Set the same startup options on all replicas and restart Mail MCP to apply changes. When upgrading, transfer any custom values from the former Advanced settings section to the corresponding variables.

Open `/admin/` on the configured origin. Mail MCP serves `/mcp` and `/admin/` on port 8081 and binds to loopback by default. [Deployment guide](deployment.md)

## Service settings

Use **Enable email events** in the console to control incoming-mail events across replicas. The switch takes effect without a restart.

## Mailbox settings

Use **Add mailbox** in the console. The server generates the stable account ID. Set a display name and keep organize and send disabled for read-only use. Drafts, trash, and notification rules use the provider's exact IMAP folder names. The console syncs these names from IMAP.

- Configure QQ Mail with its mail client authorization code. Gmail supports Google OAuth or an app password when permitted. Outlook.com and Live Mail use Microsoft OAuth.
- For Aliyun Mail (`qiye`), enable third-party client access for the mailbox and use your third-party client security password. Use the full mailbox address. [Aliyun client setup](https://help.aliyun.com/document_detail/36576.html)
- For NetEase 163 or 126 Mail, enable IMAP/SMTP and generate a mail client authorization code in the provider's settings. Use the full mailbox address. [NetEase help](https://help.mail.163.com/faq.do)
- For custom IMAP accounts, enter trusted IMAP and SMTP endpoints. SMTP security supports implicit TLS or STARTTLS. Provider OAuth tokens are accepted only for the configured provider's supported mail endpoints.
- Configure an event source per mailbox when it differs from the service default. EAS requires a verified HTTPS endpoint, separate credentials, and a supported version. The narrow push adapter uses FolderSync, Sync and Ping, and keeps routine mailbox access on IMAP.
- Select **IMAP IDLE** for Aliyun Mail if you want to override the service default. The console selects **IMAP polling** (`event_source: polling`) for new NetEase mailboxes. This mailbox setting uses `MAIL_MCP_POLL_INTERVAL` independently of `MAIL_MCP_POLLING_FALLBACK`.

The download ceiling is 8 MiB of raw MIME and 2 MiB for a decoded attachment. The webhook ceiling is 256 KiB for the signed request body. Mail is read directly from the provider.
