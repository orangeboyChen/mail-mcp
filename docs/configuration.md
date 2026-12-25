# Configuration

Copy [.env.example](../.env.example) and provide the database URL and encryption key. Set the console origin before the first Passkey enrollment if you access the console through HTTPS.

| Environment variable | Purpose |
| --- | --- |
| `MAIL_MCP_DATABASE_URL` | PostgreSQL URL. Use TLS with certificate verification across networks. |
| `MAIL_MCP_ENCRYPTION_KEY` | Base64 encoding of 32 random bytes. Keep it stable across replicas and restarts. Mail MCP derives separate keys for mailbox credentials and webhook secrets. |
| `MAIL_MCP_BEARER_TOKEN` | HTTP MCP and metrics access token. Use 32 to 512 bearer-token characters, such as the output of `openssl rand -hex 32`. An empty value disables direct bearer HTTP MCP access. |
| `MAIL_MCP_ADMIN_ORIGIN` | Browser-facing console origin, such as `https://mail-admin.example.com`. Defaults to `http://localhost:8081`. Use HTTPS for a custom hostname and include the port if it is nonstandard. |
| `MCP_PUBLIC_ORIGIN` | Optional public HTTPS origin used for MCP OAuth. Defaults to `MAIL_MCP_ADMIN_ORIGIN`. |
| `OAUTH_ISSUER` | Exact HTTPS OIDC issuer. |
| `OAUTH_CLIENT_ID` | Confidential client ID issued by your identity provider. |
| `OAUTH_CLIENT_SECRET` | Confidential client secret from the provider. |
| `OAUTH_ALLOWED_EMAIL` | Exact verified administrator email. |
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


## MCP authentication sidecar

Route the public MCP endpoint and its OAuth discovery, authorization, token
and client registration endpoints to [mcp-auth-sidecar](https://github.com/orangeboyChen/mcp-auth-sidecar).
Direct the sidecar upstream to this application's private `/mcp` endpoint.
Keep any non-MCP routes on their existing handlers.

Set `MCP_SIDECAR_UPSTREAM_TOKEN` to a fresh secret of 32 or more bearer
characters and set the same value as `UPSTREAM_AUTH_TOKEN` on the sidecar.
Choose a different secret for each service, separate from its API key.
Set `MCP_SIDECAR_PRINCIPAL` to the exact escaped owner principal returned
by the sidecar, for example `local:owner` for an explicitly configured local
login. For OIDC the value is Go `url.PathEscape("oidc:" + issuer + "\n" + subject)`,
using the configured OIDC issuer and its verified subject. The configured
principal is the only OAuth identity that can use this service.

Remove the native MCP `OAUTH_*` settings from the business container.
Keep `MAIL_MCP_BEARER_TOKEN` for existing direct API-key clients. If clients reach
the service through the sidecar, use `Mcp-Api-Key` for that same key instead
of an OAuth bearer token. OAuth metadata is served by the sidecar.

Set `MCP_SIDECAR_GRANT_STATUS_URL` to the private status endpoint
(for example, `http://127.0.0.1:8080/_sidecar/grant-status`) and set
`MCP_SIDECAR_GRANT_STATUS_TOKEN` to the sidecar's independent
`UPSTREAM_GRANT_STATUS_TOKEN`. Mail uses this endpoint for event authorization.

Keep the business DSN, encryption key, mailboxes, provider OAuth tokens, admin Passkeys, confirmation and event tables. The explicitly configured owner retains the existing mailbox ACL. The OAuth grant and direct API key remain separate confirmation and subscription identities. Keep the existing callback CIDR policy.

Reauthorize the MCP connection after cutover. Recreate and verify OAuth event subscriptions for the new grant. The old native table
`mail_mcp_oauth_grants` stays in the previous database for rollback. To roll back,
restore the former OAuth routing and configuration with their prior database
before reconnecting clients. For the shared database and cleanup sequence,
see the sidecar deployment guide.
