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

Open `/admin/` on the configured origin. Mail MCP serves `/mcp` and `/admin/` on port 8081 and binds to loopback by default. [Deployment guide](deployment.md)

## Service settings

Open **Settings** in the console. The incoming-mail event switch takes effect across replicas without a restart.

Advanced settings are loaded at startup. Restart replicas after changing these values.

| Setting | Default | Behavior |
| --- | --- | --- |
| Event source | Auto | Prefer IMAP IDLE. Auto can switch to the mailbox's configured EAS endpoint. |
| Polling fallback | Off | Explicitly permits indexed IMAP polling if push is unavailable. |
| Poll interval | 60 seconds | Used by the polling fallback. |
| Push heartbeat | 240 seconds | IMAP IDLE renewal and requested EAS heartbeat. |
| Network timeout | 15 seconds | Mail operation timeout. Webhook attempts are capped at 10 seconds. |
| Mail connections | 8 | Concurrent mail connections per operation adapter. |
| Folder watchers | 8 | Maximum distinct active mailbox and folder targets across replicas. |
| Database connections | 12 | Maximum PostgreSQL connections per replica. |
| Log level | Info | Minimum level for structured service logs. |
| Prometheus metrics | Off | Enables authenticated metrics on `/metrics`. |
| Trusted callback CIDRs | Empty | Comma-separated network exceptions for webhook delivery. For an intentional transparent-proxy Fake-IP route, use `198.18.0.0/15`. |

## Mailbox settings

Use **Add mailbox** in the console. The server generates the stable account ID. Set a display name and keep organize and send disabled for read-only use. Drafts, trash, and notification rules use the provider's exact IMAP folder names. The console syncs these names from IMAP.

- Configure QQ Mail with its mail client authorization code. Gmail supports Google OAuth or an app password when permitted. Outlook.com and Live Mail use Microsoft OAuth.
- For custom IMAP accounts, enter trusted IMAP and SMTP endpoints. SMTP security supports implicit TLS or STARTTLS. Provider OAuth tokens are accepted only for the configured provider's supported mail endpoints.
- Configure an event source per mailbox when it differs from the service default. EAS requires a verified HTTPS endpoint, separate credentials, and a supported version. The narrow push adapter uses FolderSync, Sync and Ping, and keeps routine mailbox access on IMAP.

The download ceiling is 8 MiB of raw MIME and 2 MiB for a decoded attachment. The webhook ceiling is 256 KiB for the signed request body. Mail is read directly from the provider.
