# Configuration

The root [.env.example](../.env.example) lists every supported service setting and the optional test database URL. Only the database URL and encryption key are required for the local console. HTTP MCP access additionally requires a bearer token. Mailbox details are entered in the console.

| Environment variable | Default and behavior |
| --- | --- |
| `MAIL_MCP_DATABASE_URL` | Required PostgreSQL URL. Use TLS with certificate verification across networks. |
| `MAIL_MCP_ENCRYPTION_KEY` | Required base64 encoding of 32 random bytes. Keep it stable across replicas and restarts. Mail MCP derives separate keys for mailbox credentials and webhook secrets. |
| `MAIL_MCP_BEARER_TOKEN` | Required for every HTTP MCP request, including loopback. Use 32 to 512 bytes without whitespace. With an empty value, local management and stdio are available and HTTP MCP returns 401. |
| `MAIL_MCP_LISTEN` | `127.0.0.1:8081`. A non-loopback address requires a bearer token. The sample container binds the MCP listener to the container interface. |
| `MAIL_MCP_EVENTS` | `true`. HTTP events are available when a bearer token is configured and the client can access a mailbox. |
| `MAIL_MCP_EVENT_SOURCE` | `auto`. Also accepts `imap-idle` and `eas`. Auto tries IDLE and can switch to configured EAS after unsupported or unreliable IDLE. |
| `MAIL_MCP_POLLING_FALLBACK` | `false`. Enables explicitly logged IMAP polling after push setup fails. |
| `MAIL_MCP_POLL_INTERVAL` | `1m`, range 10 seconds to 1 hour. |
| `MAIL_MCP_HEARTBEAT` | `4m`, range 10 seconds to 20 minutes. IDLE renewal and requested EAS heartbeat. |
| `MAIL_MCP_TIMEOUT` | `15s`, range 1 second to 2 minutes. Mail network timeout. Callback attempts are capped at 10 seconds. |
| `MAIL_MCP_CONNECTIONS` | `8`, range 1 to 64. Concurrent mail connections per operation adapter. |
| `MAIL_MCP_WATCHERS` | `8`, range 1 to 64. Total active account and folder targets across replicas. Use the same value on every replica. |
| `MAIL_MCP_DB_CONNECTIONS` | `12`, range 1 to 100. HTTP events require at least four connections. |
| `MAIL_MCP_LOG_LEVEL` | `info`. Also accepts `debug`, `warn`, and `error`. |
| `MAIL_MCP_METRICS` | `false`. Enables Prometheus metrics when HTTP events are enabled. |
| `MCP_EVENTS_ALLOWED_CIDRS` | Empty. Comma-separated IPv4 and IPv6 exceptions for trusted webhook egress. For an intentional transparent-proxy Fake-IP route, set `198.18.0.0/15`. |
| `TEST_DATABASE_URL` | Optional for development. PostgreSQL connection used by integration tests with permission to create disposable databases. |

The management listener uses `http://localhost:8082/admin/`. The container example binds it to the container interface with `-container-admin` and publishes the port only on host loopback. See the [management setup](administration.md).

## Mailbox settings

Use **Add mailbox** in the console. The server generates the stable account ID. Set a display name and keep organize and send disabled for read-only use. Drafts, trash, and notification rules use the provider's exact IMAP folder names. The console syncs these names from IMAP.

- Configure QQ Mail with its mail client authorization code. Gmail supports Google OAuth or an app password when permitted. Outlook.com and Live Mail use Microsoft OAuth.
- For custom IMAP accounts, enter trusted IMAP and SMTP endpoints. SMTP security supports implicit TLS or STARTTLS. Provider OAuth tokens are accepted only for the configured provider's supported mail endpoints.
- Configure an event source per mailbox when it differs from the service default. EAS requires a verified HTTPS endpoint, separate credentials, and a supported version. The narrow push adapter uses FolderSync, Sync and Ping, and keeps routine mailbox access on IMAP.

The download ceiling is 8 MiB of raw MIME and 2 MiB for a decoded attachment. The webhook ceiling is 256 KiB for the signed request body. Mail is read directly from the provider.
