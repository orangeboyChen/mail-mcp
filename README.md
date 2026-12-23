# Mail MCP

Mail MCP exposes multiple configured mailboxes from one endpoint as typed MCP tools over Streamable HTTP. It reads directly from IMAP, sends through SMTP, and exposes `email.received` through native MCP Events. Both legacy `initialize` and MCP 2.0 `server/discover` advertise events for eligible callers.

## Connect mailboxes

Copy [.env.example](.env.example) to `.env` and fill in the settings for your deployment. From the repository root, use `set -a`, `. ./.env`, then `set +a` to export the file for the Go binary. Docker Compose loads `.env` for interpolation.

Configure any mix of provider accounts in one instance. Each account has a stable ID and its own principal permissions. Use `search_all_messages` to search your authorized accounts together. Call `list_accounts` for account IDs when you need a tool scoped to one mailbox.

| Provider | IMAP | SMTP | Mailbox credentials |
| --- | --- | --- | --- |
| QQ Mail and Foxmail | `imap.qq.com:993` | `smtp.qq.com:465`, implicit TLS | Mail client authorization code. Use the endpoints shown in the account settings for custom domains. |
| Gmail and Google Workspace | `imap.gmail.com:993` | `smtp.gmail.com:465`, implicit TLS | Google OAuth, or an app password where the account policy permits one. |
| Outlook.com, Hotmail, and Live.com | `outlook.office365.com:993` | `smtp-mail.outlook.com:587`, required STARTTLS | Delegated OAuth through the Microsoft personal-account endpoint. |

1. Copy [deploy/accounts.example.json](deploy/accounts.example.json) into a private Secret and keep only the entries you intend to configure. Give each account a stable ID, specify the principal, and start with send and organize disabled. Use `list_folders` to discover exact localized folder names.
2. For Gmail or Outlook.com OAuth, authorize each configured mailbox with the operator CLI. The server uses the same encrypted PostgreSQL credential across replicas. [Mailbox authorization](docs/mailbox-oauth.md)
3. Set `MAIL_MCP_ACCOUNTS_FILE` and run `go run ./cmd/mail-mcp`. The default endpoint is `http://127.0.0.1:8081/mcp`. A local listener without a bearer or gateway uses the `direct` principal. Use `-stdio` for local tools.
4. Deploy [MCP Auth Sidecar](https://github.com/orangeboyChen/mcp-auth-sidecar) for remote clients. ChatGPT authorizes one MCP connection through the sidecar. Mail provider grants are managed through the operator CLI. [Deployment guide](docs/deployment.md)

[Configuration reference](docs/configuration.md) · [ChatGPT and provider verification](docs/troubleshooting.md)

## Administration

The optional web console manages mailbox settings, provider OAuth, permissions, connectivity, and notification folders from one page. It generates a stable ID when you add a mailbox and lets you edit the display name. Managed deployments use PostgreSQL for encrypted configuration and apply edits without a service restart. Issue a one-time setup token to enroll the first administrator Passkey. Later visits sign in with a Passkey. [Administration setup](docs/administration.md)

## Mail tools

| Tools | Behavior |
| --- | --- |
| `list_accounts`, `check_connectivity`, `list_folders` | Enumerate the authorized accounts, verify IMAP login, and discover exact folder names. |
| `search_all_messages` | Search every authorized account in one call. Defaults to Inbox. Use `all_folders: true` to include other folders. Each group identifies the account and folder. |
| `list_messages`, `search_messages` | List recent or unread mail and filter by sender, recipient, subject, body, dates, and system flags. Follow `next_cursor` even when a sparse page is empty. |
| `read_message`, `list_attachments`, `download_attachment` | Use IMAP EXAMINE and BODY.PEEK. Messages and attachments are bounded. HTML is returned as untrusted text and attachment data as Base64. |
| `set_message_flag` | Set or clear read and flagged states with organize permission. |
| `preview_mail_operation`, `confirm_mail_operation` | Preview and explicitly confirm `draft`, `send`, `reply`, `reply_all`, `forward`, `move`, or `trash`. Use the exact same operation and confirmation ID on retry. |

For example, an MCP client can find unread mail across all connected inboxes with these `tools/call` parameters:

```json
{"name":"search_all_messages","arguments":{"search":{"unread":true}}}
```

Use `search.since` for arrivals since a calendar date, including messages already marked read. Results are grouped by account and folder and ordered within each folder by descending UID. Continue a folder with `search_messages` using its `next_message_cursor`. For another page of folders, pass `next_folder_page` as `after` with the same search parameters. A connection failure in one mailbox is reported alongside any results from other mailboxes.

Message IDs encode account, mailbox, UIDVALIDITY, and UID. They are opaque to clients and become stale after a mailbox UIDVALIDITY change. IMAP and MIME decoding handle UTF-8 and GBK/GB18030. Replies derive headers from the original message and write `In-Reply-To` and `References`. Forwarding quotes the text of the original message. Attachment content is available through the read tools. Outgoing compose is plain text.

Send and organize permissions are independent. With PostgreSQL enabled, a confirmation expires after ten minutes and can be claimed once. Preview together with a caller-supplied idempotency key returns the same confirmation. Confirmations persist input digests and status. If a process stops after claiming a confirmation or SMTP disconnects during message transfer, repeat the same confirmation to retrieve the recorded outcome. An `uncertain` result includes the stable Internet Message-ID for send operations. Check the delivery through the provider before authorizing a new operation. Move uses UID MOVE or sequential UID COPY, STORE, and UID EXPUNGE. An older server lacking both MOVE and UIDPLUS returns an explicit error.

## Events

`email.received` accepts optional `account`, `folder`, `sender`, and `subject` filters. Omit `account` and `folder` to use each authorized mailbox’s notification selection. The default selection is Inbox. Explicit filters narrow this scope. Sender and subject match case-insensitive substrings. The callback contains only the opaque message ID, account ID, folder, receipt time, and protocol envelope. ChatGPT can call `read_message` for details.

The service creates an IMAP UID baseline when the subscription becomes active. New subscriptions and refreshes that exceed `MAIL_MCP_WATCHERS` return a `watcher_capacity` error. Subscriptions for the same account and folder share one watcher slot. IDLE EXISTS or EAS Ping wakes reconciliation. PostgreSQL coordinates account/folder watchers, advances checkpoints and queues deliveries in a transaction, and serializes claims across replicas. Signing keys are encrypted with an operator-supplied key. Callback requests require HTTPS, resolve and pin validated addresses, check certificates against the original hostname, and reject redirects.

Active subscriptions can catch up after disconnect using the same UIDVALIDITY. A UIDVALIDITY reset establishes a fresh baseline. This can leave a gap during a server reset, and mail that disappears before IMAP observes it cannot be recovered. The server returns `cursor: null` and offers no protocol replay. Transport delivery is at least once after an ambiguous callback outcome. Consumers deduplicate by `eventId`. The server retries transient failures with the same ID, a new timestamp, and a fresh signature. HTTP 410 removes the subscription and HTTP 413 terminates the delivery. A short rotation window includes both webhook signatures.

The mock suite covers QQ Mail, Gmail, and Outlook.com together under one event subscription, including encrypted token refresh and Outlook SMTP over STARTTLS. Live Gmail and Outlook.com sign-in, push delivery and sending, QQ IDLE and ActiveSync reliability, and the live ChatGPT lifecycle remain pending authorized verification.

## Local development

Use Go from `go.mod`, PostgreSQL client tools (`createdb` and `dropdb`), and a temporary PostgreSQL database. The test connection needs permission to create disposable databases. For example:

```sh
docker run --rm -d --name mail-mcp-test -p 127.0.0.1:55432:5432 \
  -e POSTGRES_PASSWORD=synthetic postgres:17-alpine
export TEST_DATABASE_URL=postgres://postgres:synthetic@127.0.0.1:55432/postgres?sslmode=disable
go generate ./...
go vet ./...
go test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
./scripts/check-coverage.sh coverage.out
docker rm -f mail-mcp-test
```

CI runs the source checks and native container smoke tests on Linux AMD64 and ARM64. The manual release workflow validates semver and runs the same checks before publishing the architecture digests, final GHCR manifest, and GitHub release.
