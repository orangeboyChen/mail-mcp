# QQ Mail MCP

QQ Mail MCP exposes configured mailboxes as typed MCP tools over Streamable HTTP. It reads directly from IMAP, sends through SMTP, and exposes `email.received` through native MCP Events. Both legacy `initialize` and MCP 2.0 `server/discover` advertise events for eligible callers.

## Set up an account

1. In QQ Mail, enable IMAP/SMTP and create a client authorization code. Use that code in `authorization_code`. QQ's IMAP endpoint is `imap.qq.com:993`, and its SMTP endpoint is `smtp.qq.com:465`. Both use implicit TLS. For Foxmail addresses, use the provider endpoints and credentials shown in the account settings.
2. Copy [deploy/accounts.example.json](deploy/accounts.example.json) into a private Secret. Give the account a stable ID, specify the principal, and start with both write permissions disabled. Use `list_folders` to find the actual localized draft and trash folder names.
3. For local use, set `QQMAIL_ACCOUNTS_FILE` and run `go run ./cmd/qqmail-mcp`. The default address is `http://127.0.0.1:8081/mcp`. Without a bearer or gateway, the local principal defaults to `direct` and has access only to accounts that name it. Use `-stdio` for local MCP tools.
4. For remote use, deploy [MCP Auth Sidecar](https://github.com/orangeboyChen/mcp-auth-sidecar) with the identity contract in the [deployment guide](docs/deployment.md). Only the gateway is exposed.

[Configuration reference](docs/configuration.md) · [Deployment](docs/deployment.md) · [ChatGPT and provider verification](docs/troubleshooting.md)

## Mail tools

| Tools | Behavior |
| --- | --- |
| `list_accounts`, `check_connectivity`, `list_folders` | Enumerate the authorized accounts, verify IMAP login, and discover exact folder names. |
| `list_messages`, `search_messages` | List recent or unread mail and filter by sender, recipient, subject, body, dates, and system flags. Follow `next_cursor` even when a sparse page is empty. |
| `read_message`, `list_attachments`, `download_attachment` | Use IMAP EXAMINE and BODY.PEEK. Messages and attachments are bounded. HTML is returned as untrusted text and attachment data as Base64. |
| `set_message_flag` | Set or clear read and flagged states with organize permission. |
| `preview_mail_operation`, `confirm_mail_operation` | Preview and explicitly confirm `draft`, `send`, `reply`, `reply_all`, `forward`, `move`, or `trash`. Use the exact same operation and confirmation ID on retry. |

Message IDs encode account, mailbox, UIDVALIDITY, and UID. They are opaque to clients and become stale after a mailbox UIDVALIDITY change. IMAP and MIME decoding handle UTF-8 and GBK/GB18030. Replies derive headers from the original message and write `In-Reply-To` and `References`. Forwarding quotes the text of the original message. Attachment content is available through the read tools. Outgoing compose is plain text.

Send and organize permissions are independent. With PostgreSQL enabled, a confirmation expires after ten minutes and can be claimed once. Preview together with a caller-supplied idempotency key returns the same confirmation. Confirmations persist input digests and status. If a process stops after claiming a confirmation or SMTP disconnects during message transfer, repeat the same confirmation to retrieve the recorded outcome. An `uncertain` result includes the stable Internet Message-ID for send operations. Check the delivery through the provider before authorizing a new operation. Move uses UID MOVE or sequential UID COPY, STORE, and UID EXPUNGE. An older server lacking both MOVE and UIDPLUS returns an explicit error.

## Events

`email.received` accepts optional `account`, `folder`, `sender`, and `subject` filters. The default folder is `INBOX`. Sender and subject match case-insensitive substrings. The callback contains only the opaque message ID, account ID, folder, receipt time, and protocol envelope. ChatGPT can call `read_message` for details.

The service creates an IMAP UID baseline when the subscription becomes active. IDLE EXISTS or EAS Ping wakes reconciliation. PostgreSQL coordinates account/folder watchers, advances checkpoints and queues deliveries in a transaction, and serializes claims across replicas. Signing keys are encrypted with an operator-supplied key. Callback requests require HTTPS, resolve and pin validated addresses, check certificates against the original hostname, and reject redirects.

Active subscriptions can catch up after disconnect using the same UIDVALIDITY. A UIDVALIDITY reset establishes a fresh baseline. This can leave a gap during a server reset, and mail that disappears before IMAP observes it cannot be recovered. The server returns `cursor: null` and offers no protocol replay. Transport delivery is at least once after an ambiguous callback outcome. Consumers deduplicate by `eventId`. The server retries transient failures with the same ID, a new timestamp, and a fresh signature. HTTP 410 removes the subscription and HTTP 413 terminates the delivery. A short rotation window includes both webhook signatures.

Real QQ IDLE reliability, QQ ActiveSync account and endpoint behavior, and the live ChatGPT lifecycle remain pending. The mock suite uses TLS mail and webhook receivers with synthetic accounts.

## Local development

Use Go from `go.mod` and a temporary PostgreSQL database. For example:

```sh
docker run --rm -d --name qqmail-test -p 127.0.0.1:55432:5432 \
  -e POSTGRES_PASSWORD=synthetic postgres:17-alpine
export TEST_DATABASE_URL=postgres://postgres:synthetic@127.0.0.1:55432/postgres?sslmode=disable
go generate ./...
go vet ./...
go test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
./scripts/check-coverage.sh coverage.out
docker rm -f qqmail-test
```

CI runs the source checks and native container smoke tests on Linux AMD64 and ARM64. The manual release workflow validates semver and runs the same checks before publishing the architecture digests, final GHCR manifest, and GitHub release.
