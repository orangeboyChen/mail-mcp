# Mailbox administration

## Start the console

Set `MAIL_MCP_DATABASE_URL` and `MAIL_MCP_ENCRYPTION_KEY`. Set `MAIL_MCP_ADMIN_ORIGIN` before enrollment when using a custom HTTPS hostname. The console starts with an empty mailbox list. Add addresses and provider credentials under **Add mailbox**. PostgreSQL stores encrypted accounts for all replicas.

For a local instance:

```sh
bun install --cwd web/admin --frozen-lockfile
bun run --cwd web/admin build
go run ./cmd/mail-mcp -admin-setup
go run ./cmd/mail-mcp
```

The setup command prints a one-time token that expires after 15 minutes. Open `/admin/` on the configured origin, enter the token, and register a Passkey. The default address is `http://localhost:8081/admin/`. Registration consumes the token in PostgreSQL and closes initial setup. Subsequent visits use the Passkey button without a username or password. Add a backup Passkey from an authenticated session. WebAuthn credentials are bound to the chosen admin hostname, so choose the production origin before enrollment.

Login sessions expire after eight hours. Authentication challenges expire after five minutes and are single-use. Sessions and challenges live in PostgreSQL, so changing replicas does not interrupt an active flow. Sign out invalidates the session in the database.

## Manage mailboxes

Use **Add mailbox** to enter the provider, address, optional display name, and MCP permissions. Mail MCP generates the mailbox ID. Renaming a mailbox preserves its ID and existing message references. Configuration is read directly from PostgreSQL by all replicas. The password and OAuth secret fields accept replacements. The API returns account settings and authorization status without the stored secrets. **Test connection** checks IMAP authentication. Connection and folder-sync failures show a request ID that identifies the operation, stage, and outcome in the server logs.

- QQ Mail uses a client authorization code. Mail MCP prefers SASL PLAIN over verified TLS when QQ Mail advertises it and uses IMAP LOGIN when the capability is absent. Authentication failures include the attempted method and IMAP status in the server logs. Gmail can use an eligible Google app password or OAuth. Outlook.com requires provider OAuth. The console uses provider defaults for IMAP and SMTP. Custom IMAP accounts expose connection settings.
- For browser-based provider OAuth, register the configured origin followed by `/admin/oauth/callback`. If the provider requires a desktop application flow, use `-authorize <account-id>` from the terminal. [Mailbox OAuth](mailbox-oauth.md)
- The account ID, provider, address, login username, and IMAP endpoint form the mailbox identity. Add another account ID if those values change. The ID of a deleted mailbox remains reserved.
- Under **New mail notifications**, toggle event delivery for this mailbox. The toggle leaves the mailbox available to authorized MCP search and read tools. The console loads selectable IMAP folders when you open a saved mailbox. Use **Sync folders** after changing folder names at your provider, then select which folders should trigger events and save. New mailboxes default to Inbox. A renamed folder must be selected under its new name. Notifications exclude junk folders and messages the IMAP server marks with `$Junk`.
- The **Event source** controls how Mail MCP detects arrivals for this mailbox. Aliyun Mail can use IMAP IDLE. New NetEase 163 and 126 mailboxes default to IMAP polling. Both sources deliver `email.received` through the same subscription. [Mailbox settings](configuration.md#mailbox-settings)
- Existing subscriptions that match a newly selected folder pick it up on the background sync cycle, which starts approximately every 30 seconds. Each new target starts from the current IMAP UID baseline. Mail already in the folder at that point is skipped. If the `MAIL_MCP_WATCHERS` limit has been reached, the new folder waits for capacity and the service logs `watcher_capacity`. Existing targets continue delivering. An explicit subscription refresh establishes missing baselines immediately. Removing a folder clears its pending events. An HTTP delivery already in flight may finish.
- Disabling or deleting a mailbox also removes it from the MCP tools and clears its event targets and pending deliveries. Deletion clears the mailbox credentials held by the service. An operator can revoke provider consent separately from their Google or Microsoft account.

## Change service settings

Open **Settings** after signing in. The incoming-mail event switch is live. Disabling it pauses delivery and stops folder watchers at their next refresh. In-flight callbacks can finish.
