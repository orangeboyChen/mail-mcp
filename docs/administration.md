# Mailbox administration

## Start the console

Set the same PostgreSQL connection for the MCP server, its event workers, and the console. Generate a separate 32-byte encryption key with `openssl rand -base64 32` and set `MAIL_MCP_PROVIDER_KEY` on every replica. Keep the key in a Secret. The console imports the configured mailbox list into PostgreSQL once when managed mode is first enabled. You may begin with an empty list. In managed mode, the database is the source of mailbox configuration across replicas.

For a local instance:

```sh
bun install --cwd web/admin --frozen-lockfile
bun run --cwd web/admin build
export MAIL_MCP_ADMIN_ORIGIN=http://localhost:8082
go run ./cmd/mail-mcp -admin-setup
go run ./cmd/mail-mcp
```

The setup command prints a one-time token that expires after 15 minutes. Open `http://localhost:8082/admin/`, enter the token, and register a Passkey. Registration consumes the token in PostgreSQL and closes initial setup. Subsequent visits use the Passkey button without a username or password. Add a backup Passkey from an authenticated session. WebAuthn credentials are bound to the chosen admin hostname, so choose the production origin before enrollment.

Login sessions expire after eight hours. Authentication challenges expire after five minutes and are single-use. Sessions and challenges live in PostgreSQL, so changing replicas does not interrupt an active flow. Sign out invalidates the session in the database.

## Manage mailboxes

Use **Add mailbox** to enter the provider, address, optional display name, and MCP principals. Mail MCP generates the mailbox ID. Renaming a mailbox preserves its ID and existing message references. Configuration is read directly from PostgreSQL by all replicas. The password and OAuth secret fields accept replacements. The API returns account settings and authorization status without the stored secrets. **Test connection** checks IMAP authentication.

- QQ Mail uses a client authorization code. Gmail can use an eligible Google app password or OAuth. Outlook.com requires provider OAuth.
- For browser-based OAuth, register `<admin-origin>/admin/oauth/callback` with the provider's OAuth application. An HTTPS admin deployment uses a web application client and its secret where required. Enter the client configuration and save the mailbox, then select **Authorize mailbox**. To use an installed-app client from a terminal, use the existing `-authorize <account-id>` command. [Mailbox OAuth](mailbox-oauth.md)
- The account ID, provider, address, login username, and IMAP endpoint form the mailbox identity. Add another account ID if those values change. The ID of a deleted mailbox remains reserved.
- Under **New mail notifications**, toggle event delivery for this mailbox. The toggle leaves the mailbox available to authorized MCP search and read tools. The console loads selectable IMAP folders when you open a saved mailbox. Use **Sync folders** after changing folder names at your provider, then select which folders should trigger events and save. New mailboxes default to Inbox. A renamed folder must be selected under its new name.
- Existing subscriptions that match a newly selected folder pick it up on the background sync cycle, which starts approximately every 30 seconds. Each new target starts from the current IMAP UID baseline. Mail already in the folder at that point is skipped. If `MAIL_MCP_WATCHERS` has been reached, the new folder waits for capacity and the service logs `watcher_capacity`. Existing targets continue delivering. An explicit subscription refresh establishes missing baselines immediately. Removing a folder clears its pending events. An HTTP delivery already in flight may finish.
- Disabling or deleting a mailbox also removes it from the MCP tools and clears its event targets and pending deliveries. Deletion clears the mailbox credentials held by the service. An operator can revoke provider consent separately from their Google or Microsoft account.

## Deploy the admin route

The admin endpoint uses a separate listener from the MCP gateway. Keep it on a trusted network and terminate TLS at the configured management origin. Preserve the admin host header and omit callback query strings from reverse proxy logs. Keep `/mcp` and its OAuth discovery paths on the sidecar's public route.

- **Compose.** Add [compose.admin.yaml](../deploy/compose.admin.yaml) to the existing Compose command. It publishes the admin listener on host loopback port 8082. Forward the management HTTPS hostname to that host port and set its exact origin. Run `docker compose -f deploy/compose.yaml -f deploy/compose.admin.yaml exec mail /mail-mcp -admin-setup` to issue the first token.
- **Kubernetes.** Set `MAIL_MCP_ADMIN_ORIGIN` and the provider key in the backend Secret. For loopback administration, use `http://localhost:8082` and `kubectl port-forward deploy/mail-mcp 8082:8082`. For a separate HTTPS route, set `MAIL_MCP_ADMIN_LISTEN=0.0.0.0:8082` and route a private Service to that port, leaving the MCP Service on the gateway port. Run `kubectl exec deploy/mail-mcp -c mail-mcp -- /mail-mcp -admin-setup` to issue the first token.
