# Authorize Gmail and Outlook.com mailboxes

Mail MCP uses a separate OAuth grant for each configured provider mailbox. The operator creates these grants once, and the MCP OAuth sidecar authorizes who can access them through a single MCP connection. Account credentials and Microsoft or Google tokens are server-side configuration.

The administration console can connect managed mailboxes directly. Register its exact `/admin/oauth/callback` URL with the provider. Use a web application client for an HTTPS admin origin, or use the desktop application flow below from a local terminal. [Administration setup](administration.md)

## Register an OAuth application

- **Gmail or Google Workspace.** Create an OAuth Desktop application, configure its consent screen, and authorize the account under your organization's rules. Use the installed app's client ID and client secret in the mailbox Secret. Gmail's IMAP and SMTP OAuth use the `https://mail.google.com/` scope, which Google classifies as restricted. An external app may require Google verification, and a test consent configuration can issue short-lived refresh tokens. Eligible accounts can instead supply a Google app password as `authorization_code` without configuring `oauth`. [Google OAuth for Gmail IMAP and SMTP](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol)
- **Outlook.com, Hotmail, or Live.com.** Register a Microsoft Entra mobile and desktop application whose supported account types include personal Microsoft accounts. Register `http://localhost:53682/oauth/callback` as the public client redirect. Use the application client ID, leaving `client_secret` empty for a public client. Enable IMAP in the Outlook.com mailbox settings. Mail MCP requests `offline_access` and delegated `https://outlook.office.com/IMAP.AccessAsUser.All`. If an authorized principal has send permission on that mailbox, the operator must also grant delegated `https://outlook.office.com/SMTP.Send`. This profile uses Microsoft's `consumers` endpoint. [Microsoft delegated mail OAuth](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth) · [Outlook.com mail settings](https://support.microsoft.com/en-us/office/pop-imap-and-smtp-settings-for-outlook-com-d088b986-291d-42b8-9564-9c414e2aa040)

## Connect a configured mailbox

1. On a trusted machine with access to the deployment's PostgreSQL database, configure `MAIL_MCP_ACCOUNTS_FILE` and `MAIL_MCP_DATABASE_URL`. Supply the same `MAIL_MCP_PROVIDER_KEY` used by the backend, a base64-encoded random 32-byte key. Store the key and account file as Secrets.
2. Run `go run ./cmd/mail-mcp -authorize personal-gmail`, or use the built binary with the same arguments. Substitute the account's configured ID.
3. Open the printed URL in a browser on that machine and choose the configured mailbox. The CLI uses a loopback callback at `localhost:53682`, verifies state and PKCE, and checks IMAP XOAUTH2 against the configured mailbox before saving the grant. A remote operator host can use an SSH local port forward to its loopback port.
4. Repeat for the Microsoft mailbox. Use `list_accounts` to verify that the same MCP deployment exposes both accounts to the appropriate principal, and use `check_connectivity` for each.

Provider grants use independent encrypted records in the same PostgreSQL pool as other durable state. A database transaction serializes refresh per mailbox across replicas. Outlook SMTP uses verified TLS after STARTTLS; Gmail uses implicit TLS by default. The provider grants survive backend restarts. To revoke a grant, disconnect the registered app through the provider. An expired or revoked grant can be replaced by rerunning the operator command. Reauthorize after changing the mailbox identity, OAuth application, or Outlook send scope.

The repository tests the authorization and refresh flow with synthetic provider responses. Real Google and Microsoft account behavior remains pending an authorized live test.
