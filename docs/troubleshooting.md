# ChatGPT and provider verification

## Mock acceptance

Run the PostgreSQL-backed Go suite in the README. Use `TestMailEventsEndToEnd` to trace legacy and MCP 2.0 discovery through the gateway contract, a fake ChatGPT receiver, a simulated IMAP arrival, signature verification, filter evaluation, retry, secret rotation, restart catch-up, unsubscribe, and revocation. The gateway contract test uses the same trusted headers and grant lookup as the supplied sidecar patch. CI uses synthetic mail and HTTPS endpoints.

## Live ChatGPT acceptance

With a separately authorized account and deployed public gateway:

1. Run `MCP_DIAGNOSTIC_TOKEN=<authorized-access-token> scripts/diagnose-mcp.py https://mail.example.com/mcp`. Check the HTTPS certificate, 401 discovery challenge, protected resource metadata, OAuth issuer metadata, CIMD, DCR, PKCE S256, refresh, revocation, both discovery methods, event schemas, and the read tool.
2. In ChatGPT Plugins, add a custom MCP server using the public HTTPS `/mcp` URL and OAuth. Prefer the CIMD flow. Choose DCR if the connector requires fallback. Complete consent, then refresh the plugin and verify that `email.received` appears.
3. In an eligible conversation, ask ChatGPT to monitor incoming mail with an explicit account and a narrow sender or subject filter. Confirm the authorized subscription. In service logs, look for `server/discover` with `advertised_events=true`, `events/list` with `rpc_code=0`, then successful callback verification and `events/subscribe` with `rpc_code=0`. Use the subscription metric or a counted database query to confirm persistence.
4. Wait for an independently arriving matching message. Expect watcher activity, outbox enqueue, a signed callback acknowledged by HTTP 2xx, and a resulting ChatGPT event. Have ChatGPT retrieve it with `read_message`.
5. Observe a nonmatching email and verify it is excluded. Restart the backend during a controlled test and confirm checkpoint catch-up with the subscription still active. Stop monitoring, verify `events/unsubscribe` returns success, then confirm the next matching arrival is excluded.
6. Record timestamps and outcomes without copying any mailbox contents, callback destinations, OAuth tokens, or signing keys.

## Failure diagnosis

| Observation | Check |
| --- | --- |
| 401 with missing OAuth resource metadata | Route the complete public OAuth gateway host, including the required well-known path. Check the exact issuer and resource URL. |
| Discovery returns tools but no events | Check `MAIL_MCP_EVENTS`, the matched account principal and grant, and the `method=server/discover` log. Inspector tool discovery alone cannot verify event negotiation. |
| `-32015` | Inspect `error.data.reason`, `error.data.detail`, and the verification log. `address_blocked` identifies a disallowed resolved address. `dns_error`, `tls_error`, `timeout`, `http_error`, `redirect`, and `challenge_failed` identify subsequent failure stages. |
| Subscription returns `watcher_capacity` | The requested account and folder scope exceeds the available watcher slots. Narrow the event filter or raise `MAIL_MCP_WATCHERS` on every replica. The server rejects the subscription change as a unit. |
| DNS returns Fake-IP | Verify that the local transparent proxy handles the resolved route. Set `MCP_EVENTS_ALLOWED_CIDRS=198.18.0.0/15` for that deployment if intended. TLS still validates the original hostname. |
| No watcher activity or new events | Check the source mode, account authorization, folder, and provider logs. Verify advertised push support and that real arrivals generate push notifications. A baseline intentionally ignores content already present when subscribing. |
| Outbox grows | Check callback outcome, retry metrics, database connectivity, and grant validity. A process failure after acknowledgement can cause a repeat delivery with the same ID. |

## Gmail and Outlook.com capability checks

With separately authorized test accounts, configure both providers alongside a QQ Mail account. Connect them with the operator CLI and use `list_accounts` and `check_connectivity` through one MCP connection. Use `imap-idle` for each OAuth mailbox during the push test. Observe independent inbound mail, receipt before heartbeat, disconnect recovery, access-token refresh, and filtering by account. Verify SMTP separately only with approval to send. Outlook requires verified STARTTLS before XOAUTH2.

If Outlook rejects a valid mailbox grant, check that IMAP is enabled in the Outlook.com account and that the application's delegated IMAP/SMTP permissions have been consented to. For Gmail, check the app's OAuth consent and test-user or organization policy. If the current grant was revoked or the Microsoft send permission was changed in the account configuration, rerun the operator authorization. The tool reports an authorization failure without exposing the provider response. [Mailbox authorization](mailbox-oauth.md)

## QQ provider capability probe

With a separately authorized mailbox, run `scripts/probe-provider.py imap USER` for authenticated server capabilities. If IDLE is advertised, run it with `--observe 180` using Python 3.14 or later. Correlate an independently arriving email with the count of EXISTS messages and a subsequent UID lookup. Repeat across heartbeat renewal and reconnect. An IDLE advertisement alone does not establish reliability.

The public endpoints `imap.qq.com`, `imap.gmail.com`, and `outlook.office365.com` returned `IDLE` in explicit pre-login CAPABILITY responses over verified TLS on December 23, 2026. QQ Mail's initial greeting had a shorter capability list and omitted IDLE. The watcher explicitly queries CAPABILITY after authentication. Authenticated Inbox notification reliability remains pending a controlled arrival test.

For EAS, first obtain the HTTPS endpoint from provider account setup documentation or a known working managed configuration. Run `scripts/probe-provider.py eas USER ENDPOINT` to check authentication, protocol versions, and required command advertisements. Use a separately authorized watcher on that account with `MAIL_MCP_EVENT_SOURCE=eas` to observe FolderSync discovery, Sync-key startup, negotiated Ping, and an independently arriving email. The OPTIONS script does not register a device or subscribe. The full watcher does use a stable ActiveSync device ID and performs read-only Sync.

The authoritative protocol references are Microsoft's [MS-ASCMD](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-ascmd/) and [MS-ASWBXML](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-aswbxml/). The MCP wire behavior follows [OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events), [OAuth setup](https://developers.openai.com/plugins/build/auth), and [Connect from ChatGPT](https://developers.openai.com/plugins/deploy/connect-chatgpt).

QQ IMAP post-login heartbeat and notification reliability, and QQ ActiveSync endpoint and protocol behavior remain unverified. Live Gmail and Outlook.com sign-in, IDLE reliability, token refresh, and sending remain unverified. Live ChatGPT OAuth, subscription, and callback behavior remain unverified. The repository does not contain an assumed QQ ActiveSync endpoint.
