# ChatGPT and provider verification

## Mock acceptance

Run the PostgreSQL-backed Go suite in the README. `TestMailEventsEndToEnd` exercises both MCP discovery versions, a signed callback to a synthetic receiver, filter matching, retries, and catch-up after a watcher restart.

`TestAliyunAndNetEaseIncomingMailEvents` exercises Aliyun-style IDLE and NetEase-style polling under one subscription with a signed callback for each mailbox.

## Live ChatGPT acceptance

Use an authorized bearer token and a public HTTPS MCP endpoint. Set `MAIL_MCP_BEARER_TOKEN` and run `scripts/diagnose-mcp.py https://mail.example.com/mcp`. Enter the token when prompted or supply a private file using `--token-file`. The script verifies anonymous rejection, both discovery methods, event and tool schemas, and available read tools.

An MCP client with bearer support can subscribe to `email.received` over the same authenticated endpoint. For an authorized live test, wait for an independently arriving email and check the watcher, durable outbox, signed callback, and read tool. Confirm filtering, restart catch-up, and unsubscribe. A ChatGPT environment that requires OAuth discovery needs a compatible deployment integration before this can be tested from ChatGPT.

## Failure diagnosis

| Observation | Check |
| --- | --- |
| HTTP 401 | Send the configured bearer token in the `Authorization` header. |
| Discovery returns tools but no events | Check **Settings → Enable email events**, the matched account principal and grant, and the `method=server/discover` log. Inspector tool discovery alone cannot verify event negotiation. |
| `-32015` | Inspect `error.data.reason`, `error.data.detail`, and the verification log. `address_blocked` identifies a disallowed resolved address. `dns_error`, `tls_error`, `timeout`, `http_error`, `redirect`, and `challenge_failed` identify subsequent failure stages. |
| Subscription returns `watcher_capacity` | The requested account and folder scope exceeds the available watcher slots. Narrow the event filter or increase `MAIL_MCP_WATCHERS` and restart all replicas. The server rejects the subscription change as a unit. |
| DNS returns Fake-IP | Verify that the local transparent proxy handles the resolved route. If intended, add `198.18.0.0/15` to `MCP_EVENTS_ALLOWED_CIDRS` and restart all replicas. TLS still validates the original hostname. |
| No watcher activity or new events | Check the source mode, account authorization, folder, and provider logs. Verify advertised push support and that real arrivals generate push notifications. A baseline intentionally ignores content already present when subscribing. |
| Outbox grows | Check callback outcome, retry metrics, database connectivity, and grant validity. A process failure after acknowledgement can cause a repeat delivery with the same ID. |

## Aliyun and NetEase capability checks

Public pre-login CAPABILITY over verified TLS advertised IDLE at `imap.qiye.aliyun.com`. The public `imap.163.com` and `imap.126.com` endpoints omitted IDLE in that check. The three endpoints accepted pre-login client identification and returned an ID field list. Mail MCP keeps the tagged command result and ignores the unused field list to work around the go-imap pre-login ID parser. For live verification, use an authorized test mailbox, test the connection and sync folders in the console, then subscribe to `email.received` and observe an independently arriving message. Check Aliyun delivery before the IDLE heartbeat and NetEase delivery across a polling interval. Authenticated provider behavior remains pending this test.

## Gmail and Outlook.com capability checks

With separately authorized test accounts, configure both providers alongside a QQ Mail account. Connect them with the operator CLI and use `list_accounts` and `check_connectivity` through one MCP connection. Use `imap-idle` for each OAuth mailbox during the push test. Observe independent inbound mail, receipt before heartbeat, disconnect recovery, access-token refresh, and filtering by account. Verify SMTP separately only with approval to send. Outlook requires verified STARTTLS before XOAUTH2.

If Outlook rejects a valid mailbox grant, check that IMAP is enabled in the Outlook.com account and that the application's delegated IMAP/SMTP permissions have been consented to. For Gmail, check the app's OAuth consent and test-user or organization policy. If the current grant was revoked or the Microsoft send permission was changed in the account configuration, rerun the operator authorization. The tool reports an authorization failure without exposing the provider response. [Mailbox authorization](mailbox-oauth.md)

## QQ provider capability probe

With a separately authorized mailbox, run `scripts/probe-provider.py imap USER` for authenticated server capabilities. If IDLE is advertised, run it with `--observe 180` using Python 3.14 or later. Correlate an independently arriving email with the count of EXISTS messages and a subsequent UID lookup. Repeat across heartbeat renewal and reconnect. An IDLE advertisement alone does not establish reliability.

The public endpoints `imap.qq.com`, `imap.gmail.com`, and `outlook.office365.com` returned `IDLE` in explicit pre-login CAPABILITY responses over verified TLS on December 23, 2026. QQ Mail's initial greeting had a shorter capability list and omitted IDLE. The watcher explicitly queries CAPABILITY after authentication. Authenticated Inbox notification reliability remains pending a controlled arrival test.

For EAS, first obtain the HTTPS endpoint from provider account setup documentation or a known working managed configuration. Run `scripts/probe-provider.py eas USER ENDPOINT` to check authentication, protocol versions, and required command advertisements. Use a separately authorized watcher on that account with the mailbox event source set to **EAS** in the console to observe FolderSync discovery, Sync-key startup, negotiated Ping, and an independently arriving email. The OPTIONS script does not register a device or subscribe. The full watcher does use a stable ActiveSync device ID and performs read-only Sync.

The authoritative protocol references are Microsoft's [MS-ASCMD](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-ascmd/) and [MS-ASWBXML](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-aswbxml/). The MCP wire behavior follows [OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events), [OAuth setup](https://developers.openai.com/plugins/build/auth), and [Connect from ChatGPT](https://developers.openai.com/plugins/deploy/connect-chatgpt).

QQ IMAP post-login heartbeat and notification reliability, and QQ ActiveSync endpoint and protocol behavior remain unverified. Live Gmail and Outlook.com sign-in, IDLE reliability, token refresh, and sending remain unverified. Live ChatGPT OAuth, subscription, and callback behavior remain unverified. The repository does not contain an assumed QQ ActiveSync endpoint.
