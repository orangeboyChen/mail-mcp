# Deployment

Mail MCP runs as one service with a built-in Passkey console and shared PostgreSQL. Before enrolling the administrator, set `MAIL_MCP_ADMIN_ORIGIN` to the HTTPS origin your browser uses for the console, such as `https://mail-admin.example.com`. The configured origin is used for Passkey verification and the provider OAuth callback URL.

## Docker Compose

Copy [.env.example](../.env.example) to `.env`. Set `MAIL_MCP_DATABASE_URL` and `MAIL_MCP_ENCRYPTION_KEY`. Generate the encryption key with `openssl rand -base64 32` and keep it stable across replicas and restarts. Set `MAIL_MCP_BEARER_TOKEN` for HTTP MCP access and `MAIL_MCP_ADMIN_ORIGIN` for an HTTPS console. Compose publishes port 8081 on host loopback.

```sh
docker compose -f deploy/compose.yaml up -d --build
docker compose -f deploy/compose.yaml exec mail /mail-mcp -admin-setup
```

The setup command prints a one-time token to your terminal. Paste it into the console and create a Passkey within 15 minutes. For local access with the default origin, open `http://localhost:8081/admin/`.

## Client authentication and health

For direct HTTP MCP access, send `Authorization: Bearer <token>` on every request, including discovery through localhost. The local `-stdio` transport provides read-only mailbox access to a trusted process. Native webhooks use HTTP transport and require a configured bearer token.

Set the same `MAIL_MCP_BEARER_TOKEN` on each replica. Restart the service after setting, replacing, or clearing the token. With Compose, rerun `docker compose -f deploy/compose.yaml up -d` after editing `.env` to apply the new value. Rotation invalidates outstanding subscriptions and confirmations tied to the previous credential. The optional `/metrics` endpoint accepts the same bearer token.

The standalone listener supports direct bearer clients. For OAuth clients, deploy a compatible OAuth MCP gateway in the same Pod or network namespace, such as [MCP Auth Sidecar](https://github.com/orangeboyChen/mcp-auth-sidecar) v0.0.3 or later. Configure its public HTTPS issuer and resource, PostgreSQL store, and external identity provider:

- Set the gateway upstream to `http://127.0.0.1:8081/mcp`.
- Set its `UPSTREAM_GRANT_STATUS_TOKEN` and the same independent value in Mail MCP's `MAIL_MCP_OAUTH_GRANT_STATUS_TOKEN`. Set `MAIL_MCP_OAUTH_GRANT_STATUS_URL=http://127.0.0.1:8080/_sidecar/grant-status`.
- Route public `/mcp` and OAuth discovery and authorization paths to the gateway. Route `/admin/` and the console root directly to Mail MCP, preserving the configured admin origin. Do not expose the private grant status endpoint; keep the upstream inaccessible to unauthenticated callers.
- Restrict gateway login to the instance administrator(s). Every authenticated gateway principal receives the existing per-mailbox permissions managed in the Mail MCP console; OAuth identity and grant remain separate for event ownership and confirmation binding. Grant revocation and expiration stop subsequent delivery, and temporary grant status failures suspend delivery.
- To retain static bearer support on the OAuth resource, configure the gateway's `STATIC_BEARER_TOKEN` with the same value as `MAIL_MCP_BEARER_TOKEN`. Keep it separate from the grant status secret.

The gateway handles CIMD, DCR, PKCE, token and refresh negotiation; Mail MCP keeps Passkey administration, mailbox provider credentials and event subscriptions. HTTP requests bearing gateway identity headers are accepted only from loopback and OAuth grants are checked against the gateway. Direct remote requests cannot impersonate a gateway identity. Verify discovery, OAuth authorization and one fresh real email event after configuring a mailbox and its notification folders.

`/healthz` returns 204 when the HTTP listener responds. `/readyz` also checks PostgreSQL. Neither endpoint depends on availability of mail providers or webhook receivers.
