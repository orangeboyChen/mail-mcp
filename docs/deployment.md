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

For direct access, send `Authorization: Bearer <token>` on every HTTP MCP request, including discovery through localhost. The local `-stdio` transport provides read-only mailbox access to a trusted process. Native webhooks use HTTP transport and require a configured bearer token.

Set the same `MAIL_MCP_BEARER_TOKEN` on each replica. Restart the service after setting, replacing, or clearing the token. With Compose, rerun `docker compose -f deploy/compose.yaml up -d` after editing `.env` to apply the new value. Rotation invalidates outstanding subscriptions and confirmations tied to the previous credential. Set `MAIL_MCP_METRICS=true` to enable `/metrics` with the same bearer token.

### Native MCP OAuth

Mail MCP serves OAuth on the same HTTP listener as the MCP and Passkey console. No separate gateway or database is required. Set the four `OAUTH_*` variables in the configuration reference together, and optionally set `MCP_PUBLIC_ORIGIN` to the HTTPS origin reached by ChatGPT if different from the console. Partial OAuth configuration fails startup; leaving all four empty preserves only direct Bearer authentication, never anonymous access.

Register a confidential client with your OIDC provider with callback `<MCP_PUBLIC_ORIGIN>/.auth/oidc/callback`. The issuer must provide a verified email for the configured administrator, and access is governed by the existing per-mailbox permissions. The provider handles the sign-in; Mail MCP itself handles the MCP OAuth authorization code, S256 PKCE, CIMD, token/refresh and revocation endpoints. This follows the Relay's ChatGPT CIMD behavior.

Forward `/mcp`, `/.well-known/oauth-protected-resource` (including its `/mcp` variant), `/.well-known/oauth-authorization-server`, `/.idp/auth`, `/.idp/token`, `/.idp/revoke`, and `/.auth/oidc/callback` to the same service. Connect ChatGPT using OAuth and Client ID Metadata Document with default scopes empty. Existing direct Bearer clients and the Passkey administration origin are unchanged.

Grant digests are persisted in the same PostgreSQL database. Access tokens last up to one hour and refresh families expire after 30 days. Refresh rotates the credentials; refresh-token replay revokes the grant. Each event subscription remains bound to its grant family and current OAuth configuration, and delivery stops when it is expired or revoked. Verify with a controlled fresh email after enabling its notification folder.

`/healthz` returns 204 when the HTTP listener responds. `/readyz` also checks PostgreSQL. Neither endpoint depends on availability of mail providers or webhook receivers.
