# Deployment

Mail MCP runs as one service with a separate Passkey console and shared PostgreSQL. Pick the browser-facing origin before enrolling the administrator. For an HTTPS deployment, set `MAIL_MCP_ADMIN_ORIGIN=https://mail-admin.example.com` and open `https://mail-admin.example.com/admin/`. The same origin sets the browser security checks and provider OAuth callback URL.

## Docker Compose

Copy [.env.example](../.env.example) to `.env`. Set `MAIL_MCP_DATABASE_URL` and `MAIL_MCP_ENCRYPTION_KEY`. Generate the encryption key with `openssl rand -base64 32` and keep it stable across replicas and restarts. Set `MAIL_MCP_ADMIN_ORIGIN` for an HTTPS console. Compose publishes MCP port 8081 and management port 8082 on host loopback. Point the HTTPS console proxy at port 8082 and preserve the original `Host` and `Origin` headers.

```sh
docker compose -f deploy/compose.yaml up -d --build
docker compose -f deploy/compose.yaml exec mail /mail-mcp -admin-setup
```

The setup command prints a one-time token to your terminal. Paste it into the console and create a Passkey within 15 minutes. For local access with the default origin, open `http://localhost:8082/admin/`.

## Client authentication and health

Send `Authorization: Bearer <token>` on every HTTP MCP request, including discovery through localhost. The local `-stdio` transport provides read-only mailbox access to a trusted process. Native webhooks use HTTP transport and require a configured bearer token.

Generate an MCP token under **Settings**. A client-facing HTTPS proxy routes `/mcp` to port 8081 and preserves the `Authorization`, `Mcp-*`, and response content type headers. The console token applies across replicas. Rotation invalidates outstanding subscriptions and confirmations tied to the previous credential. The optional `/metrics` endpoint accepts the same bearer token.

The sample supports MCP clients that can supply a bearer token. A ChatGPT connection requiring OAuth discovery needs its own compatible deployment integration before a live subscription can be verified.

`/healthz` returns 204 when the HTTP listener responds. `/readyz` also checks PostgreSQL. Neither endpoint depends on availability of mail providers or webhook receivers.
