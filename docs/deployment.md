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

Send `Authorization: Bearer <token>` on every HTTP MCP request, including discovery through localhost. The local `-stdio` transport provides read-only mailbox access to a trusted process. Native webhooks use HTTP transport and require a configured bearer token.

Set the same `MAIL_MCP_BEARER_TOKEN` on each replica. Restart the service after setting, replacing, or clearing the token. With Compose, rerun `docker compose -f deploy/compose.yaml up -d` after editing `.env` to apply the new value. Rotation invalidates outstanding subscriptions and confirmations tied to the previous credential. Set `MAIL_MCP_METRICS=true` to enable `/metrics` with the same bearer token.

The sample supports MCP clients that can supply a bearer token. A ChatGPT connection requiring OAuth discovery needs its own compatible deployment integration before a live subscription can be verified.

`/healthz` returns 204 when the HTTP listener responds. `/readyz` also checks PostgreSQL. Neither endpoint depends on availability of mail providers or webhook receivers.
