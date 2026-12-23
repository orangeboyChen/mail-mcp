# Deployment

## Gateway identity contract

[MCP Auth Sidecar PR #1](https://github.com/orangeboyChen/mcp-auth-sidecar/pull/1) implements the OAuth service and forwards MCP requests by HTTP path, including JSON-RPC extension methods. At commit `9d2e7e0` it strips credentials and client identity headers but exports no verified identity. For Mail MCP, build a sidecar image with the included opt-in [gateway identity patch](../deploy/sidecar-pr1-identity.patch). The backend binary and image build independently.

For an integration build from the sidecar PR checkout:

```sh
git apply /path/to/mail-mcp/deploy/sidecar-pr1-identity.patch
docker build -t mcp-auth-sidecar:mail-mcp-identity .
```

The patched sidecar derives the principal and grant from the validated token family. Its final rewrite adds `X-Mail-Mcp-Gateway`, `X-Mail-Mcp-Principal`, and `X-Mail-Mcp-Grant` from server-controlled values. The backend requires the shared secret and a loopback peer, then verifies the grant in PostgreSQL. Any request that supplies a gateway header without satisfying the boundary fails authentication. Sidecar static bearer mode is disabled when forwarding gateway identities. A separately configured backend bearer can be used for a trusted direct client.

Local-login principals use `local:<username>`. Federated principals use `oidc:<subject>` from that sidecar's configured issuer. Use separate backend deployments for distinct OAuth issuers. A subscription follows the OAuth token family across access token refresh. Revoking a refresh family or removing account authorization prevents subsequent delivery. Access-token revocation stops that access token from calling the API. To stop already active subscriptions, unsubscribe, revoke the family, or revoke the principal's account access.

After the sidecar initializes its database, run `mail-mcp -install-grant-view` once using `MAIL_MCP_DATABASE_URL` for the sidecar schema owner. The command creates or replaces `mail_mcp_oauth_grants` in the first writable schema on that connection's search path, so use the sidecar schema first. For production, give the sidecar and Mail MCP separate PostgreSQL roles. Let the backend own its application schema and grant it read access to this view only. The backend connection's search path should list its own schema first and the sidecar schema second. Keep the database and backend listener private.

## Compose and Kubernetes

The provided [Compose file](../deploy/compose.yaml) uses a shared external PostgreSQL database. Copy [.env.example](../.env.example) to `.env` in the repository root. Set the public `MAIL_MCP_OAUTH_ISSUER` and `MAIL_MCP_OAUTH_RESOURCE`, generate private values for `MAIL_MCP_GATEWAY_KEY` and `MAIL_MCP_EVENT_KEY`, and configure the accounts mount. Ensure the accounts file is readable by container UID 65532 while keeping its parent directory private. Set `MCP_AUTH_SIDECAR_IMAGE` to your identity-enabled build and `MCP_ADMIN_PASSWORD_HASH` using the sidecar's bcrypt instructions. Use `docker compose -f deploy/compose.yaml up -d --build`. Terminate public HTTPS on an external reverse proxy that forwards to `127.0.0.1:8080`.

The [Kubernetes example](../deploy/kubernetes.yaml) places both containers in one Pod. Its Service targets only the gateway port. Supply Secrets independently of the manifest. For example:

```sh
kubectl create secret generic mail-mcp-gateway --from-env-file=/secure/gateway.env
kubectl create secret generic mail-mcp-backend --from-env-file=/secure/backend.env
kubectl create secret generic mail-mcp-accounts --from-file=accounts.json=/secure/accounts.json
kubectl apply -f deploy/kubernetes.yaml
```

The gateway Secret holds the sidecar's `DATABASE_URL`, `ISSUER_URL`, `RESOURCE_URL`, `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, and the shared `MAIL_MCP_GATEWAY_KEY`. The backend Secret holds its own `MAIL_MCP_DATABASE_URL`, the matching OAuth issuer/resource and gateway key, the event encryption key, and the provider encryption key when mailbox OAuth is used. Configure the public HTTPS route for the entire gateway host, including OAuth discovery, authorization, registration, refresh, revocation, and `/mcp`. Any ingress with ordinary HTTP proxying works. Preserve HTTP entity bodies, response content types, and the `Mcp-*` headers. Apply the database grant view migration before connecting clients. Authorize Gmail and Outlook.com mailboxes from a trusted operator host using the same accounts Secret, PostgreSQL database, and provider encryption key. [Mailbox authorization](mailbox-oauth.md)

The backend `/healthz` returns 204 when its HTTP loop responds. `/readyz` also checks the configured PostgreSQL connection. Mail provider or webhook outages do not remove a replica from service. Kubernetes calls backend health endpoints on loopback using the binary's probe flag. Optional `/metrics` reports process watcher and delivery counters, and database-wide subscription and queue gauges without mailbox, user, URL, or callback labels.

The admin console uses a separate listener and origin. Keep the public MCP route on the OAuth gateway. To add the console to a Compose or Kubernetes deployment, follow the [administration deployment instructions](administration.md).
