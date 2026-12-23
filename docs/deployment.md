# Deployment

## Gateway identity contract

[MCP Auth Sidecar PR #1](https://github.com/orangeboyChen/mcp-auth-sidecar/pull/1) implements the OAuth service and forwards MCP requests by HTTP path, including JSON-RPC extension methods. At commit `9d2e7e0` it strips credentials and client identity headers but exports no verified identity. For Mail MCP, build a sidecar image with the included opt-in [gateway identity patch](../deploy/sidecar-pr1-identity.patch). The backend binary and image build independently.

For an integration build from the sidecar PR checkout:

```sh
git apply /path/to/mail-mcp/deploy/sidecar-pr1-identity.patch
docker build -t mcp-auth-sidecar:mail-mcp-identity .
```

The patched sidecar derives the principal and grant from the validated token family. Its final rewrite adds `X-Mail-Mcp-Gateway`, `X-Mail-Mcp-Principal`, and `X-Mail-Mcp-Grant` from server-controlled values. The backend requires the shared secret and a loopback peer, then verifies the grant in PostgreSQL. Any request that supplies a gateway header without satisfying the boundary fails authentication. Sidecar static bearer mode is disabled when forwarding gateway identities. Direct backend HTTP requests require a configured bearer token, including from loopback.

Local-login principals use `local:<username>`. Federated principals use `oidc:<subject>` from that sidecar's configured issuer. Use separate backend deployments for distinct OAuth issuers. A subscription follows the OAuth token family across access token refresh. Revoking a refresh family or removing account authorization prevents subsequent delivery. Access-token revocation stops that access token from calling the API. To stop already active subscriptions, unsubscribe, revoke the family, or revoke the principal's account access.

After the sidecar initializes its database, run `mail-mcp -install-grant-view` once using `MAIL_MCP_DATABASE_URL` for the sidecar schema owner. The command creates or replaces `mail_mcp_oauth_grants` in the first writable schema on that connection's search path, so use the sidecar schema first. For production, give the sidecar and Mail MCP separate PostgreSQL roles. Let the backend own its application schema and grant it read access to this view only. The backend connection's search path should list its own schema first and the sidecar schema second. Keep the database and backend listener private.

## Compose and Kubernetes

The [Compose example](../deploy/compose.yaml) uses shared PostgreSQL and starts the Passkey console with an empty mailbox list. Copy [.env.example](../.env.example) to `.env` and set the database URL, HTTPS OAuth issuer and resource, HTTPS management origin, encryption keys, gateway key, and patched sidecar image.

Run `docker compose -f deploy/compose.yaml up -d --build`. Terminate public OAuth and MCP HTTPS on a reverse proxy forwarding to host loopback port 8080. Forward the private management HTTPS origin to host loopback port 8082. With the shared Compose database role, run `docker compose -f deploy/compose.yaml exec mail /mail-mcp -install-grant-view` once after gateway startup.

On first startup, the sidecar generates a random password for its OAuth login user `admin`. Read the initial value with `docker compose -f deploy/compose.yaml logs gateway` and save it in a password manager. The gateway records the value once on startup output and stores its bcrypt hash in PostgreSQL. Keep gateway logs private. Future restarts use the saved hash. The mailbox management console enrolls its own Passkey using [the setup command](administration.md#deploy-the-admin-route).

The [Kubernetes example](../deploy/kubernetes.yaml) places both containers in the same Pod. The Service targets the gateway port. Configure the gateway Secret with `DATABASE_URL`, `ISSUER_URL`, `RESOURCE_URL`, and the shared `MAIL_MCP_GATEWAY_KEY`. The backend Secret contains `MAIL_MCP_DATABASE_URL`, the matching OAuth issuer, resource, and gateway key, and both encryption keys.

```sh
kubectl create secret generic mail-mcp-gateway --from-env-file=/secure/gateway.env
kubectl create secret generic mail-mcp-backend --from-env-file=/secure/backend.env
kubectl apply -f deploy/kubernetes.yaml
kubectl logs -l app=mail-mcp -c gateway --tail=-1
```

Install the grant view before connecting clients. Configure the public HTTPS route for the gateway host, including discovery, authorization, registration, refresh, revocation, and `/mcp`. Preserve HTTP bodies, content types, and `Mcp-*` headers. Add mailboxes through the [console](administration.md).

The backend `/healthz` returns 204 when its HTTP loop responds. `/readyz` also checks the configured PostgreSQL connection. Mail provider or webhook outages do not remove a replica from service. Kubernetes calls backend health endpoints on loopback using the binary's probe flag. Optional `/metrics` reports process watcher and delivery counters, and database-wide subscription and queue gauges without mailbox, user, URL, or callback labels.

The [administration deployment instructions](administration.md) describe how to reach the separate management listener and enroll the first Passkey.
