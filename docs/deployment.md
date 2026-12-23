# Deployment

Mail MCP runs as one service with shared PostgreSQL. Configure the database URL, encryption key, and bearer token. The Passkey console starts at `http://localhost:8082/admin/`. Mailboxes are added from that page and stored in PostgreSQL. Deployments can connect with an empty database.

## Docker Compose

Copy [.env.example](../.env.example) to `.env`. Set `MAIL_MCP_DATABASE_URL`, `MAIL_MCP_ENCRYPTION_KEY`, and `MAIL_MCP_BEARER_TOKEN`. Generate the encryption key and bearer token independently with `openssl rand -base64 32`. Keep the encryption key stable across replicas and restarts.

```sh
docker compose -f deploy/compose.yaml up -d --build
docker compose -f deploy/compose.yaml exec mail /mail-mcp -admin-setup
```

Compose publishes MCP port 8081 and management port 8082 on host loopback. Use the returned setup token at `http://localhost:8082/admin/`, then use your Passkey for subsequent sign-ins. For a remote machine, tunnel port 8082 over SSH before opening the console. Expose only `/mcp` through a public HTTPS reverse proxy that forwards requests to port 8081. Preserve the `Authorization`, `Mcp-*`, and response content type headers.

## Kubernetes

Use the [example manifest](../deploy/kubernetes.yaml) with a pinned application image and a shared PostgreSQL database. The Service targets only MCP port 8081. Keep the console on Pod loopback and reach it with a port forward.

```sh
kubectl create secret generic mail-mcp-settings --from-env-file=/secure/mail-mcp.env
kubectl apply -f deploy/kubernetes.yaml
kubectl exec deploy/mail-mcp -c mail-mcp -- /mail-mcp -admin-setup
kubectl port-forward deploy/mail-mcp 8082:8082
```

Keep the database and management listener private. Use the same bearer token across replicas. Changing it invalidates outstanding subscriptions and durable confirmations tied to the previous credential. The optional `/metrics` endpoint is for private scraping.

## Client authentication and health

Send `Authorization: Bearer <token>` on every HTTP MCP request, including discovery through localhost. The local `-stdio` transport uses the trusted process and has no HTTP listener. Native webhooks use HTTP transport and require a configured bearer token.

The sample supports MCP clients that can supply a bearer token. A ChatGPT connection requiring OAuth discovery needs its own compatible deployment integration before a live subscription can be verified.

`/healthz` returns 204 when the HTTP listener responds. `/readyz` also checks PostgreSQL. Neither endpoint depends on availability of mail providers or webhook receivers.
