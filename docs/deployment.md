# Deployment

Mail MCP runs as one service with a separate Passkey console and shared PostgreSQL. Pick the browser-facing origin before enrolling the administrator. For an HTTPS deployment, set `MAIL_MCP_ADMIN_ORIGIN=https://mail-admin.example.com` and open `https://mail-admin.example.com/admin/`. The same origin sets the browser security checks and provider OAuth callback URL.

## Docker Compose

Copy [.env.example](../.env.example) to `.env`. Set `MAIL_MCP_DATABASE_URL` and `MAIL_MCP_ENCRYPTION_KEY`. Generate the encryption key with `openssl rand -base64 32` and keep it stable across replicas and restarts. Set `MAIL_MCP_ADMIN_ORIGIN` for an HTTPS console. Compose publishes MCP port 8081 and management port 8082 on host loopback. Point the HTTPS console proxy at port 8082 and preserve the original `Host` and `Origin` headers.

```sh
docker compose -f deploy/compose.yaml up -d --build
docker compose -f deploy/compose.yaml exec mail /mail-mcp -admin-setup
```

The setup command prints a one-time token to your terminal. Paste it into the console and create a Passkey within 15 minutes. For local access with the default origin, open `http://localhost:8082/admin/`.

## Kubernetes

Use the [example manifest](../deploy/kubernetes.yaml) with a pinned application image and shared PostgreSQL. Put the following keys in your Secret input file. Set the origin to the exact HTTPS address that your browser uses.

```dotenv
MAIL_MCP_DATABASE_URL=postgres://user:password@postgres.example.com/mail?sslmode=verify-full
MAIL_MCP_ENCRYPTION_KEY=<base64-encoded-32-byte-key>
MAIL_MCP_ADMIN_ORIGIN=https://mail-admin.example.com
```

```sh
kubectl create secret generic mail-mcp-settings --from-env-file=/secure/mail-mcp.env
kubectl apply -f deploy/kubernetes.yaml
kubectl rollout status deployment/mail-mcp
```

Point your private HTTPS Ingress, Gateway, or reverse proxy at the `mail-mcp-admin` ClusterIP Service on port 8082. Preserve the original `Host` and `Origin` headers, and forward `/admin/` and its child routes without rewriting the path. For example, this Ingress uses an existing TLS Secret and private Ingress class in the same namespace as Mail MCP.

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: mail-mcp-admin
spec:
  ingressClassName: your-private-ingress-class
  tls:
    - hosts: [mail-admin.example.com]
      secretName: mail-mcp-admin-tls
  rules:
    - host: mail-admin.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service:
                name: mail-mcp-admin
                port:
                  name: admin
```

Once the HTTPS route is ready, issue the setup token from a terminal with access to the Deployment.

```sh
kubectl exec deploy/mail-mcp -c mail-mcp -- /mail-mcp -admin-setup
```

Open the configured HTTPS origin with `/admin/`, enter the token, and create a Passkey. Use the Passkey for subsequent sign-ins. To connect a client, generate an MCP token under **Settings**. Route the client-facing HTTPS `/mcp` separately to the `mail-mcp` Service on port 8081, preserving the `Authorization`, `Mcp-*`, and response content type headers.

The token configured in the console applies across replicas. Rotating it invalidates outstanding subscriptions and confirmations tied to the previous credential. The optional `/metrics` endpoint accepts the configured bearer token.

## Client authentication and health

Send `Authorization: Bearer <token>` on every HTTP MCP request, including discovery through localhost. The local `-stdio` transport provides read-only mailbox access to a trusted process. Native webhooks use HTTP transport and require a configured bearer token.

The sample supports MCP clients that can supply a bearer token. A ChatGPT connection requiring OAuth discovery needs its own compatible deployment integration before a live subscription can be verified.

`/healthz` returns 204 when the HTTP listener responds. `/readyz` also checks PostgreSQL. Neither endpoint depends on availability of mail providers or webhook receivers.
