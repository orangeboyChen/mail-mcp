#!/usr/bin/env bash
set -euo pipefail
image=${1:?Image reference required}
bearer=synthetic-docker-smoke-bearer-000000000
test "$(docker image inspect --format '{{.Config.User}}' "$image")" = '65532:65532'
container=$(docker run -d --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -p 127.0.0.1::8081 -e MAIL_MCP_LISTEN=0.0.0.0:8081 -e MAIL_MCP_BEARER_TOKEN="$bearer" \
  -e 'MAIL_MCP_ACCOUNTS=[{"id":"test","address":"mock@example.invalid","authorization_code":"synthetic","access":{"direct":{}}}]' \
  "$image")
trap 'docker rm -f "$container" >/dev/null' EXIT
url=http://$(docker port "$container" 8081/tcp)
curl --fail --silent --show-error --retry 15 --retry-all-errors --retry-delay 1 "$url/readyz"
test "$(curl --silent -o /dev/null -w '%{http_code}' "$url/mcp")" = 401
curl --fail --silent --show-error "$url/mcp" \
  -H "Authorization: Bearer $bearer" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"image-smoke","version":"1"}}}' |
  jq -e '.result.capabilities.tools != null'
