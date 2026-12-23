#!/usr/bin/env bash
set -euo pipefail
image=${1:?Image reference required}
network=$(docker network create "mail-mcp-smoke-$$-$RANDOM")
database=
container=
cleanup() {
  if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null; fi
  if [[ -n "$database" ]]; then docker rm -fv "$database" >/dev/null; fi
  docker network rm "$network" >/dev/null
}
trap cleanup EXIT
test "$(docker image inspect --format '{{.Config.User}}' "$image")" = '65532:65532'
database=$(docker run -d --network "$network" --network-alias postgres \
  -e POSTGRES_PASSWORD=synthetic postgres:17-alpine)
for attempt in {1..30}; do
  if docker exec "$database" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
  sleep 1
done
docker exec "$database" pg_isready -h 127.0.0.1 -U postgres >/dev/null
container=$(docker run -d --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --network "$network" -p 127.0.0.1::8081 -p 127.0.0.1::8082 \
  -e 'MAIL_MCP_DATABASE_URL=postgres://postgres:synthetic@postgres:5432/postgres?sslmode=disable' \
  -e 'MAIL_MCP_ENCRYPTION_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' \
  "$image" -container -container-admin)
url=http://$(docker port "$container" 8081/tcp)
admin_url=http://$(docker port "$container" 8082/tcp)
curl --fail --silent --show-error --retry 15 --retry-all-errors --retry-delay 1 "$url/readyz"
test "$(curl --silent -o /dev/null -w '%{http_code}' "$url/mcp")" = 401
curl --fail --silent --show-error -H 'Host: localhost:8082' "$admin_url/admin/api/session" |
  jq -e '.registered == false and .signed_in == false'
