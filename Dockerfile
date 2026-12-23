FROM oven/bun:1.3.14-alpine AS admin
WORKDIR /src
COPY web/admin ./web/admin
RUN bun install --cwd web/admin --frozen-lockfile && bun run --cwd web/admin build

FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY --from=admin /src/internal/admin/assets ./internal/admin/assets
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/mail-mcp ./cmd/mail-mcp

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/orangeboyChen/mail-mcp"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/mail-mcp /mail-mcp
USER 65532:65532
ENTRYPOINT ["/mail-mcp"]
