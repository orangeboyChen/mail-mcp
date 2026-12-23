FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/qqmail-mcp ./cmd/qqmail-mcp

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/orangeboyChen/qqmail-mcp"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/qqmail-mcp /qqmail-mcp
USER 65532:65532
ENTRYPOINT ["/qqmail-mcp"]
