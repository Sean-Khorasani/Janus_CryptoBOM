# ── Stage 1: Build UI ─────────────────────────────────────────────────────────
FROM node:22-alpine AS ui-builder
WORKDIR /ui
COPY ui/package*.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

# ── Stage 2: Build Server ─────────────────────────────────────────────────────
FROM golang:1.26.12-alpine AS server-builder
WORKDIR /src
RUN apk add --no-cache build-base
COPY VERSION.env ./
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/cmd ./cmd
COPY server/internal ./internal
RUN set -a && . ./VERSION.env && set +a && \
    CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
    go build -trimpath \
      -ldflags="-s -w -X github.com/janus-cbom/janus/server/internal/version.Version=${JANUS_VERSION} -X github.com/janus-cbom/janus/server/internal/version.BuildDate=${JANUS_BUILD_DATE} -X github.com/janus-cbom/janus/server/internal/version.BuildSequence=${JANUS_BUILD_SEQUENCE} -X github.com/janus-cbom/janus/server/internal/version.APIVersion=${JANUS_API_VERSION} -X github.com/janus-cbom/janus/server/internal/version.AgentProtocolVersion=${JANUS_AGENT_PROTOCOL_VERSION}" \
      -o /bin/janus-server ./cmd/janus-server

# ── Stage 3: Final image ───────────────────────────────────────────────────────
FROM alpine:3.25
LABEL org.opencontainers.image.source="https://github.com/Sean-Khorasani/Janus_CryptoBOM"
LABEL org.opencontainers.image.description="Janus CryptoBOM server — post-quantum cryptographic posture management"

RUN apk add --no-cache ca-certificates openssl wget \
    && addgroup -S janus \
    && adduser -S -G janus janus \
    && mkdir -p /policies /ui/dist \
    && chown -R janus:janus /policies /ui

COPY --from=server-builder /bin/janus-server /janus-server

COPY --chown=janus:janus --from=ui-builder /ui/dist /ui/dist

COPY --chown=janus:janus policies /policies

ENV JANUS_UI_DIR=/ui/dist
USER janus
EXPOSE 8080 9443
ENTRYPOINT ["/janus-server"]
