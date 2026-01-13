# Multi-stage build for secure vault service
FROM golang:1.21-alpine AS builder

# Install libsodium and build dependencies
RUN apk add --no-cache \
    git \
    gcc \
    musl-dev \
    libsodium-dev

WORKDIR /build

# Copy go mod files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build server and CLI
RUN CGO_ENABLED=1 GOOS=linux go build -a -installsuffix cgo -o /vault-server ./cmd/server
RUN CGO_ENABLED=1 GOOS=linux go build -a -installsuffix cgo -o /vault-cli ./cmd/cli

# Final stage - minimal runtime image
FROM alpine:latest

# Install libsodium runtime library only
RUN apk add --no-cache libsodium ca-certificates

WORKDIR /app

# Copy binaries from builder
COPY --from=builder /vault-server /app/
COPY --from=builder /vault-cli /usr/local/bin/

# Copy web UI files
COPY --from=builder /build/web /app/web

# Run as non-root user
RUN addgroup -g 1000 vault && \
    adduser -D -u 1000 -G vault vault && \
    chown -R vault:vault /app

USER vault

# Expose API port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

CMD ["/app/vault-server"]
