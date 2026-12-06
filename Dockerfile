# Multi-stage Dockerfile for Quantum-Go
# Produces minimal Docker image with quantum-tunnel binary

# Build stage
FROM golang:1.26-alpine@sha256:a2012b4a1d1f9f7e9f44e0d39b805a901e856b1dd80b4e6ee4338db547050308 AS builder

# Set working directory
WORKDIR /build

# Copy go mod files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build binary
ARG VERSION
ARG BUILD_TIME=unknown
ARG GIT_COMMIT=unknown

RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags "-X main.version=${VERSION} -X main.buildTime=${BUILD_TIME} -X main.gitCommit=${GIT_COMMIT} -s -w" \
    -o /quantum-tunnel \
    ./cmd/quantum-tunnel

# Final stage: the static binary and the license texts, nothing else. No shell, no package
# manager, and no CA bundle because the binary makes no TLS client calls.
FROM scratch

# Copy binary from builder
COPY --from=builder /quantum-tunnel /usr/local/bin/quantum-tunnel

# Ship the license, NOTICE, and third-party license texts the binary is built from
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/licenses/quantum-go/

# Numeric non-root user: scratch has no /etc/passwd
USER 1000:1000

# Expose default port
EXPOSE 8443

# Set entrypoint
ENTRYPOINT ["/usr/local/bin/quantum-tunnel"]

# Default command
CMD ["help"]

# Labels
LABEL org.opencontainers.image.title="Quantum-Go"
LABEL org.opencontainers.image.description="Quantum-Resistant Tunnel Encryption using CH-KEM (ML-KEM-1024 + X25519)"
LABEL org.opencontainers.image.url="https://github.com/sara-star-quant/quantum-go"
LABEL org.opencontainers.image.source="https://github.com/sara-star-quant/quantum-go"
LABEL org.opencontainers.image.licenses="Apache-2.0"
