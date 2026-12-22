# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev

RUN apk add --no-cache ca-certificates

WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/kubeseal-webgui ./cmd/kubeseal-webgui

# Scratch runtime: zero OS packages, zero shell, zero CVEs, non-root UID 65532.
FROM scratch

LABEL org.opencontainers.image.title="kubeseal-webgui-go" \
      org.opencontainers.image.description="Secure, single-binary Go rewrite of kubeseal-webgui with native Sealed Secrets cryptography" \
      org.opencontainers.image.source="https://github.com/pantheon-lab/kubeseal-webgui-go" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/kubeseal-webgui /kubeseal-webgui

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/kubeseal-webgui"]
