# kubeseal-webgui-go

A secure, zero-dependency, single-binary **Go** rewrite of [kubeseal-webgui](https://github.com/Jaydee94/kubeseal-webgui) for [Bitnami Sealed Secrets](https://github.com/bitnami-labs/sealed-secrets).

Built for locked-down or air-gapped production clusters where operators do not have direct `kubectl` access to seal secrets locally.

## Why Go?

| Aspect | Upstream (`kubeseal-webgui`) | `kubeseal-webgui-go` |
|---|---|---|
| **Runtime** | 2 containers: Python/FastAPI + nginx/Vue | **1 static Go binary** (`FROM scratch`, ~9 MB) |
| **Encryption** | Shells out to `kubeseal` CLI per key | **Native Go** RSA-OAEP-SHA256 + AES-256-GCM (~0.1 ms/key) |
| **Dependencies** | Python, Pydantic, Uvicorn, Node, Vue, Vuetify, nginx, `kubeseal` | **Zero third-party Go or JS dependencies** (Go stdlib + embedded ES module UI) |
| **Memory footprint** | ~256 MiB per pod (2 containers) | **~16 MiB** RSS (1 container) |
| **Filesystem** | Needs writable `/tmp` & cert volume | **Pure read-only** (`readOnlyRootFilesystem: true`, no temp files ever written) |
| **Cert rotation** | Restart pod to re-fetch cert | **In-memory auto-fetch + periodic refresh** (zero downtime on key rotation) |

## Security & Safety Design

- **Zero subprocesses**: Encryption runs natively in-process with Go's standard `crypto/rsa`, `crypto/aes`, `crypto/cipher`, and `crypto/sha256`, eliminating command-injection vectors and temp-file leakage.
- **Bit-for-bit Bitnami Sealed Secrets wire compatibility**: `[uint16 len(rsaCipher)] || RSA-OAEP-SHA256(pub, sessionKey, scopeLabel) || AES-256-GCM(sessionKey, zeroNonce, plaintext)`, verified in CI against the real `kubeseal` CLI across `strict`, `namespace-wide`, and `cluster-wide` scopes.
- **Secret memory hygiene**: Ephemeral AES-256 session keys and decoded cleartext buffers are explicitly wiped via `clear()` immediately after sealing. Cleartext secret values are never logged at any log level.
- **Hardened container**: `FROM scratch` with `USER 65532:65532`, no shell, no package manager, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`.
- **HTTP hardening**: Strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API responses, request body size caps, `X-Request-ID` correlation, linear-time RFC 1123 validation, and optional constant-time HTTP Basic Auth.
- **Flexible cert auto-fetch & pinning**: Fetches `/v1/cert.pem` directly from the in-cluster `sealed-secrets-controller` ClusterIP service (`direct`), exclusively over the TLS-authenticated Kubernetes API server proxy (`k8s-proxy`), or `auto` fallback, with optional SHA-256 fingerprint pinning (`KUBESEAL_CERT_FINGERPRINT`) verified on startup and every refresh.
- **Least-privilege pod defaults**: Automatically sets `automountServiceAccountToken: false` and omits all `ClusterRole`/`ClusterRoleBinding` manifests when namespace listing, SealedSecret import, and K8s proxy cert fetch are not enabled.

## Features

- **All Sealed Secrets scopes**: `strict`, `namespace-wide`, and `cluster-wide`.
- **Multi-cluster support**: Configure multiple cluster public certificates via `sealedSecrets.certs` with visible SHA-256 certificate fingerprints & expiry dates.
- **Multi-namespace sealing**: Seal the same secret across multiple target namespaces in one submission.
- **Bulk & binary inputs**: Drag-and-drop `.env` files (or paste via the Import `.env` modal), drag-and-drop binary files (certificates, JSON credentials), per-row Text/File toggle, value masking, and duplicate-key detection.
- **Existing SealedSecret import** (opt-in): Pre-fill secret name and key names from existing `SealedSecret` objects in a namespace.
- **Ready-to-paste output**: Syntax-highlighted `SealedSecret` YAML manifest, `.yaml` download, individual value copy, and one-click `encryptedData:` block copy for Helm `values.yaml` files.
- **Searchable namespace picker**: Favorite namespaces pinned to top, plus free-text override for not-yet-created namespaces.
- **Light & dark themes** respecting system preference.

## Quickstart

### Run locally in mock mode (no cluster required)

```bash
make run-mock
# Open http://localhost:8080
```

### Run locally against a static certificate

```bash
kubeseal --fetch-cert > cert.pem
KUBESEAL_CERT=./cert.pem ENABLE_NAMESPACE_LISTING=false go run ./cmd/kubeseal-webgui
```

### Deploy to Kubernetes with Helm

```bash
helm install kubeseal-webgui ./chart/kubeseal-webgui \
  --namespace kubeseal-webgui \
  --create-namespace \
  --set displayName="prod" \
  --set sealedSecrets.autoFetchCert=true \
  --set sealedSecrets.controllerName=sealed-secrets-controller \
  --set sealedSecrets.controllerNamespace=kube-system
```

Or from GHCR OCI once tagged:

```bash
helm install kubeseal-webgui \
  oci://ghcr.io/pantheon-lab/kubeseal-webgui-go/charts/kubeseal-webgui \
  --namespace kubeseal-webgui \
  --create-namespace
```

## API Endpoints

API contracts are drop-in compatible with `Jaydee94/kubeseal-webgui`:

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Embedded zero-dependency Web UI |
| `GET` | `/healthz` | Liveness probe (`200 {"status":"ok"}`) |
| `GET` | `/readyz` | Readiness probe (verifies cluster certificates are loaded) |
| `GET` | `/config` | Engine & version metadata |
| `GET` | `/config.json` | Runtime UI configuration |
| `GET` | `/clusters` | Configured clusters, `inCluster` flag, SHA-256 cert fingerprint, and `notAfter` |
| `GET` | `/namespaces` | Cluster namespaces (requires `ENABLE_NAMESPACE_LISTING=true`) |
| `GET` | `/sealed-secrets/{namespace}` | Existing `SealedSecret` names and keys (requires `ENABLE_EXISTING_SEALED_SECRET_LOADING=true`) |
| `POST` | `/secrets` | Encrypt base64-encoded `value` (UTF-8) or `file` (binary) entries |

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `LISTEN_ADDR` | `:8080` | HTTP listen address |
| `BASE_PATH` | `/` | Optional URL subpath prefix (e.g. `/kubeseal-webgui`) |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARN`, `ERROR` |
| `LOG_FORMAT` | `text` | `text` or `json` |
| `DISPLAY_NAME` | `""` | Optional cluster/instance badge in the UI |
| `DEFAULT_SCOPE` | `strict` | Default scope in the UI (`strict`, `namespace-wide`, `cluster-wide`) |
| `ENABLE_NAMESPACE_LISTING` | `true` | Enable `GET /namespaces` and namespace picker |
| `ENABLE_EXISTING_SEALED_SECRET_LOADING` | `false` | Enable `GET /sealed-secrets/{namespace}` |
| `KUBESEAL_AUTOFETCH` | `false` | Fetch controller public certificate in-memory at startup |
| `KUBESEAL_AUTOFETCH_METHOD` | `auto` | Auto-fetch transport: `auto`, `direct`, or `k8s-proxy` (TLS-authenticated K8s API proxy) |
| `KUBESEAL_CERT_FINGERPRINT` | `""` | Optional expected SHA-256 fingerprint (hex or colon-hex) to pin the active certificate |
| `KUBESEAL_CONTROLLER_NAME` | `sealed-secrets-controller` | Controller Kubernetes Service name |
| `KUBESEAL_CONTROLLER_NAMESPACE` | `kube-system` | Controller namespace |
| `KUBESEAL_CONTROLLER_PORT` | `8080` | Controller HTTP port |
| `KUBESEAL_CONTROLLER_URL` | `""` | Explicit URL for `/v1/cert.pem` (overrides service DNS) |
| `KUBESEAL_CERT_REFRESH_INTERVAL` | `1h` (when autofetch is on) | Background certificate refresh interval (`0` disables) |
| `KUBESEAL_CERT` | `/kubeseal-webgui/cert/kubeseal-cert.pem` | Static PEM certificate path (single-cluster mode) |
| `KUBESEAL_CLUSTERS_FILE` | `""` | Path to JSON cluster list for multi-cluster mode |
| `API_URL` | `""` | Public API URL for UI (empty = relative to page) |
| `ORIGIN_URL` | `""` | Optional comma-separated allowed CORS origins |
| `MAX_BODY_BYTES` | `10485760` | Maximum HTTP request body size (10 MiB) |
| `MAX_FILE_SIZE_BYTES` | `1048576` | Maximum per-entry value/file size (1 MiB) |
| `BASIC_AUTH_USER` / `BASIC_AUTH_PASSWORD` | `""` | Optional built-in HTTP Basic Auth (probes bypass auth) |
| `BASIC_AUTH_PASSWORD_HASH` | `""` | Salted PBKDF2-SHA256 hash (`pbkdf2-sha256$<iter>$<salt>$<dk>`, generate via `kubeseal-webgui -hash-password`) |
| `MOCK_ENABLED` | `false` | Run with ephemeral in-memory cert & mock cluster data |

## Testing

```bash
make test   # go vet + go test -v -race (includes kubeseal CLI interop if installed)
make bench  # RSA-4096 + AES-256-GCM sealing benchmark
make helm-lint
```

## License

Apache 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
