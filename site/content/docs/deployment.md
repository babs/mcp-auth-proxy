---
title: Deployment
linkTitle: Deployment
weight: 20
prev: /docs/getting-started
next: /docs/redis-production
---

## Production posture defaults

### Enforced by `PROD_MODE=true`

`PROD_MODE=true` is enabled by default and fails startup if any of these settings weaken a control:

- `PKCE_REQUIRED=false`: S256 PKCE must stay enabled.
- `COMPAT_ALLOW_STATELESS=true`: `/authorize` must require a client-supplied `state`.
- `REDIS_REQUIRED=false` or `REDIS_URL` unset: a Redis replay store is required so authorization codes and refresh rotations cannot be replayed across replicas.
- `RATE_LIMIT_ENABLED=false`: per-IP rate limiting on pre-auth endpoints must stay enabled.
- `TRUST_PROXY_HEADERS=true` without `TRUSTED_PROXY_CIDRS`: forwarding headers are not trusted without an explicit CIDR list (the operator remains responsible for keeping `TRUSTED_PROXY_CIDRS` narrowed to actual proxies).
- `OIDC_ALLOW_INSECURE_HTTP=true`: non-loopback upstream OIDC issuers must use HTTPS (`http://` loopback issuers are accepted without this flag).
- Weak `TOKEN_SIGNING_SECRET` or `TOKEN_SIGNING_SECRETS_PREVIOUS`: patterned secrets (all-same byte, short repeating period, or fewer than 8 distinct byte values) fail startup.

### Safe defaults (not rejected by `PROD_MODE`)

These controls ship enabled by default, though `PROD_MODE=true` allows an operator to disable or tune them explicitly:

- `RENDER_CONSENT_PAGE=true`: renders an explicit Approve / Deny page before redirecting to the IdP (disabling it without `REDIRECT_URIS_ALLOWLIST` logs a startup warning).
- `CIMD_ENABLED=true`: resolves `https://` `client_id` metadata documents behind an RFC 6890 SSRF check, 5 KiB body cap, 5 s timeout, and bounded cache.
- `MCP_PER_SUBJECT_CONCURRENCY=16`: caps concurrent authenticated requests per subject on the MCP route (`0` disables the cap).

## Deploying on Kubernetes

`mcp-auth-proxy` is stateless across replicas and runs as a standard `Deployment` + `Service`. Three invariants must hold across all pods:

1. **Identical `TOKEN_SIGNING_SECRET`**: mount from a shared `Secret`, never generate per pod.
2. **Identical `PROXY_BASE_URL`**: set to the public DNS origin, not a pod hostname.
3. **`terminationGracePeriodSeconds >= SHUTDOWN_TIMEOUT`**: prevents rolling deploys from cutting active SSE streams early.

Reference manifests and a production kustomize overlay live in the repository:

- Base templates: [`manifests/k8s/`](https://github.com/babs/mcp-auth-proxy/tree/master/manifests/k8s)
- Production overlay: [`manifests/overlays/production/`](https://github.com/babs/mcp-auth-proxy/tree/master/manifests/overlays/production)
- Overlay validation script: [`manifests/overlays/production/check.sh`](https://github.com/babs/mcp-auth-proxy/blob/master/manifests/overlays/production/check.sh)

See [Redis in production](/docs/redis-production/) for Redis TLS, auth, persistence, HA, and sizing guidance.

## Probes and observability

| Endpoint | Port | Purpose |
|---|---|---|
| `GET /healthz` | `:8080` (public router) | Liveness probe, returns `200` while the process is running |
| `GET /readyz` | `:9090` (metrics listener) | Readiness probe, checks Redis reachability when `REDIS_URL` is set |
| `GET /metrics` | `:9090` (metrics listener) | Prometheus metrics for auth funnel, denials, replays, rate limits, and CIMD fetches |

Keep `:9090` internal to the cluster (default bind is `127.0.0.1:9090`; set `METRICS_ADDR=:9090` for in-cluster scraping). Full PromQL alerting recipes live in the [Observability section of the configuration reference](/docs/reference/configuration/#observability).

## Verifying published images

Tagged releases on GHCR include embedded **SLSA provenance** (`mode=max`), **SBOM** attestations, and **keyless Cosign signatures** (`cosign sign --recursive`) covering both the multi-arch index and every platform manifest (`linux/amd64`, `linux/arm64`).

Image tags omit the `v` prefix (`ghcr.io/babs/mcp-auth-proxy:<version>`) while git tags keep it (`v<version>`). Never deploy the CI scratch tag `unsigned-staging`.

```bash
cosign verify \
  --certificate-identity-regexp '^https://github\.com/babs/mcp-auth-proxy/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/babs/mcp-auth-proxy:<version>
```

Inspect embedded provenance and SBOM attestations:

```bash
docker buildx imagetools inspect ghcr.io/babs/mcp-auth-proxy:<version> \
  --format '{{json .Provenance}}' | jq

docker buildx imagetools inspect ghcr.io/babs/mcp-auth-proxy:<version> \
  --format '{{json .SBOM}}' | jq
```
