---
title: Getting started
linkTitle: Getting started
weight: 10
prev: /docs
next: /docs/deployment
---

## Requirements

- **OIDC IdP** with discovery (`/.well-known/openid-configuration`) reachable from the proxy.
- **Redis >= 7** (or compatible) for production. Enabled by default (`REDIS_REQUIRED=true`) so single-use authorization codes and refresh-rotation reuse detection work across replicas.
- **Public HTTPS** terminating at an ingress or reverse proxy forwarding to `LISTEN_ADDR` (`:8080` by default). MCP clients and user browsers reach `PROXY_BASE_URL` over HTTPS.
- **Go 1.27.5+** only if building from source or running the Go test suite. Container images are static (`CGO_ENABLED=0`).

## Run the local demo stack

The repository ships a local Docker Compose stack under [`manifests/docker-compose/`](https://github.com/babs/mcp-auth-proxy/tree/master/manifests/docker-compose) with a pre-seeded Keycloak realm, Redis, a sample MCP server, and `mcp-auth-proxy` wired together. See [`manifests/README.md`](https://github.com/babs/mcp-auth-proxy/blob/master/manifests/README.md) for the full service table and options.

> [!WARNING]
> **DEMO ONLY.** Keycloak runs in dev mode over plain HTTP, the test credentials (`alice` / `changeme`) and client secret are hardcoded, and Redis has no authentication. Do not expose this stack to the internet or reuse these credentials.

Prerequisites for the demo stack:

- Docker with **Docker Compose v2** (`docker compose`).
- `127.0.0.1 keycloak` in `/etc/hosts` so your browser can resolve the Keycloak redirect target (`up.sh` checks this and offers to add it):

  ```bash
  echo '127.0.0.1 keycloak' | sudo tee -a /etc/hosts
  ```

Start the stack:

```bash
git clone https://github.com/babs/mcp-auth-proxy.git
cd mcp-auth-proxy

bash manifests/docker-compose/scripts/generate-secrets.sh
bash manifests/docker-compose/scripts/up.sh
```

The proxy listens at `http://localhost:8080` (test user `alice` / `changeme`, Keycloak admin at `http://localhost:8180`).

Check the two OAuth discovery endpoints:

```bash
bash manifests/docker-compose/scripts/smoke-test.sh
```

To run the full automated OAuth flow against the running Keycloak stack (requires Go 1.27.5+):

```bash
go test -tags=keycloak_e2e -run '^TestKeycloakE2E' -count=1 .
```

Shut the stack down and clean up volumes when finished:

```bash
bash manifests/docker-compose/scripts/down.sh
```

## Run with your own IdP

1. Register a confidential OAuth/OIDC client on your IdP with redirect URI:

   ```text
   https://mcp.example.com/callback
   ```

2. Generate a signing secret (minimum 32 bytes, shared byte-identically across replicas):

   ```bash
   bash manifests/scripts/generate-signing-secret.sh
   ```

3. Start the proxy with the required variables:

   ```bash
   docker run --rm -p 8080:8080 \
     -e OIDC_ISSUER_URL=https://idp.example.com \
     -e OIDC_CLIENT_ID=mcp-auth-proxy \
     -e OIDC_CLIENT_SECRET='<your-idp-secret>' \
     -e PROXY_BASE_URL=https://mcp.example.com \
     -e UPSTREAM_MCP_URL=http://mcp-backend:8000/mcp \
     -e TOKEN_SIGNING_SECRET='<generated-secret>' \
     -e REDIS_URL=redis://your-redis-host:6379/0 \
     ghcr.io/babs/mcp-auth-proxy:latest
   ```

Ensure both `mcp-backend` and Redis are reachable from the container (for example via a shared `--network` or host networking). By default the metrics listener binds to `127.0.0.1:9090` inside the container; to expose `/metrics` and `/readyz` on a published port, pass `-e METRICS_ADDR=:9090` alongside `-p 127.0.0.1:9090:9090`.

`OIDC_ISSUER_URL` is used verbatim and must match the `issuer` field in `/.well-known/openid-configuration` byte for byte (Authentik publishes it with a trailing slash; Keycloak and Entra do not).

`UPSTREAM_MCP_URL` must include an explicit path such as `/mcp`. That path becomes both the proxy's public mount and the upstream target path.

## Connect an MCP client

Point your MCP client at `https://mcp.example.com/mcp`:

- **PKCE-capable MCP clients** (for example Claude and Claude Code): auto-discover `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`, register via `POST /register` (or use a Client ID Metadata Document URL), and open the browser consent flow.
- **Legacy clients that omit PKCE** (such as older builds of Cursor, MCP Inspector, or ChatGPT): rejected by default while `PKCE_REQUIRED=true`. Supporting them requires setting `PKCE_REQUIRED=false` together with `PROD_MODE=false`.
- **Native desktop clients with custom schemes** (for example Warp): allow the redirect URI explicitly with `REDIRECT_URIS_EXTRA=warp://dev.warp.Warp-Stable/mcp/callback` (or `warp://*`). S256 PKCE is always enforced on custom-scheme redirects.
- **Dedicated deployments**: restrict allowed web/loopback redirect URIs with `REDIRECT_URIS_ALLOWLIST`.

See the [Configuration reference](/docs/reference/configuration/) for every environment variable and tuning knob.
