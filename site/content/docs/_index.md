---
title: Introduction
linkTitle: Documentation
weight: 1
next: /docs/getting-started
---

`mcp-auth-proxy` is an OAuth 2.1 authorization server and reverse proxy that fronts any OIDC-compliant identity provider for private MCP servers.

MCP clients speak OAuth 2.1 + PKCE to the proxy. The proxy authenticates users against your IdP (tested with Keycloak and Microsoft Entra ID; designed for any OIDC-compliant IdP) and forwards verified requests to your unmodified upstream MCP server.

## Quick deploy

```bash
docker run --rm -p 8080:8080 \
  -e OIDC_ISSUER_URL=https://idp.example.com \
  -e OIDC_CLIENT_ID=mcp-auth-proxy \
  -e OIDC_CLIENT_SECRET='<your-idp-secret>' \
  -e PROXY_BASE_URL=https://mcp.example.com \
  -e UPSTREAM_MCP_URL=http://mcp-backend:8000/mcp \
  -e TOKEN_SIGNING_SECRET="$(openssl rand -hex 32)" \
  -e REDIS_URL=redis://your-redis-host:6379/0 \
  ghcr.io/babs/mcp-auth-proxy:latest
```

Ensure both `mcp-backend` and Redis are reachable from the container (for example via a shared `--network` or host networking). Point your MCP client at `https://mcp.example.com/mcp`. The proxy handles RFC 9728 discovery, RFC 8414 metadata, RFC 7591 dynamic client registration, CIMD URL client IDs, PKCE, consent, and OIDC federation.

## Where to go next

{{< cards >}}
  {{< card link="getting-started" title="Getting started" icon="terminal" subtitle="Run the local Keycloak + Redis demo stack or start the container directly." >}}
  {{< card link="deployment" title="Deployment" icon="server" subtitle="Kubernetes invariants, production kustomize overlay, and Cosign image verification." >}}
  {{< card link="reference/configuration" title="Configuration reference" icon="cog" subtitle="Full environment variable reference, rate limits, CIMD, and Prometheus metrics." >}}
  {{< card link="reference/architecture" title="Architecture & spec" icon="document-text" subtitle="Protocol flows, AEAD token sealing, error codes, and endpoint contracts." >}}
  {{< card link="security/threat-model" title="Threat model" icon="shield-check" subtitle="STRIDE coverage matrix linked to code, tests, and runbooks." >}}
  {{< card link="runbooks" title="Runbooks" icon="book-open" subtitle="Key rotation, bulk revocation, Redis outages, IdP outages, and triage." >}}
{{< /cards >}}
