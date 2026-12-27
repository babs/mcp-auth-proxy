---
title: mcp-auth-proxy
layout: hextra-home
---

<div class="hx:mt-4">
{{< hextra/hero-badge link="https://github.com/babs/mcp-auth-proxy/releases" >}}
  <div class="hx:w-2 hx:h-2 hx:rounded-full hx:bg-primary-400"></div>
  <span>Apache 2.0 · Go static binary · Signed OCI images</span>
  {{< icon name="arrow-circle-right" attributes="height=14" >}}
{{< /hextra/hero-badge >}}
</div>

<div class="hx:mt-6 hx:mb-6">
{{< hextra/hero-headline >}}
  OAuth 2.1 + OIDC bridge&nbsp;<br class="hx:sm:block hx:hidden" />for private MCP servers
{{< /hextra/hero-headline >}}
</div>

<div class="hx:mb-8">
{{< hextra/hero-subtitle >}}
  Drop mcp-auth-proxy in front of any private MCP server and federate login to your existing OIDC IdP.&nbsp;<br class="hx:sm:block hx:hidden" />Stateless AEAD tokens, PKCE, consent page, and Redis replay protection on by default.
{{< /hextra/hero-subtitle >}}
</div>

<div class="hx:mb-6 hero-cta-row">
  {{< hextra/hero-button text="Get started" link="docs/getting-started" >}}
  <a class="not-prose hero-secondary-btn" href="docs/">
    Read the docs
  </a>
  <a class="not-prose hero-secondary-btn" href="https://github.com/babs/mcp-auth-proxy" target="_blank" rel="noreferrer">
    View on GitHub
  </a>
</div>

<div class="hero-standards-strip hx:mb-12">
  <a class="not-prose hero-rfc-pill" href="docs/reference/conformance/">MCP Auth 2026-07-28</a>
  <a class="not-prose hero-rfc-pill" href="docs/reference/conformance/">OAuth 2.1 draft-13</a>
  <a class="not-prose hero-rfc-pill" href="docs/reference/conformance/">RFC 8414</a>
  <a class="not-prose hero-rfc-pill" href="docs/reference/conformance/">RFC 9728</a>
  <a class="not-prose hero-rfc-pill" href="docs/reference/conformance/">RFC 7591</a>
  <a class="not-prose hero-rfc-pill" href="docs/reference/conformance/">RFC 7636 PKCE</a>
  <a class="not-prose hero-rfc-pill" href="docs/reference/conformance/">RFC 8707</a>
  <a class="not-prose hero-rfc-pill" href="docs/reference/conformance/">RFC 9207</a>
  <a class="not-prose hero-rfc-pill" href="docs/reference/conformance/">CIMD draft-02</a>
</div>

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="Zero auth code in your MCP server"
    subtitle="Speaks OAuth 2.1 + S256 PKCE to Claude, Claude Code, and other MCP clients, then reverse-proxies authenticated traffic to your unmodified backend."
    link="docs/getting-started"
    class="hero-visual-card"
    image="/images/hero-flow.svg"
    style="background: radial-gradient(ellipse at 50% 80%,rgba(56,189,248,0.14),hsla(0,0%,100%,0));"
  >}}
  {{< hextra/feature-card
    title="Stateless tokens, replay-safe"
    subtitle="Registrations, codes, and tokens are AEAD-sealed with AES-256-GCM and audience-bound. Redis enforces single-use codes and refresh-family revocation."
    link="docs/reference/architecture"
    class="hero-visual-card"
    image="/images/hero-tokens.svg"
    style="background: radial-gradient(ellipse at 50% 80%,rgba(129,140,248,0.15),hsla(0,0%,100%,0));"
  >}}
  {{< hextra/feature-card
    title="Safe defaults and startup gates"
    subtitle="PROD_MODE=true fails startup on unsafe settings such as disabled PKCE, rate limiting, or Redis. Ships with Prometheus metrics, /readyz, and runbooks."
    link="docs/deployment"
    class="hero-visual-card"
    image="/images/hero-posture.svg"
    style="background: radial-gradient(ellipse at 50% 80%,rgba(52,211,153,0.14),hsla(0,0%,100%,0));"
  >}}
{{< /hextra/feature-grid >}}

<div class="hero-quickstart">

## Quick start

<p class="hero-quickstart-sub">Run the container against your OIDC IdP, spin up the local Keycloak demo stack, or validate and adapt the production Kubernetes overlay.</p>

{{< tabs >}}
{{< tab name="Docker" >}}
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
Ensure `mcp-backend` and Redis are reachable from the container (for example via `--network`). See [Getting started](/docs/getting-started/) for IdP setup and client connection details.
{{< /tab >}}
{{< tab name="Demo stack" >}}
```bash
git clone https://github.com/babs/mcp-auth-proxy.git
cd mcp-auth-proxy
echo '127.0.0.1 keycloak' | sudo tee -a /etc/hosts

bash manifests/docker-compose/scripts/generate-secrets.sh
bash manifests/docker-compose/scripts/up.sh
bash manifests/docker-compose/scripts/smoke-test.sh
```
DEMO ONLY (local HTTP, hardcoded `alice` / `changeme`, Docker Compose v2 required). See [Getting started](/docs/getting-started/#run-the-local-demo-stack).
{{< /tab >}}
{{< tab name="Kubernetes" >}}
```bash
git clone https://github.com/babs/mcp-auth-proxy.git
cd mcp-auth-proxy

# Inspect and validate the production kustomize overlay before adapting values (requires kubectl and mikefarah/yq)
bash manifests/overlays/production/check.sh
```
Adapt [`manifests/overlays/production/`](https://github.com/babs/mcp-auth-proxy/tree/master/manifests/overlays/production) with your IdP, ingress, upstream, managed Redis, and `TRUSTED_PROXY_CIDRS`. See [Deployment](/docs/deployment/).
{{< /tab >}}
{{< /tabs >}}

</div>

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="Bring any OIDC IdP"
    icon="key"
    link="docs/reference/conformance"
    subtitle="Uses standard OIDC discovery with zero vendor-specific code. Tested with Keycloak and Microsoft Entra ID; designed for any OIDC-compliant IdP."
  >}}
  {{< hextra/feature-card
    title="Client ID Metadata Documents"
    icon="globe-alt"
    link="docs/reference/configuration"
    subtitle="Resolves https:// client_id URLs behind an RFC 6890 SSRF boundary, bounded cache, and optional host allowlist, alongside RFC 7591 dynamic registration."
  >}}
  {{< hextra/feature-card
    title="Consent page and readable errors"
    icon="shield-check"
    link="docs/security/threat-model"
    subtitle="Blocks silent phishing flows with a proxy-rendered consent screen and returns human-readable HTML error pages with support codes in browsers."
  >}}
  {{< hextra/feature-card
    title="Optional IdP token forwarding"
    icon="refresh"
    link="docs/reference/architecture#upstream-idp-token-forwarding-opt-in"
    subtitle="Opt in via UPSTREAM_FORWARD_IDP_TOKEN so the upstream MCP server can call APIs as the user while IdP tokens stay sealed at rest."
  >}}
  {{< hextra/feature-card
    title="Operational runbooks included"
    icon="book-open"
    link="docs/runbooks"
    subtitle="Documented procedures for zero-downtime key rotation, bulk revocation via REVOKE_BEFORE, Redis outages, IdP outages, and consent denial spikes."
  >}}
  {{< hextra/feature-card
    title="Signed multi-arch releases"
    icon="badge-check"
    link="docs/deployment#verifying-published-images"
    subtitle="Static linux/amd64 and linux/arm64 images on GHCR with SLSA provenance, SBOM attestations, and keyless Cosign signatures anchored in Rekor."
  >}}
{{< /hextra/feature-grid >}}
