# SPEC — mcp-auth-proxy

## Objective

Reverse proxy in Go acting as an OAuth 2.1 Authorization Server compatible with the MCP auth spec, federating authentication to any OIDC Identity Provider (Keycloak, Microsoft Entra ID, Auth0, Okta, Google...) via auto-discovery. It lets MCP clients (claude.ai, Claude Code) access a private MCP server through a standard PKCE flow.

Companion docs: [`docs/conformance.md`](docs/conformance.md) (RFC claim matrix + IdP evidence), [`docs/threat-model.md`](docs/threat-model.md) (STRIDE coverage with code + test + runbook links).

---

## Standards Conformance

This proxy MUST conform to the following specifications:

| Spec | Usage |
|---|---|
| [OAuth 2.1 (draft-ietf-oauth-v2-1-13)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13) | Authorization code + PKCE flow, token handling, security requirements. Draft-13 is the version pinned by MCP Authorization 2026-07-28; the IETF OAuth WG has since published `draft-15` — deltas tracked separately and not yet adopted here |
| [RFC 8414 — OAuth 2.0 Authorization Server Metadata](https://datatracker.ietf.org/doc/html/rfc8414) | `GET /.well-known/oauth-authorization-server` discovery endpoint |
| [RFC 7591 — OAuth 2.0 Dynamic Client Registration](https://datatracker.ietf.org/doc/html/rfc7591) | `POST /register` — automatic client registration for MCP clients |
| [Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document-02)](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-02.html) | An `https://` URL as `client_id`: `/authorize` fetches the document at that URL for `client_name` and `redirect_uris`; `client_id_metadata_document_supported: true` in AS metadata; `CIMD_ENABLED=false` opts out |
| [RFC 9728 — OAuth 2.0 Protected Resource Metadata](https://datatracker.ietf.org/doc/html/rfc9728) | `GET /.well-known/oauth-protected-resource` — MCP clients discover the AS through this endpoint; `WWW-Authenticate` header on 401 responses MUST include `resource_metadata` URL |
| [RFC 8707 — Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/rfc/rfc8707.html) | `resource` parameter accepted in `/authorize` and `/token` requests |
| [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636) | `code_verifier` must be 43-128 characters, `code_challenge_method` must be `S256` |
| [RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207) | `iss` parameter on every authorization response (success and error redirects); `authorization_response_iss_parameter_supported: true` in AS metadata |
| [MCP Authorization Spec (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) | End-to-end MCP auth flow combining the above RFCs |

### Claude-specific requirements

- Claude's OAuth callback URL: `https://claude.ai/api/mcp/auth_callback` (may migrate to `https://claude.com/api/mcp/auth_callback`)
- Claude's OAuth client name: `Claude`
- Claude supports Dynamic Client Registration (DCR)
- Claude supports both SSE and Streamable HTTP transports (SSE may be deprecated)
- Claude supports token expiry and refresh

---

## Architecture

```
MCP Client (claude.ai / Claude Code)
    │
    │  0. MCP request → 401 + WWW-Authenticate header
    │  1. GET /.well-known/oauth-protected-resource  (RFC 9728)
    │  2. GET /.well-known/oauth-authorization-server (RFC 8414)
    │  3. POST /register  (RFC 7591 Dynamic Client Registration)
    │  4. GET /authorize  (PKCE + resource param)
    │  5. POST /token     (+ resource param)
    │  6. MCP requests with Bearer token
    ▼
mcp-auth-proxy  (this service)
    │
    │  Federates auth → OIDC IdP (Keycloak, Entra, Auth0...)
    │  Validates incoming Bearer tokens
    │  Forwards requests to upstream MCP server
    ▼
Upstream MCP Server (target, unmodified)
```

### Stateless design

All transient OAuth state (client registrations, authorize sessions, authorization codes, refresh tokens) is AES-GCM encrypted into the tokens and URL parameters themselves. Any instance sharing the same `TOKEN_SIGNING_SECRET` can handle any request — no shared storage, no sticky sessions.

| Flow state | Encrypted into | Carries audience? |
|---|---|---|
| Client registration | `client_id` (encrypted blob, 7d default TTL — configurable via `CLIENT_REGISTRATION_TTL`) | yes |
| Authorize session | IdP `state` parameter (encrypted blob, 10min TTL) | yes |
| Authorization code | `code` parameter (encrypted blob, 60s TTL) | yes |
| Access token | Opaque token (encrypted claims, 1h TTL; at most 1h in forwarding mode, `min(1h, IdP expiry − 60 s)`) | yes |
| Refresh token | Opaque token (encrypted claims + `iat`, `REFRESH_TOKEN_TTL` TTL, default 7d) | yes |
| IdP refresh / access token (forwarding mode only) | the authorization `code` (refresh token only), the refresh token (refresh token) and the access token (access token) — see [Upstream IdP token forwarding](#upstream-idp-token-forwarding-opt-in) | inherited from the carrier |

#### Audience binding (cross-instance replay protection)

Every sealed payload carries the proxy's `PROXY_BASE_URL` as an `audience` field, populated at creation time and verified on every open. Two deployments accidentally sharing the same `TOKEN_SIGNING_SECRET` (e.g. by copy-pasted Helm values, mirrored DR configs, or a shared `Secret`) cannot replay each other's tokens — the receiving instance rejects any payload whose audience does not match its own `PROXY_BASE_URL`.

The check is enforced in:
- `middleware/auth.go:Validate` — access token bearer check
- `handlers/authorize.go` — `sealedClient` open
- `handlers/callback.go` — `sealedSession` open (before the IdP exchange runs)
- `handlers/token.go:handleAuthorizationCode` — `sealedCode` and `sealedClient` open
- `handlers/token.go:handleRefreshToken` — `sealedRefresh` and `sealedClient` open

Within a single deployment this is invisible: the audience always matches and nothing changes for clients. The cost is one string comparison per check.

Trade-offs:
- **No per-token revocation**, with or without a replay store: an access token stays valid until it expires or `REVOKE_BEFORE` passes its `iat`, even after a replayed code has revoked its refresh family. Mitigated by the short access token TTL (1h) and `REVOKE_BEFORE` for bulk revocation.
- **Authorization codes are replayable** within their 60-second TTL when no replay store is configured. Mitigated by PKCE (the attacker also needs the `code_verifier`) and the short window. Set `REDIS_URL` to make codes strictly single-use across replicas (RFC 6749 §4.1.2).
- **Bulk revocation** via `REVOKE_BEFORE`: set to the current timestamp and redeploy — tokens issued before the cutoff are rejected: access tokens by `iat`, authorization codes by `iat` (falling back to `exp - 60s`), and refresh tokens by their family's first issuance (`FamilyIssuedAt`, else `iat`). The family stamp is inherited across rotations, so an attacker holding a leaked refresh cannot rotate it past the cutoff and keep minting fresh access tokens. Incident response: rotate `REVOKE_BEFORE` and watch a `kubectl rollout status` complete before assuming the cutoff is enforced fleet-wide.

### Replay protection (Redis-backed, required by default)

`REDIS_REQUIRED` defaults to `true`: the proxy fails startup with `Fatal` if `REDIS_URL` is unset. Stateless mode is an explicit opt-out (`REDIS_REQUIRED=false`) for dev or single-replica deployments that accept the trade-off.

Set `REDIS_URL` (e.g. `redis://redis:6379/0`, or `rediss://` for TLS) to enable two layered protections backed by Redis `SET NX` / `EXISTS`. All Redis keys are namespaced with `REDIS_KEY_PREFIX` (default `mcp-auth-proxy:`) so multiple proxy deployments can safely share a single Redis DB without key collisions:

- **Single-use authorization codes.** Each code carries a unique `tid` (UUID); `/token` claims the key atomically, so a second exchange attempt is rejected with `invalid_grant` + `error_code: code_replay`. Claim TTL matches the remaining code lifetime.
- **Refresh rotation with reuse detection** (RFC 6749 §10.4 / OAuth 2.1 §4.3.1). Each refresh carries a unique `tid` and a `fam` (family ID). The `fam` is seeded at `/callback` (on the sealed code) and inherited by every refresh that descends from it, so a replayed authorization code (per RFC 6749 §4.1.2) and a replayed refresh both target the same family marker — the legitimate holder and the attacker are revoked together. On rotation the old `tid` is claimed; replaying an already-rotated token past the `REFRESH_RACE_GRACE_SEC` window is detected as reuse, revokes the whole family (`refresh_family_revoked:<fam>` marker, fixed 2160h (90-day) TTL, the `REFRESH_TOKEN_TTL` cap, so it outlives every token of the lineage), and any subsequent use of any sibling refresh is rejected with `error_code: refresh_family_revoked`. The compromised lineage stops minting tokens; both parties are forced back through `/authorize`. A *racing* second submit inside the grace window (parallel-tab refresh, slow-network double-submit) returns 429 `refresh_concurrent_submit` instead — another submit claimed the token first (its own rotation may still be running, or fail), no family is killed, and the racing client retries with the new refresh once it lands.

On Redis failure the handler fails closed (503 `server_error` / `error_code: replay_store_unavailable`) rather than issuing tokens against an unknown replay state. When `REDIS_URL` is unset the proxy stays fully stateless: codes remain replayable within the 60s TTL (mitigated by PKCE), and refresh tokens rotate without reuse detection. The exception is `UPSTREAM_FORWARD_IDP_TOKEN=true`, which then uses an in-memory replay store (single instance only).

---

## Configuration

### Migration notes (breaking changes since the previous spec)

Defaults were tightened to enforce the strict OAuth 2.1 / MCP posture. An operator pulling a new image without re-reading the config table will hit a hard `Fatal` at startup for most of these; `RENDER_CONSENT_PAGE` instead changes the shape of the `/authorize` response.

- **`UPSTREAM_MCP_URL` now requires an explicit path.** Origin-only URLs (`http://backend`, `http://backend/`) used to be the only legal shape; they are now rejected. The path is the proxy's public mount AND the path forwarded upstream — pick what your upstream actually serves (FastMCP default: `/mcp`). The path is also restricted to RFC 3986 unreserved characters plus `/`, so `:`, `*`, `{`, `}`, `@`, `+` etc. are rejected — they would otherwise silently register chi router patterns instead of literal segments.
- **`PROD_MODE` now defaults to `true`.** Was `false`. Strict mode rejects every relaxation flag (`PKCE_REQUIRED=false`, `COMPAT_ALLOW_STATELESS=true`, `REDIS_REQUIRED=false`, `REDIS_URL` empty, `OIDC_ALLOW_INSECURE_HTTP=true`, a weak `TOKEN_SIGNING_SECRET`, legacy `TRUST_PROXY_HEADERS=true` without `TRUSTED_PROXY_CIDRS`; `RATE_LIMIT_ENABLED=false` joined the list later, see below). Existing dev / single-replica deployments that depended on those flags must set `PROD_MODE=false` explicitly.
- **`RENDER_CONSENT_PAGE` now defaults to `true`.** Was `false`. `/authorize` now returns a 200 HTML consent page instead of a 302 to the IdP; the user clicks Approve or Deny on a `<form action="/consent" method="POST">`. Closes the open-DCR-plus-active-IdP-session silent-issuance phishing class. Browser-driven MCP clients (claude.ai, Claude Code, Cursor, MCP Inspector, ChatGPT) follow the form transparently. **If you drive `/authorize` from a non-browser caller** (CI rig, scrape test, headless agent that expected a 302), you have two options: set `RENDER_CONSENT_PAGE=false` to keep the legacy silent redirect, or update the caller to handle a 200 HTML response with a `consent_token`-bearing form (see `keycloak_e2e_test.go::approveConsent` for the reference walk-through).
- **`POST /consent` with `action=approve` now requires `confirm=yes`.** The consent page renders a required confirmation checkbox to block single-click double-clickjacking against the Approve button (`action=deny` carries `formnovalidate` and does not require it). Headless callers posting `action=approve` without `confirm=yes` now receive a 200 re-rendered consent page with a fresh `consent_token` instead of the navigation interstitial; add `confirm=yes` to headless approval POSTs.
- **`/callback` now requires the flow cookie set on approval.** The browser that completes the sign-in must be the one that approved it, so a sign-in finished in another browser (IdP magic link, app handoff) answers 403 `callback_cookie_invalid`. A headless caller must keep cookies between `/authorize` (or `POST /consent`) and `/callback`, `RENDER_CONSENT_PAGE=false` included. During a rolling upgrade, a flow approved on an old replica and returned to a new one may be refused and has to be restarted; old replicas do not enforce the check until they are gone.
- **Request headers spelled with underscores or dots (`X_User_Sub`, `X.User.Sub`, `X_Forwarded_For`, …) are stripped like their dashed names** before the upstream. Reserved names in chunked request trailers and inbound `Upgrade` headers are also stripped, so WebSocket or h2c protocol upgrades are no longer tunnelled to the upstream even when `RATE_LIMIT_ENABLED=false`.
- **`POST /consent` with an `Authorization` header now answers 400, not 401.** A challenge-less 401 violates RFC 7235 §3.1, and a challenge would pop a browser credential dialog on an endpoint that rejects credentials by design. Any harness asserting 401 there breaks.
- **`/authorize`, `/consent` and `/callback` now answer `text/html` to a caller sending `Accept: text/html`.** Many HTTP clients send that by default, so a non-browser caller that previously received JSON now receives a ~1.3 kB page on the same status and with the same `error`/`error_code`. Send `Accept: application/json` (or no `Accept`) to keep the JSON body. `/token`, `/register` and discovery are unaffected whatever they ask for.
- **Wrong-method and unrouted requests now carry a body.** chi's defaults returned an empty 405 and a `text/plain` 404; both now answer JSON, or the error page on a browser-facing path with a real navigation.
- **Request headers are capped at 64 KB on both listeners** (`MaxHeaderBytes`), down from net/http's 1 MB default. Over that, net/http answers `431 Request Header Fields Too Large` before any middleware, so it appears in no access log and no metric. The `groups` claim inside an access token is capped at mint time (`GROUPS_CLAIM_MAX_BYTES`, default 32 KB, range `[1 KB, 40 KB]`) to keep the proxy's own bearer token inside that budget — watch `mcp_auth_groups_claim_truncated_total`.
- **`PROD_MODE=true` now also rejects `RATE_LIMIT_ENABLED=false`.** The per-IP buckets are the only bound on the unauthenticated pre-auth surface, and the browser-facing error page makes a typical rejection ~13x the JSON body it replaced (~16x on the throttle path). A production pod running both settings now fails startup; keep the limiter on, or set `PROD_MODE=false` if a WAF genuinely enforces the bound upstream.

All configuration is via environment variables.

| Variable | Description | Example |
|---|---|---|
| `OIDC_ISSUER_URL` | OIDC Issuer URL (auto-discovery via `/.well-known/openid-configuration`) | `https://keycloak.example.com/realms/myrealm` or `https://login.microsoftonline.com/{tenant}/v2.0` |
| `OIDC_CLIENT_ID` | OIDC client ID registered with the IdP | `xxxxxxxx-...` |
| `OIDC_CLIENT_SECRET` | OIDC client secret | `...` |
| `PROXY_BASE_URL` | Public URL of this proxy | `https://mcp-proxy.example.com` |
| `UPSTREAM_MCP_URL` | Upstream MCP URL. Path is mandatory and is used verbatim as both the proxy's public mount AND the path forwarded upstream (dot-segments, backslashes, and percent-encoded path separators are rejected with 400). Query, fragment, userinfo, origin-only URLs (no path / lone `/`), and paths that collide with a reserved control-plane route (`/healthz`, `/register`, `/authorize`, `/consent`, `/callback`, `/token`, `/.well-known`) are rejected at startup. | `http://mcp-server:8080/mcp` |
| `LISTEN_ADDR` | Bind address | `:8080` |
| `METRICS_ADDR` | Prometheus metrics bind address. Default `127.0.0.1:9090` — loopback only so `/metrics` and `/readyz` are never exposed on the public interface. Override to `:9090` or a specific interface when a Prometheus scraper must reach the pod over the network | `127.0.0.1:9090` (default) |
| `TOKEN_SIGNING_SECRET` | Secret for AES-GCM opaque tokens (min 32 bytes, shared across all instances) | `...` |
| `LOG_LEVEL` | `debug`, `info`, `warn` | `info` |
| `GROUPS_CLAIM` | Flat claim name in the OIDC id_token containing user groups | `groups` (default) |
| `ALLOWED_GROUPS` | Comma-separated group allowlist. Empty = allow all authenticated users | `admin,mcp-users` |
| `REVOKE_BEFORE` | RFC3339 timestamp — tokens issued before this are rejected (bulk revocation): access tokens by `iat`, authorization codes by `iat`, refresh tokens by their family's first issuance (`FamilyIssuedAt`, else `iat`). Empty = disabled | `2026-03-28T12:00:00Z` |
| `REFRESH_TOKEN_TTL` | Sliding refresh-token lifetime, sealed per token and re-armed at every rotation. Go duration, default `168h` (7d), range `[1h, 2160h]`; empty = default, anything else out of range fails startup. Above `168h` startup fails when forwarding runs on the in-memory replay store. Startup warns (`refresh_token_ttl_exceeds_client_registration_ttl`) when set above a non-zero `CLIENT_REGISTRATION_TTL`. See `docs/configuration.md` for the security and sizing trade-offs | `1440h` |
| `REFRESH_FAMILY_MAX_AGE` | Cap on a refresh lineage's total age, counted from its first issuance (`FamilyIssuedAt`, else `iat`), whatever its rotations. Go duration, off by default; empty, `0` or `0s` = disabled; negative or non-zero below the effective `REFRESH_TOKEN_TTL` fails startup. Applies to refresh tokens already issued. Past it, refresh gets `invalid_grant` + `error_code: refresh_family_max_age`. Startup warns (`refresh_family_max_age_exceeds_client_registration_ttl`) when set above a non-zero `CLIENT_REGISTRATION_TTL` (unset = `168h`) | `2160h` |
| `PKCE_REQUIRED` | Require PKCE on /authorize (default `true`). Set `false` for Cursor, MCP Inspector, ChatGPT compat. Custom-scheme redirects (`REDIRECT_URIS_EXTRA`) require client S256 regardless | `true` |
| `CIMD_ENABLED` | Accept an `https://` URL as `client_id` (Client ID Metadata Documents; default `true`, any value other than `false` (case-insensitive) keeps it on). When `false`, a URL `client_id` is an unknown client at `/authorize` and `/token` (`client_id_unknown`, denial reason `client_id_invalid`, log field `kind=cimd_disabled`), nothing is fetched, and `client_id_metadata_document_supported` is absent from the AS metadata. Not a `PROD_MODE` violation either way | `true` |
| `CIMD_ALLOWED_HOSTS` | Comma-separated hosts an `https://` `client_id` may name (draft -02 §8.9): a hostname (`app.example.com`, case-insensitive) or a suffix glob (`*.example.com`: any host with at least one label before `.example.com`, not the apex); IDNs as their A-label (punycode). Judged after the URL rules and before any fetch; a refused host answers `client_metadata_host_not_allowed` (result `host_not_allowed`). Re-checked at `/token` on both grants (same code, denial reason `cimd_host_not_allowed`, no fetch), so narrowing the list ends the sessions of clients published outside it. Empty = every public host. Fail startup: a scheme, path or port, a bare `*`, a `*` anywhere but as the leading `*.`, an empty label, a non-hostname character. Entries are logged in `startup_config.cimd_allowed_hosts`. Not a `PROD_MODE` item | empty (default) |
| `SHUTDOWN_TIMEOUT` | Graceful shutdown deadline. Raise above the longest expected SSE stream so rolling deploys do not cut MCP sessions mid-stream. Match `terminationGracePeriodSeconds` in K8s | `120s` (default) |
| `REDIS_URL` | Enables single-use authorization codes and refresh rotation with reuse detection (OAuth 2.1 §4.3.1) across replicas. `rediss://` for TLS. On Redis failure the proxy fails closed (503) | `redis://redis:6379/0` |
| `REDIS_REQUIRED` | Fail startup (`logger.Fatal`) when `REDIS_URL` is unset. Default `true` — stateless mode leaves authorization codes / refresh tokens replayable within their TTL (findings C3/C4). Set `false` only for dev or single-replica deployments that accept the trade-off | `true` (default) |
| `REDIS_KEY_PREFIX` | Prefix applied to every Redis key (default `mcp-auth-proxy:`). Override when sharing a Redis DB between multiple proxy deployments to avoid key collisions. Set explicitly to empty (`REDIS_KEY_PREFIX=`) to opt out of namespacing | `prod-mcp:` |
| `RATE_LIMIT_ENABLED` | Per-IP rate limiting on pre-auth endpoints and on the authenticated MCP route (default `true`). Keyed on the stripped `RemoteAddr` by default; set `TRUST_PROXY_HEADERS=true` to honor `X-Forwarded-For`/`X-Real-IP`/`True-Client-IP` behind a trusted frontend | `true` |
| `TRUST_PROXY_HEADERS` | Legacy blanket trust of `X-Forwarded-For`/`X-Real-IP`/`True-Client-IP` when keying the rate limiter (default `false`). Prefer `TRUSTED_PROXY_CIDRS`; `PROD_MODE=true` rejects this flag unless CIDRs are configured, otherwise a direct client can trivially mint its own rate-limit key and bypass the limiter | `false` (default) |
| `MCP_PER_SUBJECT_CONCURRENCY` | Per-subject in-flight request cap on the authenticated MCP route (default `16`). A runaway or compromised client identity cannot saturate the proxy / upstream pool at the expense of others. Entries for subjects with no in-flight work are reclaimed by a background pruner after ≥5 min idle so map memory stays proportional to active principals, not the lifetime set of ever-seen subjects. `0` disables the limit. Excess requests return 503 `temporarily_unavailable` with `Retry-After: 1` and increment `mcp_auth_access_denied_total{reason="subject_concurrency_exceeded"}` | `16` (default) |
| `COMPAT_ALLOW_STATELESS` | When `true`, `/authorize` synthesizes a `state` server-side if the client omits it (legacy MCP Inspector / Cursor). Default `false` — strict mode redirects (302) to `redirect_uri` with `error=invalid_request` because a silent server-synth hides client-side CSRF bugs. `mcp_auth_access_denied_total{reason="state_missing"}` is incremented either way so operators can see how many clients still rely on the compat path | `false` (default) |
| `MCP_LOG_BODY_MAX` | Max bytes buffered per authenticated request for JSON-RPC method extraction into access logs (default `65536`). `0` disables buffering — no `rpc_method`/`rpc_tool`/`rpc_id` fields are emitted. Triggered for `Content-Type: application/json` when `Content-Length` is within the limit or unknown (`Transfer-Encoding: chunked`); chunked bodies larger than the limit pass through intact without parsing | `65536` (default) |
| `ACCESS_LOG_SKIP_RE` | Go RE2 regexp matched against `r.URL.Path` on the public listener only. Matching paths are dropped from the access log; handler response, Prometheus counters, and panic recovery are unaffected. Compiled once at startup; invalid pattern is fatal. RE2 is linear-time — no ReDoS surface. Whitespace-only values are treated as unset. `/readyz` and `/metrics` live on `METRICS_ADDR` and never reach this middleware. Always anchor with `^…$`; unanchored substrings can match unrelated upstream paths and `.*` silences the entire access log | `^/healthz$` |
| `GROUPS_CLAIM_MAX_BYTES` | Byte budget for the `groups` claim sealed into an access token; excess dropped at mint time with a `groups_claim_truncated` WARN naming the subject. Range `[1024, 40960]` — the ceiling is measured, since the seal expands the claim ~1.39x and 40 KB of groups already fills 56 KB of the 64 KB header block. With `UPSTREAM_FORWARD_IDP_TOKEN=true` the IdP access token's length comes off this budget first | `32768` |
| `PROD_MODE` | Strict-posture gate. Default `true` — fails startup if any compatibility flag that weakens a security control is set (`PKCE_REQUIRED=false`, `COMPAT_ALLOW_STATELESS=true`, `REDIS_REQUIRED=false`, `RATE_LIMIT_ENABLED=false`, `REDIS_URL` empty, `OIDC_ALLOW_INSECURE_HTTP=true`, a weak `TOKEN_SIGNING_SECRET`, or legacy `TRUST_PROXY_HEADERS=true` without `TRUSTED_PROXY_CIDRS`). Set `PROD_MODE=false` explicitly for dev / single-replica work that needs one of the relaxation toggles | `true` (default) |
| `TRUSTED_PROXY_CIDRS` | Comma-separated CIDRs of peers whose `X-Forwarded-For`/`X-Real-IP`/`True-Client-IP` headers are honored for rate-limit keying. Other peers fall back to `RemoteAddr`. Preferred over `TRUST_PROXY_HEADERS`; takes precedence when both are set | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` |
| `MCP_RESOURCE_NAME` | Optional human-readable display name advertised under `resource_name` in the RFC 9728 PRM. Used by MCP clients for consent / UI display. Field is omitted when unset | `ACME MCP` |
| `UPSTREAM_AUTHORIZATION_HEADER` | When non-empty, sent verbatim as the `Authorization` header on every request to the upstream MCP backend (full value incl. scheme, e.g. `Bearer s3cr3t`). Treat as a secret — mount from a Secret, not a ConfigMap. Mutually exclusive with `UPSTREAM_FORWARD_IDP_TOKEN` | `Bearer xyz` |
| `UPSTREAM_FORWARD_IDP_TOKEN` | `true` forwards the signed-in user's IdP access token to the upstream as `Authorization: Bearer`. Always runs with a replay store: `REDIS_URL`, required under `PROD_MODE` (startup fails without it). Outside `PROD_MODE`, with `REDIS_REQUIRED=false` and no `REDIS_URL`, the proxy uses an in-memory store and logs `replay_store_in_memory`: single instance only, state lost on restart. Mutually exclusive with `UPSTREAM_AUTHORIZATION_HEADER`. See [Upstream IdP token forwarding](#upstream-idp-token-forwarding-opt-in) | `false` (default) |
| `OIDC_EXTRA_SCOPES` | Space-separated scopes appended to `openid email profile` on the IdP authorize request and, in forwarding mode, on every IdP refresh request. Operator-only: clients still cannot request scopes | empty (default) |
| `REDIRECT_URIS_EXTRA` | Comma-separated custom-scheme redirect URIs `/register` accepts for native clients: exact URIs (no commas, max 512 bytes, matched byte-exactly) or `<scheme>://*` (any URI of that scheme passing the same shape checks). Schemes are case-insensitive. Re-checked at `/authorize` and on both `/token` grants; `/authorize` also requires S256 PKCE for these redirects whatever `PKCE_REQUIRED` says. Fail startup: `http`/`https`, other wildcards, fragment, userinfo, opaque, neither host nor path, an unencoded space / control character / non-ASCII character / `"` / `<` / `>` / percent-encoded control character `%00`–`%1f`, `%7f` (IRIs must be percent-encoded, as must `\|`, `{`, `}`, `\`, `^` and backtick in the path; the query accepts them), a query with `;` separators or an invalid percent-escape, non-canonical form, and the denied schemes `javascript`, `data`, `file`, `vbscript`, `blob`, `about`, `intent`, `view-source`, `jar`, `filesystem`, `chrome`, `chrome-extension`, `moz-extension`, `ms-settings`, `ws`, `wss`, `ms-msdt`, `search-ms`, `search`, `ms-officecmd`, `ms-word`, `ms-excel`, `ms-powerpoint`, `ms-cxh`, `ms-cxh-full`, `ms-appinstaller`, `its`, `ms-its`, `mk`, `hcp`, `res`, `shell`, `smb`, `ms-access`, `ms-visio`, `ms-project`, `ms-publisher`, `ms-spd`, `ms-infopath`, `onenote`, `microsoft-edge`, `ie.http`, `jnlp`, `jnlps`, `ms-search`, `ms-help`, `ldap`, `ms-quick-assist`, `ms-browser-extension`, `x-apple.systempreferences` | empty (default) |
| `REDIRECT_URIS_ALLOWLIST` | Comma-separated `http`/`https` redirect URIs `/register` accepts. Empty = no restriction. When set, an `https` or loopback `http` `redirect_uri` must match an entry: exact, except that the scheme is case-insensitive, a loopback entry matches as a registered loopback URI does at `/authorize` (any port, and the other tolerances of "redirect_uri shape"), and one `*` in the path of a non-loopback entry without query stands for one or more unreserved characters (RFC 3986 §2.3: letters, digits, `-`, `.`, `_`, `~`), `.` and `..` alone excluded, so within one path segment; `localhost` is written in lower case; loopback is no longer accepted implicitly. Custom schemes stay under `REDIRECT_URIS_EXTRA`. Re-checked at `/authorize` (requested URI) and `/token` (the session's URI: the code's `redirect_uri`, which the refresh token records across rotations, by position for a registered client and in full for a metadata-document client; a DCR session started before v2.3.0, or whose refresh token a release older than v2.3.0 rotated, carries no index (later rotations do not add it) and passes only if every registered `http(s)` URI is admitted). `/register` refusals log `register_redirect_uri_not_allowlisted` (scheme, host, path); `client_registered`, `callback_success`, `token_refreshed` and `access_denied_redirect_uri_not_allowlisted` carry the redirect URI(s) without query values (capped at 512 bytes; a trailing `?` marks a dropped query even when truncated). Fail startup: `*` outside the path, in a loopback entry, with a query or more than once, custom scheme, missing scheme, loopback entry with a port, opaque, no host, fragment, userinfo, `http` to a non-loopback host, unparsable, over 512 bytes | empty (default) |
| `MAX_REDIRECT_URIS` | Maximum number of `redirect_uris` accepted per client registration (`POST /register`) and per Client ID Metadata Document. Range `[1, 100]`; out-of-range or non-integer values fail startup. `POST /register` also checks `FitsOpenCap` so a sealed `client_id` never exceeds `open()`'s 16 KiB cap | `20` (default) |
| `TOKEN_SIGNING_SECRETS_PREVIOUS` | Whitespace-separated retired signing secrets accepted on Open during a rolling rotation. New seals always use `TOKEN_SIGNING_SECRET` (primary); Open tries primary first, then each previous entry. Each entry must be ≥32 bytes | `<old1> <old2>` |
| `LOG_LEVEL` | Zap log level (`debug` / `info` / `warn` / `error`) | `info` (default) |
| `GROUPS_CLAIM` | Flat claim name in id_token that carries user group memberships | `groups` (default) |
| `ALLOWED_GROUPS` | Comma-separated allowlist; empty = allow all authenticated users | `admin,mcp-users` |

---

## Project structure

```
mcp-auth-proxy/
├── main.go
├── go.mod
├── go.sum
├── config/
│   └── config.go              # env parsing, validation
├── handlers/
│   ├── helpers.go             # OAuthError + error_code vocabulary, the error sink, sealed types, isLoopback
│   ├── pages.go               # shared page styles, CSPs, buffered render path
│   ├── error_page.go          # Accept negotiation, title/advice mapping, pre-rendered 429/405/404 responders
│   ├── consent.go             # consent page + POST /consent + nav interstitial
│   ├── resource_metadata.go   # GET /.well-known/oauth-protected-resource (RFC 9728)
│   ├── discovery.go           # GET /.well-known/oauth-authorization-server (RFC 8414)
│   ├── register.go            # POST /register  (RFC 7591 DCR)
│   ├── cimd.go                # Client ID Metadata Document resolver (URL rules, guarded fetch, document rules)
│   ├── authorize.go           # GET /authorize  (+ resource param, RFC 8707)
│   ├── callback.go            # GET /callback  (OIDC IdP return)
│   └── token.go               # POST /token    (+ resource param, RFC 8707)
├── middleware/
│   └── auth.go                # Bearer token validation on MCP routes
├── proxy/
│   └── proxy.go               # reverse proxy to upstream MCP server
├── token/
│   └── token.go               # AES-GCM seal/open, access token issue/validate
├── replay/
│   ├── replay.go              # Store interface + ErrAlreadyClaimed
│   ├── redis.go               # Redis-backed Store (SET NX, SET, EXISTS with prefix)
│   └── memory.go              # In-process Store (tests / single replica)
├── internal/
│   ├── health/                # readiness probe state
│   └── subjectlimiter/        # per-subject in-flight cap on the MCP route
├── middleware/
│   ├── auth.go                # Bearer validation on the proxied MCP route
│   └── rpc_peek.go            # JSON-RPC method/tool extraction for logs + metrics
├── metrics/
│   └── metrics.go             # Prometheus counters for security events
└── Dockerfile
```

---

## Go dependencies

See [`go.mod`](./go.mod) — kept inline previously, now the source of truth lives next to the code.

---

## Endpoints

### GET `/.well-known/oauth-protected-resource` — Protected Resource Metadata (RFC 9728)

Response 200 JSON:

```json
{
  "resource": "{PROXY_BASE_URL}/",
  "authorization_servers": ["{PROXY_BASE_URL}"],
  "bearer_methods_supported": ["header"],
  "resource_name": "{MCP_RESOURCE_NAME if set}"
}
```

MCP clients use this endpoint to discover which authorization server protects this resource. No authentication required. `HEAD` is answered like `GET`, here and on the three other metadata routes below, and counts in the same rate-limit bucket.

**Intentional deviation from RFC 9728 §3.** The spec reads the `resource` value at the origin-root PRM as the identifier into which the well-known suffix was inserted — i.e. `{PROXY_BASE_URL}` without the trailing slash. We instead advertise `{PROXY_BASE_URL}/` because Claude.ai canonicalizes RFC 8707 `resource` indicators with a trailing slash; stripping the slash here would cause `resource`-param equality checks on every `/authorize` and `/token` call from Claude.ai to fail. `matchResource` (`handlers/helpers.go`) is trailing-slash insensitive, so clients that send the spec-strict form without the slash still validate correctly. Strict-spec clients that want the canonical form should fetch the per-mount variant below, which advertises exactly `{PROXY_BASE_URL}<mount>` with no suffix.

`scopes_supported` is omitted: the proxy has no scope model (scopes are not parsed at `/authorize`, not sealed into access tokens, not checked by the RS middleware), and RFC 9728 §3.2 requires omitting claims with zero elements.

`resource_name` is advertised when `MCP_RESOURCE_NAME` is set; omitted otherwise. Clients use it for consent / UI display.

### GET `/.well-known/oauth-protected-resource<mount>` — per-resource PRM (RFC 9728 §3.1)

Where `<mount>` is the path component of `UPSTREAM_MCP_URL` (e.g. `/mcp`, `/api/v1/mcp`). Same shape, `resource` = `{PROXY_BASE_URL}<mount>`. This variant is spec-strict: the `resource` value matches the identifier into which the well-known suffix was inserted, no trailing slash. MCP clients that follow RFC 9728 §3.1 per-resource discovery fetch this path and get the canonical form.

---

### GET `/.well-known/oauth-authorization-server` — Authorization Server Metadata (RFC 8414)

Also served at `/.well-known/oauth-authorization-server<mount>` (non-spec compat for MCP clients that probe the per-resource suffix), where `<mount>` is the path component of `UPSTREAM_MCP_URL` (e.g. `/mcp`, `/api/v1/mcp`). Both paths return the same document.


Response 200 JSON:

```json
{
  "issuer": "{PROXY_BASE_URL}",
  "authorization_endpoint": "{PROXY_BASE_URL}/authorize",
  "token_endpoint": "{PROXY_BASE_URL}/token",
  "registration_endpoint": "{PROXY_BASE_URL}/register",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["none"],
  "client_id_metadata_document_supported": true
}
```

PKCE-only proxy: no client secrets are validated. `scopes_supported` is omitted — the proxy carries no scope model and RFC 8414 §3.2 requires omitting claims with zero elements (see PRM note above). `client_id_metadata_document_supported` is present only while `CIMD_ENABLED=true` (absent, not `false`, otherwise). No authentication required on this endpoint.

---

### POST `/register` — Dynamic Client Registration (RFC 7591)

**Request body (JSON):**
```json
{
  "redirect_uris": ["https://claude.ai/..."],
  "client_name": "Claude",
  "token_endpoint_auth_method": "none"
}
```

**Behavior:**
- Validate that `redirect_uris` is present, non-empty, and has at most `MAX_REDIRECT_URIS` entries (default 20, range `[1, 100]`)
- Reject `client_name` longer than 512 bytes so unauthenticated registrations cannot amplify into oversized logs or sealed `client_id` responses
- OAuth 2.1 §1.5: each `redirect_uri` must use HTTPS, or HTTP when pointing at a loopback host. Loopback is recognized via `net.ParseIP().IsLoopback()` (covers the full 127/8 range, `::1`, `::ffff:127.0.0.1`, `::0.0.0.1`) plus the literal `localhost` / `localhost.`. Non-http(s) schemes (e.g. `ftp://`, `ldap://`, custom app schemes) are rejected even when the host is loopback, unless listed in `REDIRECT_URIS_EXTRA` (exact URI or `<scheme>://*`; never `http`/`https`). A listed custom-scheme URI may be host-less (`com.example.app:/cb`, RFC 8252 §7.1) and passes the `REDIRECT_URIS_EXTRA` shape checks (see the Configuration table); fragment, userinfo and opaque form stay rejected. When `REDIRECT_URIS_ALLOWLIST` is set, an `https` or loopback `http` `redirect_uri` must also match one of its entries (see the Configuration table for the matching rule); loopback is then no longer accepted implicitly
- Generate an internal UUID for the client
- Encrypt the whole `{ id, redirect_uris, client_name, expires_at }` with AES-GCM → this is the returned `client_id`. Reject with `400 invalid_client_metadata` if the sealed `client_id` exceeds `open()`'s 16 KiB cap (`FitsOpenCap`), so `/register` never mints an unopenable handle
- TTL embedded in the encrypted blob: 7d default, configurable via `CLIENT_REGISTRATION_TTL` (Go duration, capped at 90d; `0` = never expires, sealing a zero `expires_at`). The 7d default matches the default `REFRESH_TOKEN_TTL` so a client holding a still-valid refresh token can always exchange it (with a longer `REFRESH_TOKEN_TTL`, set `CLIENT_REGISTRATION_TTL=0` or at least that value; startup warns otherwise) — a shorter TTL silently kills long-running MCP clients (which treat DCR as one-shot at startup) the moment their access token first expires. `0` is the opt-in escape hatch for clients that never re-run DCR on `invalid_client` (e.g. Azure APIM connectors); it trades away the reuse-window bound on an exfiltrated `client_id`.
- Request body limited to 1 MB (`MaxBytesReader`)

**Response 201 JSON:**
Headers: `Cache-Control: no-store`, `Pragma: no-cache`.

```json
{
  "client_id": "<encrypted blob>",
  "client_id_issued_at": 1234567890,
  "client_id_expires_at": 1234654290,
  "redirect_uris": ["..."],
  "client_name": "<echoed if submitted>",
  "token_endpoint_auth_method": "none",
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"]
}
```

`client_id_expires_at` (an RFC 7591 extension field — the spec defines `client_secret_expires_at`, not `client_id_expires_at`) is the UNIX timestamp at which the sealed `client_id` stops opening (default `client_id_issued_at + 7d`, configurable via `CLIENT_REGISTRATION_TTL`). Clients that cache the handle should re-register before this time to avoid a 400 on `/authorize` and on `/token` refresh-token rotations. When `CLIENT_REGISTRATION_TTL=0`, `client_id_expires_at` is emitted as `0` ("never expires", mirroring RFC 7591 §3.2.1 `client_secret_expires_at`) and the expiry check is skipped on every validation path.

Error responses use RFC 7591 §3.2.2 codes: `invalid_redirect_uri` for any redirect_uri-shape defect (missing, over-count, over-length, malformed, opaque, http(s) with an empty authority (`https:///cb`; a port without a host, `https://:443/cb`, is accepted), fragment-bearing, userinfo-bearing, non-https-non-loopback, a non-http(s) URI not allowed by `REDIRECT_URIS_EXTRA`, an http(s) URI not in a set `REDIRECT_URIS_ALLOWLIST`, or, under a `<scheme>://*` entry, missing host and path, an unencoded space / non-ASCII character / `"` / `<` / `>` / percent-encoded control character, a `;` query separator, an invalid percent-escape, non-canonical form, or a value that is not a JSON array of strings); `invalid_client_metadata` for any other recognised field of the wrong JSON type (`null` counts as absent), unsupported `token_endpoint_auth_method`, over-length `client_name`, `client_name` containing control bytes (NUL/CR/LF/TAB), the X-User-Groups delimiter `,`, or a Unicode bidi control (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) (one left open would reorder the consent-page text after the name; the field is sealed into the returned `client_id` and emitted to logs; raw control bytes would smuggle past zap's JSON-escaping when downstream code unsealed and parsed it), or a sealed `client_id` exceeding `open()`'s 16 KiB cap; `invalid_request` for structural problems: 400 with `"invalid JSON body"` for a malformed body, 413 with `"request body exceeds the 1 MB cap"` when the body crosses `MaxBytesReader`. Every rejected registration emits one structured `Warn` log: `register_redirect_uri_not_allowlisted` (`scheme`, `host`, `path`) for `REDIRECT_URIS_ALLOWLIST` refusals, and `register_rejected` (`reason`, `error`, plus bounded sanitized or numeric context, never raw bodies, `client_name`, query, fragment, userinfo, or opaque URI data) for every other 400/413 refusal.

---

### GET `/authorize`

**Query params:**
- `response_type=code` (required, reject otherwise)
- `client_id` (required; a sealed `/register` id, decrypted and validated not expired, or an `https://` Client ID Metadata Document URL, resolved as described below)
- `redirect_uri` (required, must match a registered URI: exact match, with the loopback tolerances listed under "Constraints and implementation notes", "redirect_uri shape")
- `code_challenge` (required if `PKCE_REQUIRED=true` or the `redirect_uri` uses a non-http(s) scheme, optional otherwise; 43-128 unreserved characters per RFC 7636)
- `code_challenge_method=S256` (required if `code_challenge` present)
- `state` (required by default; strict mode redirects (302) to `redirect_uri` with `error=invalid_request` when absent. Set `COMPAT_ALLOW_STATELESS=true` to keep the legacy server-synth behavior for Cursor / MCP Inspector — `mcp_auth_access_denied_total{reason="state_missing"}` is incremented either way for visibility)
- `resource` (optional, RFC 8707 — accepted when it matches either `{PROXY_BASE_URL}` / `{PROXY_BASE_URL}/` or the configured mount resource `{PROXY_BASE_URL}<mount>`; a non-empty fragment is refused, a trailing bare `#` is tolerated)

**Behavior:**
1. Drop parameters sent without a value (RFC 6749 §3.1 treats them as omitted), then validate all params; reject a repeated `response_type`, `client_id`, `redirect_uri`, `code_challenge`, `code_challenge_method` or `state` (any other repeated parameter is ignored; `resource` may appear more than once per RFC 8707); every `resource` value must match an accepted resource URI
2. Resolve the `client_id` (decrypt, or fetch the metadata document) → verify not expired, `redirect_uri` matched
3. **Consent fork.** The validated parameters are sealed into a `sealedConsent` blob (`PurposeConsent` AAD, audience-bound, 5-min TTL) and an HTML page is rendered showing the registered `client_name`, for a Client ID Metadata Document client the `client_id` host (in lower case, port kept, in `<code>`, right after the name; alone when the document has no name), the redirect target (for http(s) the host in lower case, a non-ASCII one in the ASCII form IDNA maps it to, such as `xn--laude-0ye.ai`, or percent-escaped when IDNA refuses it or leaves nothing, so that no Unicode lookalike, invisible character or capital `I` posing as an `l` is displayed; for a custom scheme the registered URI without its query, still percent-escaped), and the resource. When the requested `redirect_uri` is loopback (DCR or CIMD), a notice warns that any program on the user's computer could have presented the screen. Both cues travel in the blob (`ch`, `lb`, omitted when empty) so a replay re-render shows the same page; older blobs open unchanged. The user ticks the confirmation box and clicks Approve, or clicks Deny. The form POSTs to `/consent` (see below). Default behavior; setting `RENDER_CONSENT_PAGE=false` skips this step and runs the silent redirect at step 4 directly — only safe when every caller is non-interactive and known-trusted; without `REDIRECT_URIS_ALLOWLIST`, startup logs `render_consent_page_disabled_without_allowlist`.
4. Encrypt the session with AES-GCM (10min TTL):
   ```
   {
     client_id (internal UUID),
     redirect_uri, code_challenge,
     original_state,
     browser_nonce (SHA-256 of the flow cookie, see `/callback` step 2),
     expires_at
   }
   ```
5. Use the encrypted blob as the `state` parameter sent to the IdP
6. Build the authorization URL from endpoints discovered via OIDC auto-discovery:
   ```
   {discovered_authorization_endpoint}
     ?client_id={OIDC_CLIENT_ID}
     &response_type=code
     &redirect_uri={PROXY_BASE_URL}/callback
     &scope=openid email profile {OIDC_EXTRA_SCOPES when set}
     &state={encrypted_session}
     &response_mode=query
   ```
7. Redirect 302 to the IdP

**Client ID Metadata Documents** (draft-ietf-oauth-client-id-metadata-document-02, MCP Authorization 2026-07-28). A `client_id` starting with `https://` is resolved from the document at that URL, which supplies `client_name` and `redirect_uris`; the URL string is the client identity verbatim (no normalisation, a document whose `client_id` differs by one byte is a different, invalid, client). Sealed ids are base64url, so the shape is unambiguous.

- Host allowlist (`error_code: client_metadata_host_not_allowed`, result `host_not_allowed`): when `CIMD_ALLOWED_HOSTS` is set, the URL host must match an entry (exact, or a `*.suffix` glob with at least one label before it); judged after the URL rules, before any fetch. The error page tells the user to contact the operator: this is operator policy, not the publisher's document.
- URL rules (`error_code: client_metadata_invalid`): `https` only; non-empty path (`/` accepted); no `.` or `..` segment in the decoded path; no query, fragment or userinfo; host is a DNS hostname (labels of 1 to 63 `[a-z0-9-]`, case-insensitive, no hyphen at either end; IDNs as A-labels), not an IP literal; authority (host plus optional port) at most 259 chars, a 253-char name and `:65535`; the port stays part of the identity; the URL must already be in the form Go re-serialises it to (no raw space or non-ASCII byte, lowercase scheme), so the URL fetched is byte-equal to the `client_id`.
- Fetch rules: dedicated client, 5 s timeout, no redirect followed (any 3xx fails), status must be 200, `Content-Type` `application/json` or `application/*+json`, body capped at 5 KiB, response headers at 16 KiB, compression disabled (`DisableCompression`), TLS 1.2+ against system roots, no proxy from the environment, multi-label domain names only (single-label names rejected before lookup, and DNS lookups use trailing-dot FQDNs so OS/K8s `ndots` search domains are never applied), at most 16 fetches in flight per instance and 4 per exact hostname (excess fails fast). The resolved address is judged at dial time against the IANA special-purpose registries (RFC 6890 and successors: loopback, RFC 1918, link-local, CGNAT `100.64/10`, documentation and benchmark ranges, multicast, reserved, ULA, ...), with IPv4 embedded in IPv6 (mapped, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) judged on the embedded address; the local-use NAT64 `64:ff9b:1::/48` is refused whole (not globally reachable). Externally, SSRF-blocked errors share the generic fetch-failure description (`client_metadata_unavailable`) so unauthenticated callers cannot probe internal DNS existence; internal logs and `mcp_auth_cimd_fetch_total{result="ssrf_blocked"}` retain the distinction. None of this is configurable.
- Document rules (`error_code: client_metadata_invalid`): `client_id` byte-equal to the URL; `redirect_uris` non-empty, at most `MAX_REDIRECT_URIS` (default 20), each passing exactly the `POST /register` checks (shape, `REDIRECT_URIS_EXTRA`, `REDIRECT_URIS_ALLOWLIST`); the client must support public exchange as described below. A non-null `client_secret` or `client_secret_expires_at` member, `grant_types` without `authorization_code`, a `client_name` over 512 bytes or containing `,`, any C0 control (`U+0000` to `U+001F`), DEL (`U+007F`), C1 control (`U+0080` to `U+009F`), or a Unicode bidi control (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), and trailing JSON data are refused as invalid.
- Client authentication (CIMD draft -03 sections 4.1 and 5) always uses `none`; a member set to JSON `null` counts as absent. Without `token_endpoint_auth_methods_supported`, omit `token_endpoint_auth_method` or set it to `none`: `private_key_jwt` is refused as unsupported, any other value as invalid. When `token_endpoint_auth_methods_supported` is supplied, it must be a non-empty list of valid non-secret methods that contains the singular preference, if any (else invalid), and `none` (else unsupported). List order does not matter. Shared-secret methods are forbidden. The proxy never verifies client JWTs. Both refusals answer 400 `invalid_client` with `error_code: client_metadata_invalid`; the metric reason is `cimd_auth_method_unsupported` for an unsupported document and `cimd_doc_invalid` otherwise, and an unsupported document gets the `error_description` `private_key_jwt not supported, use none` whichever methods it lists. When `CIMD_ENABLED=true`, both CIMD grants at `/token` reject `client_assertion`, `client_assertion_type` and `client_secret` form parameters with `invalid_client`.
- Failures answer on the AS, 400 `invalid_client`: `client_metadata_unavailable` (fetch error, blocked address, over the size cap, capacity exhausted; the error page hints at a retry) or `client_metadata_invalid` (URL invalid, document invalid, auth method unsupported; the error page points at the client's publisher). Each resolution increments `mcp_auth_cimd_fetch_total{result}`; a failure also counts in `mcp_auth_access_denied_total{reason="cimd_<result>"}` and logs one `cimd_resolve_failed` WARN (`client_id_host`, `reason`, `error`, all sanitised; never the body or the full URL). A success logs nothing.
- Cache (draft -02 §5.2): a validated document is cached per instance, keyed by the `client_id` URL, and a later `/authorize` within its lifetime is served from the cache (no fetch, no re-validation; `mcp_auth_cimd_cache_total{result="hit"}`, nothing in `mcp_auth_cimd_fetch_total`). The lifetime comes from the response (RFC 9111 §4.2): `Cache-Control` `s-maxage` over `max-age`, else `Expires` minus `Date` (receipt time when `Date` is absent), less the response's current age (the larger of `Age` and the time since `Date`); a stale response (lifetime spent), an invalid `Expires` (`0` included) or `no-store`, `no-cache` or `private` is not cached (the proxy reads the document as a shared cache); 5 min when none is given or parsable; a fresh lifetime is clamped to 60 s to 24 h. Fetch errors and invalid documents are never cached. At most 1 000 entries globally and 64 per exact hostname, least recently used evicted first (`mcp_auth_cimd_cache_entries`). The host allowlist is judged before the cache, so a narrowed `CIMD_ALLOWED_HOSTS` applies to cached entries too. Nothing is fetched at `/token` (see below). `CIMD_ENABLED=false` treats a URL `client_id` as an unknown client without a fetch.

---

### POST `/consent`

Always registered. Driven by the consent form rendered at step 3 of `/authorize` (default behaviour; bypassed only when the operator sets `RENDER_CONSENT_PAGE=false`).

**Form fields:** `consent_token` (sealed blob from the GET-side render), `action` (`approve` or `deny`), `confirm` (`yes`, required when `action=approve`).

**Guards (same shape as `/token`, except the `Authorization` rejection and CSRF controls):**
- `r.URL.RawQuery != ""` → 400. The sealed token would otherwise leak into access logs / browser history / Referer.
- `Authorization` header present → 400 `invalid_request` + `error_code=consent_auth_header_present`, no challenge. The endpoint advertises no client-auth scheme; a 401 would require a `WWW-Authenticate` challenge (RFC 7235 §3.1) that pops a browser credential dialog on an endpoint rejecting credentials by design.
- Cross-origin rejection → 403 `invalid_request` + `error_code=consent_origin_mismatch` (`mcp_auth_access_denied_total{reason="consent_csrf"}`) whenever `Sec-Fetch-Site` is present and not `same-origin`, `Origin` is present and does not match `PROXY_BASE_URL` (except `Origin: null` paired with `Sec-Fetch-Site: same-origin`, which browsers emit when the document's effective referrer policy becomes `no-referrer` via privacy extensions or HTML-rewriting proxies), or either header is repeated. The consent page overrides `Referrer-Policy` to `same-origin` (header and `<meta>`) so same-origin form POSTs carry the real `Origin` while cross-origin targets still receive no `Referer`; the POST response interstitial restores `no-referrer`.
- Browser-binding cookie → when rendering the consent page, the proxy sets a `SameSite=Strict; HttpOnly; Path=/` cookie (`__Host-mcp_consent` with `Secure` on HTTPS, `mcp_consent` on HTTP loopback dev; reused when already valid so parallel tabs stay usable) and seals its SHA-256 digest in `sealedConsent.BrowserNonce`. `POST /consent` verifies the digest in constant time before claiming `jti`, rejecting missing, mismatched, or unbound tokens with 403 `invalid_request` + `error_code=consent_cookie_invalid` (`mcp_auth_access_denied_total{reason="consent_csrf"}`). The reverse proxy strips upstream `Set-Cookie` headers naming those cookies so a backend on the same origin cannot fixate them.
- Body capped at 1 MB; repeated `consent_token` / `action` / `confirm` fields rejected.

**Behavior:**
1. Open `consent_token` (`PurposeConsent` AAD); reject on bad shape, wrong purpose, audience mismatch, or expired (`5 min` TTL).
2. **`action=deny`:** increment `mcp_auth_consent_decisions_total{decision="denied"}`, log `consent_denied`, answer with the **navigation interstitial** (200 HTML, `meta http-equiv="refresh"`, no JS) targeting the registered `redirect_uri` with `error=access_denied` per RFC 6749 §4.1.2.1. Does not require `confirm`.
3. **`action=approve`:** if `confirm` is not `"yes"`, log `consent_unconfirmed` (WARN) and re-render the consent page (200) with a confirmation notice, a **fresh `jti`**, and the **original `ExpiresAt`** (no flow cookie, no IdP redirect). When `confirm=yes`, mint upstream OIDC `nonce` (random 32 hex) + upstream PKCE verifier, regenerate the H6 server-side PKCE pair if the consent blob recorded one, seal a `sealedSession` (same shape as step 4 of `/authorize`), answer with the navigation interstitial targeting the IdP authorize URL, and increment `mcp_auth_consent_decisions_total{decision="approved"}`.
4. **Anything else:** 400 `invalid_request`.

**Why an interstitial, not a 302:** Chromium enforces the consent page's CSP `form-action` directive against every hop of the redirect chain a form submit initiates — including redirects the OAuth *client* performs after receiving the code, which are unknowable in advance. Terminating the form navigation at a same-origin 200 ends that enforcement; the meta refresh starts a regular navigation that `form-action` does not govern. This keeps the consent page CSP at `form-action 'self'` with no origin enumeration. The interstitial's own CSP is fully locked (`form-action 'none'`, no scripts) and `Cache-Control: no-store`. Server-error paths (seal failure, nonce failure) deliver the RFC 6749 error envelope through the same interstitial; only the replay-store-unavailable 503, pre-validation 4xx and a refused interstitial target (500 `server_error`) stay at the proxy (same-origin, no redirect to block) — and since `/consent` is `BrowserFacing`, those render as the negotiated error page for a browser and as JSON for everyone else.

**Single-use replay defense on `consent_token`:** when a replay store is wired (`REDIS_URL`, or the in-memory one of forwarding mode), the consent token's `jti` is claimed atomically before either branch runs — the *decision* (Approve or Deny) executes at most once per token. Each GET `/authorize` render mints a fresh `jti`, so the back-button case still works. **On replay** (double-submit, back-button re-POST, captured token): the proxy re-renders the consent page (200) with a notice, a **fresh `jti`**, and the **original `ExpiresAt`** — replay→re-render cycles cannot extend a captured blob's life past the original 5-minute window, and a new explicit click is always required, so nothing auto-approves. `mcp_auth_replay_detected_total{kind="consent"}` increments **once per replayed POST** — note this now also counts benign double-submits, not only adversarial replays; do not page on low counts of this kind (see Metrics). The re-render loop is bounded by the per-IP `/consent` rate bucket. With no replay store wired (configured opt-out) the handler falls back to the prior stateless behavior (token unique, audience-bound, TTL-bounded, but replayable within the 5-min window).

---

### GET `/callback`

**Query params:** `code`, `state` (from the IdP)

**Behavior:**
1. If the IdP returns an `error` (RFC 6749 §4.1.2.1) and the session opens, run the browser check of step 2, log the error (`idp_authorization_error`) and redirect the client with `access_denied`, `temporarily_unavailable` or `server_error`. Without a session, answer 400 `session_unknown` (see [OAuth2 error handling](#oauth2-error-handling))
2. Decrypt the `state` → retrieve the session, verify not expired, then verify the **flow cookie**: the browser must be the one that approved the flow. The proxy sets `__Host-mcp_flow` (`mcp_flow` on HTTP loopback dev; `HttpOnly; SameSite=Lax; Path=/`, 10 min, reused when already valid so parallel tabs stay usable) on approval at `POST /consent`, or at `/authorize` when `RENDER_CONSENT_PAGE=false`, and seals its SHA-256 digest in `sealedSession.BrowserNonce`. A missing or mismatched cookie, or a session without a digest, answers 403 `invalid_request` + `error_code=callback_cookie_invalid` (`mcp_auth_access_denied_total{reason="callback_csrf"}`) before the throttle, the claim and the IdP exchange. Without it, whoever approved could hand the IdP URL to a victim with an active IdP session and collect the victim's code. `Lax` because the return from the IdP is a cross-site navigation, on which `Strict` cookies are withheld. The reverse proxy strips upstream `Set-Cookie` headers naming these cookies
3. **Single-use claim** on the session's `sid` when a replay store is wired — a replayed `/callback` is rejected with 400 `invalid_request` + `error_code=callback_state_replay` BEFORE the upstream IdP exchange runs (no fan-out, no audit-log noise). `mcp_auth_replay_detected_total{kind="callback_state"}` increments. Store-error path fail-closes to 503 + `replay_store_unavailable` + `Retry-After: 5`.
4. Exchange the code with the IdP (POST token endpoint, 10s timeout) to obtain `id_token` + `access_token`
5. Validate the `id_token` via go-oidc (JWKS signature auto-discovery, issuer, audience)
6. Extract claims: `sub`, `email`, `email_verified`, `name`
7. If `email_verified` is present and false, reject with 403 `access_denied` + `error_code: email_not_verified` (absent claim is accepted — not all IdPs emit it)
8. Extract groups from the configured claim (`GROUPS_CLAIM`, default `groups`)
9. If `ALLOWED_GROUPS` is configured, verify the user belongs to at least one allowed group → 403 `access_denied` + `error_code: group_not_allowed` otherwise (the metric label stays `group`)
10. Encrypt an internal authorization code with AES-GCM (60s TTL):
   ```
   {
     token_id (UUID, used for single-use replay check),
     client_id (internal UUID),
     redirect_uri, code_challenge,
     subject, email, name, groups,
     expires_at
   }
   ```
11. Redirect 302 to `redirect_uri?code={encrypted_code}&state={original_state}&iss={PROXY_BASE_URL}`
    - The registered `redirect_uri` query is kept as written (RFC 6749 §3.1.2), minus the keys this response sets; bytes RFC 3986 does not allow in a query are percent-encoded. Error redirects, and both the refresh and the link of the consent interstitial, follow the same rule
    - `Cache-Control: no-store`, like every redirect that carries `code`, `state` or the flow cookie
    - `iss` is emitted per RFC 9700 §2.1.4 (mix-up defense): a client that talks to multiple ASes can verify the response came from the AS it actually sent the request to. Value matches the `issuer` field in the RFC 8414 metadata document.

---

### POST `/token`

**Request body (application/x-www-form-urlencoded, max 1 MB):**

For `grant_type=authorization_code`:
```
grant_type=authorization_code
&code=<encrypted internal code>
&redirect_uri=<optional when client used PKCE; must match if sent>
&client_id=<must match>
&code_verifier=<PKCE verifier, 43-128 chars per RFC 7636 §4.1>
```

For `grant_type=refresh_token`:
```
grant_type=refresh_token
&refresh_token=<encrypted token>
&client_id=<must match>
```

**Guards (both grants):** form parameters sent without a value count as absent (RFC 6749 §3.2). Rejects URL query parameters (`invalid_request`), a first `Authorization` header with a value (`401 invalid_client`; a further one is not read; the `WWW-Authenticate` challenge in the scheme the client used, `Basic` when the value has no valid scheme followed by a space), a repeated `grant_type`, `code`, `redirect_uri`, `client_id`, `code_verifier` or `refresh_token` (`invalid_request`, `error_code: parameter_repeated`; any other repeated parameter is ignored, except `resource`, whose every value is checked) and, when `CIMD_ENABLED=true`, `client_assertion`, `client_assertion_type` or `client_secret` form parameters on a CIMD `client_id` (`400 invalid_client`).

**Behavior — authorization_code:**
1. Every `resource` value must match an accepted resource URI (it may appear more than once per RFC 8707); validate `code_verifier` shape (43-128 unreserved characters, RFC 7636 §4.1)
2. Decrypt the code, verify not expired
3. Decrypt the `client_id`, verify not expired. A Client ID Metadata Document `client_id` is not fetched here: the URL string is the identity, and the sealed code already pins it and the redirect URI; its host must still be admitted by `CIMD_ALLOWED_HOSTS` (else `invalid_client` + `error_code: client_metadata_host_not_allowed`)
4. Verify `client_id` (internal UUID, or the URL string) matches the code, and `redirect_uri` matches if present (`redirect_uri` may be omitted when the client used its own PKCE challenge, OAuth 2.1 §10.2; required otherwise). The code's `redirect_uri` must still be admitted by the operator's lists (`REDIRECT_URIS_ALLOWLIST` for `http(s)` when set, `REDIRECT_URIS_EXTRA` for custom schemes), else `invalid_grant` + `error_code: redirect_uri_mismatch` (before the claim below, so the code is not burned)
5. Validate PKCE: base64url-encoded `SHA256(code_verifier)` == stored `code_challenge` (constant-time comparison), else `invalid_grant`. When the client sent a `code_challenge`, a missing `code_verifier` is `invalid_request`. When it sent none (relaxed PKCE mode), the proxy checks its own server-side pair, and a `code_verifier` in the request is `invalid_request` (OAuth 2.1 §3.2.4)
6. If a replay store is wired (`REDIS_URL`, or the in-memory one of forwarding mode), atomically claim the code's `token_id` (`SET NX` on Redis). While the claim holds, a second attempt is rejected with `invalid_grant` + `error_code: code_replay`; a claim the store cannot answer fails closed with 503
7. Forwarding mode only: redeem the IdP refresh token at the IdP (see [Upstream IdP token forwarding](#upstream-idp-token-forwarding-opt-in))
8. Issue an opaque access token (AES-GCM, 1h TTL, at most 1h in forwarding mode) and a refresh token (AES-GCM, `REFRESH_TOKEN_TTL` TTL, default 7d)

**Behavior — refresh_token:**
1. Decrypt the refresh token, verify its `audience` matches `PROXY_BASE_URL`
2. If `REVOKE_BEFORE` is configured, reject if the lineage's first issuance (`FamilyIssuedAt`, else `iat`) < cutoff (bulk revocation applies to refresh tokens too, not only access tokens)
3. Verify the refresh is not expired
4. If `REFRESH_FAMILY_MAX_AGE` is non-zero, reject if the lineage's first issuance (`FamilyIssuedAt`, else `iat`, the stamp step 2 compares) is older than it: `invalid_grant` "refresh token family exceeded its maximum age" + `error_code: refresh_family_max_age`, `Info` log `refresh_token_family_max_age`. Before any claim, so the claim is not burned and the family is not revoked
5. Decrypt the `client_id`, verify audience + not expired + UUID matches the refresh (a Client ID Metadata Document `client_id` is not fetched: the URL string must match the refresh, and its host must still be admitted by `CIMD_ALLOWED_HOSTS`, else `invalid_client` + `error_code: client_metadata_host_not_allowed`). The registered URI at the refresh's `RedirectURIIndex` (the one the session's code was issued for) must still be admitted by the operator's lists (`REDIRECT_URIS_ALLOWLIST` for `http(s)` when set, `REDIRECT_URIS_EXTRA` for custom schemes); a refresh without that index (a session started before the field existed, or rotated by an older release) needs every registered URI admitted. A Client ID Metadata Document session has no registered list at `/token`, so its refresh carries the URI itself (`ru`) and that URI is re-checked; a CIMD refresh without it is refused. Else `invalid_grant` + `error_code: redirect_uri_mismatch` (before any claim, so nothing is burned)
6. If a replay store is wired (`REDIS_URL`, or the in-memory one of forwarding mode):
   a. Reject if `refresh_family_revoked:<fam>` is set (prior reuse killed the family)
   b. Atomically claim `refresh:<tid>` (`SET NX` on Redis), recording the claim's set time. If the key is already claimed AND the prior claim landed within `REFRESH_RACE_GRACE_SEC` (default 2s, max 10s, set 0 to disable): treat as a benign concurrent submit — return 429 `invalid_grant` with `error_code: refresh_concurrent_submit` + `Retry-After: 2`. The family is NOT revoked; another submit claimed the token first (its own rotation may still be running, or fail), and the racing client retries with the new refresh once it lands. If the prior claim is past the grace window: reuse detected — mark the family revoked for a fixed 2160h (90 days), reject with `error_code: refresh_reuse_detected`. Any subsequent sibling refresh also gets rejected in step 6a

   **Note on the 429 status:** RFC 6749 §5.2 defines `/token` errors as 400 / 401. Returning 429 here is a deliberate deviation — most OAuth client libraries treat 429 + `Retry-After` as "back off and retry", which is exactly the desired behavior for a racing peer (another submit holds the claim; the racing client should retry with the new refresh once it is in shared storage). The `error_code=refresh_concurrent_submit` field disambiguates from generic rate limiting for clients that look at the body. A 400 `invalid_grant` was considered but rejected: it would force every client library to add a custom retry path keyed off `error_code` instead of using its existing 429 handling.
7. Forwarding mode only: redeem the IdP refresh token at the IdP (see [Upstream IdP token forwarding](#upstream-idp-token-forwarding-opt-in))
8. Issue new access + refresh tokens. The new refresh inherits `RedirectURIIndex` (or `RedirectURI` for a Client ID Metadata Document client) and `Resource`, and the original `fam` (so reuse detection spans the lineage) and gets a fresh `tid`. `FamilyIssuedAt` is inherited, so `REVOKE_BEFORE` and `REFRESH_FAMILY_MAX_AGE` keep seeing the lineage's origin

**Response 200 JSON:**
```json
{
  "access_token": "<opaque token>",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "<opaque refresh token>"
}
```

`expires_in` is 3600. In forwarding mode it is at most 3600: the access token expires at `min(1h, IdP expiry − 60 s)`.

Headers `Cache-Control: no-store` and `Pragma: no-cache` required (RFC 6749 §5.1).

**Standard OAuth2 errors:**
```json
{ "error": "invalid_grant", "error_description": "...", "error_code": "..." }
```

`error_code` is an optional extension field for machine-readable internal
error identifiers. Clients must treat it as advisory and rely on the
standard `error` field for OAuth behavior.

---

## Internal token

Opaque format: JSON → AES-GCM encryption with `TOKEN_SIGNING_SECRET` → base64url.

**Access token payload:**

```go
type Claims struct {
    TokenID   string    // UUID
    Audience  string    // PROXY_BASE_URL — bound at issuance, verified on every Validate
    Subject   string    // IdP sub
    Email     string
    Groups    []string  // from GROUPS_CLAIM in id_token
    ClientID  string
    IssuedAt  time.Time
    ExpiresAt time.Time
    IdPAccessToken string // forwarding mode only (omitempty); see below
}
```

**Refresh token payload** (sealed identically; `TokenID` and `FamilyID` drive the optional Redis-backed reuse detection):

```go
type sealedRefresh struct {
    TokenID   string    // UUID, unique per refresh (single-use key when Redis is wired)
    FamilyID  string    // UUID, constant across rotations — shared by every sibling in the lineage
    Subject   string
    Email     string
    Groups    []string
    ClientID  string
    Audience  string
    RedirectURIIndex int // 1-based position of the registered redirect_uri the code was issued for, constant across rotations (omitempty); redirect-list re-check at /token
    RedirectURI string   // `ru`: the redirect URI itself for a Client ID Metadata Document client, which has no registered list at /token (omitempty, empty for sealed DCR clients); inherited across rotations
    IssuedAt  time.Time // `iat`: this token's issuance; REVOKE_BEFORE fallback when FamilyIssuedAt is zero
    FamilyIssuedAt time.Time // `fiat`: lineage origin, used by REVOKE_BEFORE and REFRESH_FAMILY_MAX_AGE (omitempty)
    ExpiresAt time.Time
    IdPRefreshToken string // forwarding mode only (omitempty); see below
}
```

No JWT exposed — opaque token only on the MCP client side. Validated by AES-GCM decryption + audience check + expiry. No store required.

---

## Auth middleware (MCP routes)

All MCP routes (`/*` except OAuth endpoints):

1. Extract `Authorization: Bearer <token>`
2. Decode and validate the opaque token (AES-GCM decryption, expiry check)
3. Verify `claims.Audience == PROXY_BASE_URL` — rejects tokens minted by a sibling instance sharing the same secret but with a different baseURL
4. If `REVOKE_BEFORE` is configured, reject if `iat` < cutoff (bulk revocation)
5. Inject into context: `sub`, `email`, `groups` — and, in forwarding mode, the IdP access token; a token without one is refused with `invalid_token` (minted before the mode was switched on)
6. On failure, return `401` per RFC 6750 §3.1:
   - Missing or malformed `Authorization` header → `{ "error": "invalid_request", "error_description": "bearer credential is missing or malformed" }`
   - Token decrypt/expiry/audience/iat failures → `{ "error": "invalid_token", "error_description": "bearer token is invalid, expired, or not intended for this resource" }`
   Both responses include `WWW-Authenticate: Bearer error="<code>", error_description="<text>", resource_metadata="{PROXY_BASE_URL}/.well-known/oauth-protected-resource<mount>"` (RFC 9728 §5.1 + RFC 6750 §3). The `error_description` is a closed allowlist of fixed strings — no caller-controlled data reaches the header.

---

## MCP proxy

After auth middleware passes:

```go
// Forward to upstream MCP server
// Client request path forwarded verbatim; proxy mount == UPSTREAM_MCP_URL path
// Added headers:
r.Header.Set("X-User-Sub", claims.Subject)
r.Header.Set("X-User-Email", claims.Email)
r.Header.Set("X-User-Groups", "group1,group2")  // comma-separated, omitted if empty
r.Header.Del("Authorization")  // do not leak the internal token
// Forwarding mode only: the user's IdP access token, re-applied on
// every same-origin redirect hop. Otherwise UPSTREAM_AUTHORIZATION_HEADER
// when set, otherwise nothing.
r.Header.Set("Authorization", "Bearer "+idpAccessToken)

// Support SSE (text/event-stream): no response buffering
// Support Streamable HTTP (chunked): immediate flush
```

Use `httputil.ReverseProxy` with `FlushInterval: -1` (immediate flush) to support SSE and streaming. The underlying `*http.Transport` sets `ResponseHeaderTimeout: 30s` so a wedged upstream fails fast during header negotiation — stream bodies themselves remain uncapped. The transport follows 307/308 redirects server-side (Python FastAPI/Starlette backends), same-host only, body replayed, max 10 hops. On exhaustion the proxy responds **502 Bad Gateway** with `{"error":"bad_gateway","error_description":"too many upstream redirects"}` rather than echoing the last 307/308 (which would leak a broken upstream `Location:` to the MCP client). Proxied request bodies are capped at 16 MiB via `http.MaxBytesReader`; in-memory buffering for 307/308 redirect replay is capped separately at 256 KiB so large non-redirected POSTs stream through without holding megabytes per request.

Responses pass through untouched, with one exception: a `POST` whose JSON-RPC method is `server/discover` (the peeked body method, else the `Mcp-Method` header; the body wins) answered by any 5xx, the synthesized redirect-exhaustion 502 included, is replaced by `400 Bad Request`: the upstream headers, body and trailers are dropped, the response carries `Content-Type: application/json` and `Content-Length` plus the proxy's own security headers, and the body `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request: upstream does not support server/discover"}}`. The upstream body is closed without being read. Dual-era clients fall back to `initialize` only on a 4xx probe answer (Streamable HTTP, Backward Compatibility), so a legacy upstream that answers the unknown method with a 5xx would otherwise be unreachable for spec-strict clients. Other methods, other HTTP verbs, non-5xx answers and transport errors (`ErrorHandler` 502) pass through unchanged. The access log records the original status as `upstream_status`.

### Upstream IdP token forwarding (opt-in)

Off by default. For upstream MCP servers that must call other APIs **as the user** — typically
through an on-behalf-of exchange at the IdP — knowing who the user is from
`X-User-*` is not enough; they need a token the IdP issued for them. With
`UPSTREAM_FORWARD_IDP_TOKEN=true`:

1. **`/authorize`** asks the IdP for `openid email profile` plus `OIDC_EXTRA_SCOPES` (e.g.
   `api://<upstream-app>/access_as_user offline_access` on Entra ID). Clients still cannot request
   scopes: `scopes_supported` stays omitted and the client's `scope` is ignored.
2. **`/callback`** verifies the id_token as usual and also keeps the IdP **refresh** token, sealed
   into the authorization code. The IdP access token is not kept: the code travels in a redirect
   URL and an access token with a groups claim can run to several KB. An IdP that returns no
   refresh token fails the sign-in with `idp_refresh_token_missing`.
3. **`/token` (code grant)**, after PKCE and the single-use claim, redeems the IdP refresh token
   once at the IdP token endpoint with an explicit `scope`. The proxy access token carries the IdP
   access token and expires at `min(1h, IdP expiry − 60 s)` (`expires_in` reports the real
   remaining lifetime; an IdP token that would leave the proxy token under a minute — one living
   under about two minutes — is refused); the proxy refresh
   token carries the latest IdP refresh token. When the IdP sends no `expires_in`, a JWT access
   token's own `exp` bounds the lifetime.
4. **Each MCP request**: the auth middleware hands the IdP access token to the reverse proxy,
   which strips the client's `Authorization` header, as always, and sends it as
   `Authorization: Bearer`. `X-User-*` are injected as before.
5. **`/token` (refresh grant)**, after the existing cutoff, family and reuse checks (so a revoked
   or replayed refresh token never reaches the IdP), refreshes at the IdP and seals the new IdP
   tokens into the new proxy tokens. A verified id_token returned on refresh re-applies the sign-in
   policy: same `sub` (else `id_token_verification_failed`), `email_verified`, group-name
   validation and `ALLOWED_GROUPS`, and updates email and groups. When the IdP returns no id_token,
   the previous email and groups are kept, never widened, and `idp_refresh_id_token_missing` is
   logged. An id_token that is present but fails verification, or whose claims cannot be parsed,
   is refused: 400 `invalid_grant` / `id_token_verification_failed`, log
   `idp_refresh_id_token_unverified`. The refresh token stays spent and the user signs in again.
   Verification runs under its own 10 s timeout.

IdP answers at `/token` that are not a success map to three outcomes. **Rejected** (IdP error
codes `invalid_grant`, `interaction_required`, `login_required`, `consent_required`,
`invalid_scope`, on a 4xx other than 429): 400 `invalid_grant` / `idp_refresh_rejected`, the claim
stays spent and the client signs in again. **Unavailable**: 503 `temporarily_unavailable` /
`idp_refresh_unavailable` + `Retry-After`. This covers a transport error, a timeout, any 5xx or 429 whatever its body, the IdP error codes `temporarily_unavailable` or `server_error` on a 4xx, the proxy's own client credentials refused (`invalid_client`, `unauthorized_client`, 401), a 4xx without an `error` member, any 3xx (redirects are never followed), or a 2xx whose body is not a JSON object (a maintenance page, a WAF block). A local **throttle**
(`IDP_EXCHANGE_*`) answers 503 `idp_exchange_throttled` the same way. In both cases the proxy
releases the single-use claim, so the client retries with the **same** code or refresh token. A
failed release answers `invalid_grant` instead, since the retry would read as a replay.
**Failed**: 400 `invalid_grant` / `idp_refresh_failed`, the claim stays spent. This covers
a JSON error with an unknown code, a 2xx JSON object that is malformed or has no usable Bearer access token, a 2xx whose body broke off mid-read, and an `expires_in` that is stated and zero or negative. `Retry-After` is the proxy's jittered 2-4 s. On a 5xx, a 429 or a `temporarily_unavailable` / `server_error` answer, an IdP `Retry-After` in seconds above 4 replaces it, capped at 120 s (the HTTP-date form is ignored). Otherwise it is 60 s on a 3xx, and when a 4xx other than 429 refused the proxy's client credentials or carried no `error` member. Logs for these failures carry the IdP's error code, the HTTP status and the
proxy's own reason (transport error, unsupported `token_type`). They never carry a token or the
IdP's `error_description`. Any failure to mint tokens after the IdP call also answers `invalid_grant`, never a 5xx: the
client's token is spent, and a retry would only trip reuse detection. The IdP refresh is a hand-written
RFC 6749 §6 call — x/oauth2 cannot add a `scope` to a refresh, and without one some IdPs (Entra ID)
choose the new token's audience themselves. Client authentication follows the endpoint's
`AuthStyle`; auto-detection tries Basic, falls back to form parameters on a non-grant 4xx other than 429, and
remembers the style once the IdP accepts the credentials. Redirects are never followed. At most
64 refresh calls run at once. A call over that bound is answered `idp_refresh_unavailable` without
reaching the IdP.

What does not change: the stateless design (the IdP tokens are optional fields inside the existing
sealed payloads; Redis still holds replay markers only), AEAD purpose and audience binding, RFC
8707 resource binding, PKCE, DCR, the consent page, refresh rotation with reuse detection and
`REVOKE_BEFORE`. The proxy strips the client's `Authorization` header before forwarding.
The upstream receives a different token, one the IdP issued to the proxy's own client for the
scopes in `OIDC_EXTRA_SCOPES`. Whether that avoids the "token passthrough" anti-pattern of the MCP
security best practices depends on the operator. The token carries the upstream's audience only
when `OIDC_EXTRA_SCOPES` names the upstream's scope, or an audience mapper at the IdP adds it. The
proxy does not check `aud`. With forwarding on and `OIDC_EXTRA_SCOPES` empty, the token has the
IdP's default audience (a Microsoft Graph token on Entra ID), and the upstream could replay it
there. Set the upstream scope. The upstream must validate the token itself (issuer, audience,
signature, expiry).

Trade-offs, also in [`docs/threat-model.md`](docs/threat-model.md) row 17: whoever holds
`TOKEN_SIGNING_SECRET` can now open the IdP refresh tokens inside client-held tokens; refresh
needs the IdP to be reachable ([`docs/runbooks/idp-outage.md`](docs/runbooks/idp-outage.md));
codes, access and refresh tokens grow by the IdP token sizes (their `open()` cap is 64 KB,
matching `MaxHeaderBytes`, in all modes while client, session and consent blobs stay at 16 KB),
the IdP access token's length comes off the groups budget, and a code, access or refresh token
that would not pass its own cap is never minted. In
return, revocation gets stronger: every refresh asks the IdP, so a password reset or a disabled
account bites within one access-token lifetime. A group removal does too when the IdP returns an
id_token on refresh. When it returns none, email and groups stay as last verified (log
`idp_refresh_id_token_missing`). A verified refresh id_token
without the groups claim reads as "no groups", exactly as at sign-in (fail closed), and is logged
as `idp_refresh_groups_claim_missing`.

IdP prerequisites. Entra ID: expose a scope on the upstream's app registration, grant it to the
proxy's app registration, and set `OIDC_EXTRA_SCOPES="api://<upstream-app>/<scope> offline_access"`.
Keycloak: add an audience mapper for the upstream on the proxy's client. The user needs the
`offline_access` realm role when that scope is requested. The default 5-minute access tokens give
4-minute proxy tokens, so clients refresh every 4 minutes.

**Known limitation.** After an ambiguous IdP outcome (the 10 s timeout, or the client hanging up
once the request left) the proxy releases the single-use claim and the client retries with the same
token. An IdP that rotates refresh tokens and revokes on reuse (Keycloak with "Revoke Refresh
Token", Okta, Auth0) then rejects the retry, and the user signs in again. Entra ID does not revoke
on reuse and is not affected.

The IdP call (up to 10 s) also runs while the client's single-use claim is held.
A client that resends the same authorization code while the first request is still waiting on the
IdP, or the same refresh token more than `REFRESH_RACE_GRACE_SEC` after the first request, is read
as a replay: the family is
revoked and `authorization_code_replay` / `refresh_token_reuse_detected` fires. It fails closed (no
extra tokens; the user signs in once more) but raises a false alert. Marking claims "in flight" in
the replay store would remove it; left out of this change to keep the replay semantics untouched.

### Upstream path handling

`UPSTREAM_MCP_URL` must include a path component; that path is the proxy's public mount *and* the path forwarded upstream, verbatim both sides. No join, no strip, no rewrite. If the client hits `{PROXY_BASE_URL}<path>`, the upstream sees `<path>`.

Real-world MCP endpoints use many paths — set `UPSTREAM_MCP_URL` accordingly:

| Product | Path | Example value |
|---|---|---|
| FastMCP (Python) default | `/mcp` | `http://fastmcp:8000/mcp` |
| GitHub Copilot (`api.githubcopilot.com`) | `/mcp` | `https://api.githubcopilot.com/mcp` |
| Cloudflare (`mcp.cloudflare.com`) | `/mcp` | `https://mcp.cloudflare.com/mcp` |
| Atlassian Rovo | `/v1/mcp` | `https://rovo.atlassian.com/v1/mcp` |
| GitLab | `/api/v4/mcp` | `https://gitlab.com/api/v4/mcp` |

Origin-only URLs (no path / lone `/`), query, fragment, userinfo, and paths that collide with a reserved control-plane route (`/healthz`, `/register`, `/authorize`, `/consent`, `/callback`, `/token`, `/.well-known`) are rejected at startup.

---

## Routing

The router is built in [`main.go`](./main.go) (`func main`) — see that file rather than a copy here, since this block historically rotted. High level:

- Global middlewares: in-flight WaitGroup → strip inbound `X-Request-Id` → `chimw.RequestID` → `zapMiddleware` → `chimw.Recoverer` → per-IP rate limiter.
- OAuth endpoints (`/register`, `/authorize`, `/consent`, `/callback`, `/token`) and the discovery surface (`/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`, mount-suffixed variants, and the openid-configuration / under-mount 404 carve-outs) carry per-endpoint rate limiters when `RATE_LIMIT_ENABLED=true` (passthrough otherwise). Discovery is silent on rate-limit per RFC 8414 §3 / RFC 9728 §3.1; the 60/min/IP ceiling here only catches floods. The 429 carries `Retry-After: <window seconds>`, which states when to retry without disclosing the per-window quota; the `X-RateLimit-Limit` / `-Remaining` / `-Reset` headers httprate sets internally are stripped from every response — production MCP servers (Cloudflare, GitHub Copilot, Atlassian, Notion, Sentry) all keep them silent, and the IETF rate-limit-headers draft warns that disclosing quota state on auth/error paths leaks operational capacity to attackers. `replayStore` is wired when `REDIS_URL` is set, and as an in-memory store for `UPSTREAM_FORWARD_IDP_TOKEN=true` without it.
- 405 responder (`installMethodNotAllowed`, wired after every route so it can read the finished routing table): replaces chi's empty-bodied default with the shared error sink, keeps the RFC 9110 §15.5.6 `Allow` header, and applies the `BrowserFacing` marker **per path** — a wrong method on `/consent` renders the page, one on `/token` or `/register` stays `application/json` like every other error there.
- Liveness `/healthz` (always 200) on the public listener; readiness `/readyz` lives ONLY on the metrics listener (an unauthenticated `/readyz` on the public port is a Redis-DoS amplifier — see comment at `main.go:304`).
- MCP proxy mounts at `cfg.UpstreamMCPMountPath` (path from `UPSTREAM_MCP_URL`) under `authMW.Validate` → `RPCPeek` → per-subject concurrency limiter. Client path == upstream path, verbatim, no rewrite.

---

## OAuth2 error handling

Always return errors conforming to RFC 6749. This is the wire form for every programmatic caller;
a browser that asks for `text/html` gets the same error as a page instead (see **Browser-facing
rendering** below):

```go
type OAuthError struct {
    Error            string `json:"error"`
    ErrorDescription string `json:"error_description,omitempty"`
    ErrorCode        string `json:"error_code,omitempty"`
}
```

**Standard `error` values**: RFC 6749 §5.2 token endpoint (`invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client`, `unsupported_grant_type`, `invalid_scope`), RFC 6749 §4.1.2.1 authorization endpoint (`access_denied`, `unsupported_response_type`, `server_error`, `temporarily_unavailable`), and RFC 8707 (`invalid_target`).

**Extension `error_code` values** (proxy-specific, advisory — clients MUST rely on `error` for OAuth behavior):

| `error_code` | When | Paired `error` |
|---|---|---|
| `code_replay` | Authorization code reused (requires a replay store: `REDIS_URL`, or the in-memory one of forwarding mode) | `invalid_grant` |
| `refresh_reuse_detected` | Refresh token replayed after rotation → family revoked (requires a replay store, as above) | `invalid_grant` |
| `refresh_family_revoked` | Refresh token whose family was previously revoked | `invalid_grant` |
| `email_not_verified` | id_token `email_verified` is `false` (metric label: `email_unverified`); also re-checked on a forwarding-mode refresh | `access_denied` (`invalid_grant` at `/token`) |
| `subject_missing` | IdP returned a verified id_token without a `sub` claim (L5) | `access_denied` |
| `group_invalid` | IdP group name contains `,` `\r` `\n` `\x00`; also re-checked on a forwarding-mode refresh | `access_denied` (`invalid_grant` at `/token`) |
| `group_not_allowed` | User belongs to none of `ALLOWED_GROUPS` (metric label: `group`); also re-checked on a forwarding-mode refresh when the IdP returns an id_token, so a removal then bites within one access-token lifetime | `access_denied` (`invalid_grant` at `/token`) |
| `session_expired` / `session_audience_mismatch` / `callback_params_missing` | `/callback` flow state is unusable; the page tells the user to start again | `invalid_request` |
| `session_unknown` | `/callback` state cannot be opened. Paired `error` is `invalid_request`, **or**, when the IdP itself returned an `error`, the value relayed for it (`access_denied`, `temporarily_unavailable` or `server_error`) | `invalid_request` (or the relayed one) |
| `consent_token_missing` / `consent_token_invalid` / `consent_token_expired` / `consent_token_audience_mismatch` | `/consent` flow state is unusable; same "start again" advice | `invalid_request` |
| `consent_origin_mismatch` | `POST /consent` rejected by Fetch Metadata (`Sec-Fetch-Site`) or `Origin` check (CSRF defense; metric `consent_csrf`) | `invalid_request` |
| `consent_cookie_invalid` | `POST /consent` missing or mismatched browser-binding consent cookie (`__Host-mcp_consent` on HTTPS, `mcp_consent` on HTTP dev; metric `consent_csrf`) | `invalid_request` |
| `callback_cookie_invalid` | `/callback` reached by a browser that did not approve the flow, or that dropped the flow cookie (`__Host-mcp_flow` on HTTPS, `mcp_flow` on HTTP dev; metric `callback_csrf`) | `invalid_request` |
| `idp_exchange_failed` / `id_token_missing` / `id_token_claims_unparsable` | Upstream IdP failed the exchange or returned an unusable id_token | `server_error` |
| `callback_state_replay` | `/callback` replayed (requires a replay store, as above); metric: `mcp_auth_replay_detected_total{kind="callback_state"}` — not an `access_denied_total` reason | `invalid_request` |
| `idp_exchange_throttled` | Outbound IdP exchange throttled (`IDP_EXCHANGE_RATE_PER_SEC`) — at `/callback`, and at `/token` in forwarding mode, where the code or refresh token stays usable for the retry (`invalid_grant` instead if it could not be given back) | `temporarily_unavailable` (or `invalid_grant` at `/token`) |
| `refresh_concurrent_submit` | Racing refresh inside `REFRESH_RACE_GRACE_SEC` | `invalid_grant` |
| `redirect_uri_missing` / `redirect_uri_mismatch` | `redirect_uri` absent or not registered, or a registered URI no longer allowed by `REDIRECT_URIS_EXTRA` (custom schemes) or `REDIRECT_URIS_ALLOWLIST` (`http(s)`) (description "redirect_uri is not allowlisted by the operator", metric reason `redirect_uri_not_allowlisted`; the "reconnect" hint does not help there, the operator must restore the entry) (client input, `/authorize`). `/token` uses the same code with `invalid_grant` "client redirect_uri is no longer allowlisted by the operator" when `REDIRECT_URIS_EXTRA` or `REDIRECT_URIS_ALLOWLIST` no longer admits the session's URI | `invalid_request` (or `invalid_grant` at `/token`) |
| `redirect_uri_malformed` | An already-validated `redirect_uri` failed to re-parse at `/authorize`, `/consent` or `/callback`, leaving nowhere to deliver the §4.1.2.1 envelope — invariant violation, see the browser-facing rendering note | the original envelope's `error` (`server_error`, `access_denied`, `unsupported_response_type`, `invalid_target`, `invalid_request`, or the allowlisted IdP one) |
| `consent_query_params_forbidden` / `consent_auth_header_present` / `consent_body_too_large` / `consent_form_malformed` / `consent_action_invalid` | `POST /consent` request-shape rejections | `invalid_request` |
| `parameter_repeated` | A singleton query/form parameter was sent more than once (`/authorize`, `/consent`, `/callback`, `/token`) | `invalid_request` |
| `method_not_allowed` | Wrong HTTP method for the route (e.g. `GET /consent` from a bookmark) | `invalid_request` |
| `not_found` | No route at that path — a mistyped or trailing-slash bookmark, a stray probe, or a discovery carve-out. One body for all of them; only the browser-facing paths additionally render it as a page | `invalid_request` |
| `refresh_revoked_iat_cutoff` | Refresh token predates `REVOKE_BEFORE` (bulk cutoff). **Emits no metric** — `mcp_auth_access_denied_total{reason="token_revoked_iat_cutoff"}` counts the separate *access-token* rejection in `middleware/auth.go`, which carries no wire code. Distinct from `refresh_family_revoked`, which is reuse detection | `invalid_grant` |
| `refresh_family_max_age` | Refresh lineage older than `REFRESH_FAMILY_MAX_AGE` (counted from `FamilyIssuedAt`, else `iat`). No metric; `Info` log `refresh_token_family_max_age`. The user signs in again | `invalid_grant` |
| `code_seal_failed` / `interstitial_render_failed` | Internal failure minting a code or rendering the interstitial | `server_error` |
| `client_id_missing` | `client_id` absent (`/authorize` only — `/token` folds it into an unmetered generic `invalid_request`) | `invalid_request` |
| `client_id_unknown` | `client_id` did not decrypt, **or** decrypted with the wrong purpose tag. One code for both on purpose: distinct codes would tell an unauthenticated caller which of the two happened, i.e. whether a blob they hold is a genuine token of this proxy. The metric labels stay distinct (`client_id_invalid`, `client_typ_mismatch`) | `invalid_client` / `invalid_grant` |
| `client_metadata_unavailable` | Client ID Metadata Document (`https` URL `client_id`) could not be fetched: host unreachable or non-public, non-200, wrong content type, or over the size cap (metric reasons `cimd_fetch_error`, `cimd_ssrf_blocked`, `cimd_too_large`) | `invalid_client` |
| `client_metadata_invalid` | `client_id` URL malformed, or the document is not a usable public client (metric reasons `cimd_url_invalid`, `cimd_doc_invalid`, `cimd_auth_method_unsupported`) | `invalid_client` |
| `client_metadata_host_not_allowed` | `client_id` URL host not in `CIMD_ALLOWED_HOSTS`, at `/authorize` or on a `/token` grant of a session issued before the list was narrowed; nothing was fetched (metric reason `cimd_host_not_allowed`) | `invalid_client` |
| `client_audience_mismatch` / `client_registration_expired` | Client registered for another `PROXY_BASE_URL`, or past its TTL; each matches the metric label of the same name | `invalid_client` |
| `replay_store_unavailable` | Redis unreachable; handler fails closed | `server_error` |
| `id_token_verification_failed` | go-oidc rejected the IdP id_token; at `/token` in forwarding mode, the id_token returned on refresh fails verification, has unparsable claims, or names a different `sub` (`invalid_grant`) | `server_error` (or `invalid_grant`) |
| `token_issue_failed` | AES-GCM seal error when minting an access token. In forwarding mode also an IdP access token that would leave the proxy token under a minute (i.e. lives under about two minutes), or IdP tokens that would push an access or refresh token over its `open()` cap; there the code or refresh token is already spent, so the answer is `invalid_grant` — a 5xx would invite a retry that reads as a replay | `server_error` (`invalid_grant` in forwarding mode) |
| `idp_refresh_token_missing` | `/callback` in forwarding mode (`UPSTREAM_FORWARD_IDP_TOKEN`): the IdP code exchange returned no refresh token — offline access not granted to the proxy's client | `server_error` |
| `idp_token_missing` | `/token` in forwarding mode: the code or refresh token was minted before the mode was switched on and carries no IdP token; the client signs in again. Metric: `mcp_auth_access_denied_total{reason="idp_token_missing"}` | `invalid_grant` |
| `idp_refresh_rejected` | `/token` in forwarding mode: the IdP refused the refresh (`invalid_grant`, `interaction_required`, `login_required`, `consent_required`, `invalid_scope`); the client signs in again. Metric: `mcp_auth_idp_refresh_total{result="rejected"}` | `invalid_grant` |
| `idp_refresh_unavailable` | `/token` in forwarding mode: A transport error, a timeout, any 5xx or 429 whatever its body, the IdP error codes `temporarily_unavailable` or `server_error` on a 4xx, the proxy's own client credentials refused (`invalid_client`, `unauthorized_client`, 401), a 4xx without an `error` member, any 3xx (redirects are never followed), or a 2xx whose body is not a JSON object (a maintenance page, a WAF block), or more than 64 refresh calls in flight. The code or refresh token is NOT consumed — retry after `Retry-After`. `Retry-After` is the proxy's jittered 2-4 s. On a 5xx, a 429 or a `temporarily_unavailable` / `server_error` answer, an IdP `Retry-After` in seconds above 4 replaces it, capped at 120 s (the HTTP-date form is ignored). Otherwise it is 60 s on a 3xx, and when a 4xx other than 429 refused the proxy's client credentials or carried no `error` member. If giving it back fails (replay store down at the same time), the answer is `invalid_grant` without `Retry-After`: a retry would read as a replay. Metric: `mcp_auth_idp_refresh_total{result="unavailable"}` | `temporarily_unavailable` (or `invalid_grant`) |
| `idp_refresh_failed` | `/token` in forwarding mode: a failure waiting will not clear — a JSON error with an unknown code (`invalid_request`, `unsupported_grant_type`, …), a JSON 2xx without a usable Bearer access token, a 2xx whose body broke off mid-read, or an `expires_in` that is stated and zero or negative. The code or refresh token stays spent; the client signs in again. Metric: `mcp_auth_idp_refresh_total{result="failed"}` | `invalid_grant` |

**Browser-facing rendering.** `/authorize`, `/consent` and `/callback` terminate in the user's
browser, not in the MCP client — a raw JSON body there is a dead end for the human reading it. Those
three routes are wrapped in `handlers.BrowserFacing`, and the shared error sink renders an HTML page
when **both** hold: the route carries that marker, and the request's `Accept` lists `text/html`
explicitly. Everything else gets the RFC 6749 JSON body unchanged.

Gating on the route, not on `Accept` alone, is what keeps `/token` and `/register` on
`application/json` as RFC 6749 §5.2 and RFC 7591 §3.2.2 require, whatever a caller asks for;
discovery is likewise machine-only. `*/*` never triggers the page, and a `text/html` sitting inside a
quoted parameter does not either.

The page carries a title derived from the status, the `error` value **and** the `error_code`: a
transient code reads as "Temporarily unavailable" even on a 5xx, and otherwise a `server_error` never
reads as an authorization decision whatever status it rides on. It carries the `error_description` as its reason
sentence, one line of
advice, and `error` + `error_code` in small print for support. The advice is chosen from the failure:
*wait and retry* on 429/503 and on the transient `error_code`s (`idp_exchange_throttled`,
`replay_store_unavailable` — 502 alone is not enough, since two permanent IdP misconfigurations ride
it); *wait, then go back to the application and try again* on `idp_exchange_failed`, whose callback
state was claimed before the exchange, so reloading the same URL can only yield
`callback_state_replay`; *go back to the application and start again* on the `error_code`s whose flow
state is dead (`session_*`, `consent_token_*`, `callback_params_missing`, `callback_state_replay`) and on the `/consent` request-shape
rejections a fresh flow re-forms (`consent_query_params_forbidden`, `consent_form_malformed`,
`consent_action_invalid`, `parameter_repeated`, `consent_auth_header_present`,
`consent_body_too_large`, `method_not_allowed`, `not_found`); *enable cookies, then start again* on
`consent_cookie_invalid` and `callback_cookie_invalid`; *reconnect this service in your application* on the stale-registration codes
(`client_registration_expired`, `client_id_unknown`, `client_audience_mismatch`,
`redirect_uri_mismatch`), which a client-side re-registration clears (see the runbook) — except a
client whose `REDIRECT_URIS_EXTRA` or `REDIRECT_URIS_ALLOWLIST` entry was removed, or that
`REDIRECT_URIS_ALLOWLIST` never listed, where reconnecting does not help and the operator must list it;
*verify your email address with your identity provider* on `email_not_verified`, the one denial the
user clears without an operator; and *contact the administrator quoting the code* otherwise. The
mapping is `codeHints` in `handlers/error_page.go`, and
`TestBrowserReachableCodes_HaveDeliberateAdvice` fails if a browser-reachable code has neither a row
there nor an explicit record that the fallback is intended — telling a throttled user to call an
administrator is worse than saying nothing. The per-endpoint rate limiter serves the pre-rendered
page only to a request that also carries `Sec-Fetch-Dest: document` (a real top-level navigation) and
answers plain JSON otherwise — the 429 path is unbounded and its page is ~16x its own 78-byte JSON body, so a
spoofed `Accept` alone must not buy the amplification; its responses carry
`Vary: Accept, Sec-Fetch-Dest`.

Scope is the errors the proxy renders itself. An error that §4.1.2.1 delivers to an already-validated
`redirect_uri` — the IdP-error path on `/callback`, every `/authorize` failure past `redirect_uri`
validation, deny and server-error on `/consent` — leaves as a redirect or through the consent
interstitial, not as a page. The one exception is the invariant-violation fallback: if that
already-validated `redirect_uri` fails to re-parse there is nowhere to send the envelope, so the error
goes back through the sink and renders like any other.

The page is script-free under its own locked CSP (`errorPageCSP`, `handlers/pages.go` — `default-src 'none'; style-src
'sha256-…'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'`; the style-src names the
sha256 of the page's compile-time `<style>` content instead of `'unsafe-inline'`, computed from the
same constant the template embeds so the two cannot drift; all three proxy-rendered pages are built
this way). Both representations carry `Cache-Control: no-store`, and `Vary: Accept` is set on the
browser-facing routes only — `/token` and `/register` have a single representation by RFC mandate, so
advertising negotiation on them would invite a cache to key on an `Accept` that changes nothing. A
`WWW-Authenticate` challenge is dropped whenever a page ships, where it would only make the browser pop
a credential dialog and discard the body. The body is rendered into a buffer before any header is
committed, so a template failure falls back to the JSON body instead of shipping a blank 4xx (and
increments `mcp_auth_page_render_failed_total{page="error"}`). The HTTP status is identical either way, so
nothing machine-observable changes.

Of the IdP-supplied `error` values on `/callback`, only `access_denied`,
`temporarily_unavailable` and `server_error` reach the MCP client;
anything else is rewritten to `server_error`. The other RFC 6749
§4.1.2.1 values (`invalid_scope`, `unauthorized_client`, ...) describe the
proxy's own request to the IdP, which the client can neither read nor fix.
The original value is logged as `idp_authorization_error` (`idp_error`,
printable ASCII, 200 bytes at most, and `client_id`) once the session and
the browser are checked; without a session, as
`idp_authorization_error_unmatched` at DEBUG, since any caller can send one.
The IdP-supplied `error_description` is **not** echoed
at all: it is discarded and replaced by a fixed literal on both the
redirect and the proxy-rendered branch, because it is attacker-supplied
on a `/callback` hit and would otherwise be rendered under the proxy's
own domain. The 200-byte / printable-ASCII clamp at the sink remains as
defence in depth for any future caller.

---

## Dockerfile

See [`Dockerfile`](./Dockerfile). Static Go binary on `gcr.io/distroless/static-debian13:nonroot` (UID 65532, no shell, no apt). Build args inject build-time metadata via `-ldflags -X`; OCI labels carry source/created/version/revision.

---

## Constraints and implementation notes

Operator-load-bearing invariants that are not surfaced by the env table or the endpoint reference. The "Configuration" table is the canonical knob list; the "Architecture" and "Endpoints" sections are the canonical flow descriptions.

- **redirect_uri shape**: exact match (at `/authorize`, two loopback URIs also match when they differ only by the port, the case of the scheme or host, a trailing dot on the host, a trailing bare `#`, or the spelling of a path for which Go's `URL.EscapedPath` returns the same string (`/é` matches `/%C3%A9`, not `/%c3%a9`; `/a` does not match `/%61`); RFC 8252 §§7.3, 8.4 allow the port alone); `http://` allowed only to a loopback host (full 127/8 range, `::1`, `::ffff:127.0.0.1`, `::0.0.0.1`, `localhost`, `localhost.`); non-http(s) schemes rejected even on loopback unless allowed by `REDIRECT_URIS_EXTRA` (custom schemes only; S256 mandatory; no loopback-port relaxation); fragments and userinfo rejected at registration; length capped at 512 bytes; at most `MAX_REDIRECT_URIS` entries per client registration or CIMD document (default 20, range `[1, 100]`, with `/register` also enforcing `open()`'s 16 KiB sealed-size cap). Outside `REDIRECT_URIS_ALLOWLIST` matching, the port relaxation applies only to the registered ↔ `/authorize` match — at `/token` a `redirect_uri` must equal byte for byte the value sent to `/authorize` (RFC 6749 §4.1.3), which native apps already do because they bind their loopback port once and reuse it for the whole flow; it may be left out when the client sent its own `code_challenge` (OAuth 2.1 §10.2). `REDIRECT_URIS_ALLOWLIST`, when set, applies its own match (scheme case-insensitive; the same loopback relaxation for loopback entries; one `*` within a non-loopback path segment) at `/register` (every URI), `/authorize` (the requested URI) and `/token` (the session's URI; DCR sessions started before v2.3.0 or whose refresh token a release older than v2.3.0 rotated (later rotations do not add the index): every registered `http(s)` URI).
- **Structured logs**: zap JSON, `request_id` on every line. Inbound `X-Request-Id` is stripped before chi mints one (defeats client-controlled log forgery). Authenticated requests carry `sub` and `email`; `user_agent` carries the client `User-Agent` filtered byte-wise to printable ASCII (0x20–0x7E) and capped at 256 bytes, omitted when empty; JSON-RPC requests additionally carry `rpc_method`, `rpc_tool` (capped at 128 chars), `rpc_id` (capped at 64), all passed through a narrow allowlist (ASCII alphanumerics plus `._:/-+`). `upstream_status` carries the upstream's original status, only on a response the proxy rewrote (`server/discover` fallback, see MCP proxy). `MCP_LOG_BODY_MAX=0` suppresses the `rpc_*` fields; `ACCESS_LOG_SKIP_RE` drops whole lines for matching paths.
- **Business metrics** (under `/metrics` on `METRICS_ADDR`):
  - `mcp_auth_tokens_issued_total{grant_type}`
  - `mcp_auth_access_denied_total{reason}` — see [`docs/configuration.md`](./docs/configuration.md#observability) for the enumerated reasons
  - `mcp_auth_replay_detected_total{kind}` (`code` / `refresh` / `consent` / `callback_state`) — `code`, `refresh` and `callback_state` are rejected requests (security signal); `consent` counts replayed consent POSTs that were answered with a re-rendered consent page, which includes benign double-submits / back-button re-POSTs — alert on sustained rate, not single ticks
  - `mcp_auth_authorize_initiated_total{flow}` — `/authorize` requests admitted past validation, by flow (`consent` / `redirect`)
  - `mcp_auth_idp_exchange_throttled_total` — outbound proxy → IdP exchanges refused by `IDP_EXCHANGE_RATE_PER_SEC`, at `/callback` and at `/token` in forwarding mode. A throttled `/token` call also increments `mcp_auth_idp_refresh_total{result="throttled"}`
  - `mcp_auth_rate_limited_total{endpoint}`
  - `mcp_auth_clients_registered_total`
  - `mcp_auth_groups_claim_shape_mismatch_total` — IdP-schema-drift signal; user is admitted with empty groups, so it's NOT a denial
  - `mcp_auth_page_render_failed_total{page}` — template failures or refused navigation targets, by page (`error` / `consent` / `interstitial`). The error page falls back to the JSON body; the consent page falls back to the client's `redirect_uri` envelope; the interstitial answers a proxy-side 500 `server_error`. Zero in a healthy deploy
  - `mcp_auth_groups_claim_truncated_total` — access tokens minted with a truncated `groups` claim (`GROUPS_CLAIM_MAX_BYTES`, default 32 KB). Authorization-visible: the claim is forwarded upstream as `X-User-Groups`, so a truncated user may be refused by the MCP server despite passing `ALLOWED_GROUPS` here
  - `mcp_auth_token_seals_total{purpose}` — cross-replica AES-GCM seal counter; alert on `sum(increase(metric[7d])) > 2**28` to drive `TOKEN_SIGNING_SECRET` rotation
  - `mcp_auth_rpc_calls_total{tool}` / `mcp_auth_rpc_calls_failed_total{tool}` / `mcp_auth_rpc_request_bytes_total{tool}` / `mcp_auth_rpc_response_bytes_total{tool}` — per-tool RPC traffic. Fire only on JSON-RPC `tools/call` (protocol-level methods like `initialize` / `tools/list` are excluded so `_unknown` reliably flags malformed `tools/call` payloads). Batches fan out into one `rpc_calls_total` increment per `tools/call` entry; byte counters stay scoped to single-call requests because per-call Content-Length / response bytes cannot be honestly attributed inside a batch. Disabled by default (cardinality + privacy trade); opt-in via `MCP_TOOL_METRICS=true`. Distinct labels capped by `MCP_TOOL_METRICS_MAX_CARDINALITY` (default 256) — overflow folds into `_overflow`, unparseable tool names into `_unknown`
  - `mcp_auth_rpc_batches_total` / `mcp_auth_rpc_batches_failed_total` / `mcp_auth_rpc_batch_bytes_total{direction}` — batch-shape counters, disjoint from the per-tool family. One increment per HTTP request that decoded as a JSON-RPC batch with at least one `tools/call` entry; carries the request's actual Content-Length / BytesWritten. No per-tool label — batch contents do not have honest per-call attribution. Same opt-in toggle (`MCP_TOOL_METRICS=true`) as the per-tool family
- **HTTP timeouts**: `ReadTimeout: 30s`, `WriteTimeout: 0` (SSE), `IdleTimeout: 120s`, `ReadHeaderTimeout: 10s`.
- **Header size limit**: `MaxHeaderBytes: 64 KB` (down from net/http's 1 MB default) on both listeners, so every header-driven cost — including the pre-auth `Accept` negotiation scan, which the rate limiter by construction does not cover — is bounded.
- SSE streams MUST flush; do not buffer `text/event-stream` responses.
- **Body size limit**: POST endpoints capped at 1 MB via `MaxBytesReader`.
- **307/308 redirect following**: proxy follows server-side for Python MCP backends that redirect `/mcp` → `/mcp/`. Same-host only, body replayed, max 10 hops, scheme downgrade rejected.
- **PRM `resource` field**: the root `/.well-known/oauth-protected-resource` carries the trailing-slash form for Claude.ai canonicalization (intentional deviation from RFC 9728 §3 — see the Endpoints section). The per-mount variant is spec-strict.
- **Email verification**: `email_verified=false` in the id_token is rejected at `/callback` with 403 `access_denied` + `error_code: email_not_verified`. A missing claim is accepted — not every IdP emits it.
- **Security headers**: every response on the public listener carries `Strict-Transport-Security: max-age=63072000; includeSubDomains` (RFC 6797), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` (RFC 9700 §4.2.4 RECOMMENDED for OAuth ASes — defends against `code` leakage via Referer; overridden to `same-origin` on the rendered consent page only so same-origin `POST /consent` submits carry `Origin`, while the POST response interstitial restores `no-referrer`), and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. Headers are set before the handler runs so they apply to every status code, including upstream pass-through 5xx and rate-limiter 429s. Not applied to the metrics listener (Prometheus scrape is in-cluster only). The HSTS `includeSubDomains` directive assumes the operator's parent zone is all-HTTPS.

---

## Multi-instance deployment (K8s)

The stateless design supports horizontal scaling without sticky sessions. Required configuration symmetry across replicas:

1. **`TOKEN_SIGNING_SECRET`** — must be byte-identical (mount from a `Secret`, not generated per-pod). The single most important invariant: a mismatch breaks every cross-pod token validation.
2. **`PROXY_BASE_URL`** — must be the public DNS name reached by clients, not a per-pod hostname. Audience binding enforces this — a pod with a wrong `PROXY_BASE_URL` will reject every token minted by its siblings.
3. **`OIDC_*`** — same registration on the same IdP.
4. **`UPSTREAM_MCP_URL`** — same in-cluster service URL.
5. **`PKCE_REQUIRED`, `ALLOWED_GROUPS`, `GROUPS_CLAIM`, `REVOKE_BEFORE`, `REFRESH_TOKEN_TTL`, `REFRESH_FAMILY_MAX_AGE`, `REDIRECT_URIS_EXTRA`, `REDIRECT_URIS_ALLOWLIST`, `MAX_REDIRECT_URIS`, `REDIS_URL`, `REDIS_KEY_PREFIX`, `RATE_LIMIT_ENABLED`** — any asymmetry produces "works on some pods, not others" bugs. `REDIS_URL` + `REDIS_KEY_PREFIX` in particular must match across all replicas, otherwise single-use and reuse-detection guarantees only hold within each pod's local set of clients.

Recommended Deployment shape:

```yaml
apiVersion: apps/v1
kind: Deployment
spec:
  replicas: 3
  strategy:
    rollingUpdate:
      maxUnavailable: 0
      maxSurge: 1
  template:
    spec:
      terminationGracePeriodSeconds: 120  # match SHUTDOWN_TIMEOUT
      containers:
      - name: mcp-auth-proxy
        envFrom:
        - secretRef:
            name: mcp-auth-proxy-secret
        - configMapRef:
            name: mcp-auth-proxy-config
        livenessProbe:
          httpGet:
            path: /healthz
            port: http
        # /readyz lives ONLY on the metrics port — an unauthenticated
        # readiness endpoint on the public listener is a Redis-DoS
        # amplifier (a sustained probe flood saturates the pool, flips
        # readiness fleet-wide, and drops every pod from the Service
        # simultaneously). Probe via the metrics port the kubelet can
        # reach in-cluster.
        readinessProbe:
          httpGet:
            path: /readyz
            port: metrics
        ports:
        - { name: http,    containerPort: 8080 }
        - { name: metrics, containerPort: 9090 }
---
apiVersion: v1
kind: Service
spec:
  sessionAffinity: None  # explicit; no stickiness needed
  selector: { app: mcp-auth-proxy }
  ports:
  - { name: http, port: 80, targetPort: 8080 }
```

Ship a `PodDisruptionBudget` with `minAvailable: 1` (or 2 for ≥3 replicas) so node drains do not take out the whole auth plane at once.

The `manifests/` folder ships a turn-key demo: a Docker Compose stack (Keycloak + Redis + fake MCP upstream + proxy) for local exploration and a Kubernetes reference set (`Deployment`, `Service`, `Ingress`, `PodDisruptionBudget`, plus `scripts/generate-signing-secret.sh`).

### Bulk revocation rollout caveat

`REVOKE_BEFORE` is read at startup. Updating it requires a rolling restart, and during the rollout window some pods enforce the new cutoff while others still use the old one. Wait for `kubectl rollout status` to converge before assuming the cutoff is fleet-wide enforced.

---

## Startup validation

`config.Load()` fails closed on the following config mistakes (fatal at startup):

- `TOKEN_SIGNING_SECRET` shorter than 32 bytes.
- `TOKEN_SIGNING_SECRET` matching an obvious-weakness pattern when `PROD_MODE=true`. Three rejection classes: (1) all-same byte (`aaaa…`); (2) short repeating period (`abcabc…`, `0123456789abcdef0123456789abcdef`); (3) tiny alphabet — fewer than 8 distinct byte values, catching uneven-run-length shapes (`aaaa…b`) that defeat the period and all-same checks. Same gate applies to every entry in `TOKEN_SIGNING_SECRETS_PREVIOUS` so a rolling rotation cannot regress. Under `PROD_MODE=false` the same secret triggers a non-fatal weakness warning instead. Real random output of any encoding (raw, hex, base64) is non-periodic AND has well over 8 distinct values in 32+ bytes, so it passes; canonical generator is `manifests/scripts/generate-signing-secret.sh`.
- `SHUTDOWN_TIMEOUT` non-positive or greater than 15 minutes (L2).
- `REDIS_KEY_PREFIX` containing `{`, `}`, `\r`, `\n`, or any byte outside the 0x20..0x7E ASCII-printable range (L3).
- `PROXY_BASE_URL` with a scheme other than `https://` (or `http://` to a loopback host), a non-empty userinfo, a fragment, or a path beyond `/` (L8).
- `MCP_LOG_BODY_MAX` / `MCP_PER_SUBJECT_CONCURRENCY` not parseable as non-negative integers.
- `SHUTDOWN_TIMEOUT` / `REVOKE_BEFORE` unparseable as duration / RFC3339.
- `ACCESS_LOG_SKIP_RE` not compilable as a Go RE2 regexp.
- `REDIRECT_URIS_EXTRA` entry that is not an exact custom-scheme URI or `<scheme>://*` (see the env table for the rejection classes).
- `REDIRECT_URIS_ALLOWLIST` entry that is not a non-loopback `https` URI (with at most one `*`, in its path) or a port-less loopback `http(s)` URI (see the env table for the rejection classes).
- `UPSTREAM_FORWARD_IDP_TOKEN=true` without `REDIS_URL` under `PROD_MODE`, or together with `UPSTREAM_AUTHORIZATION_HEADER`. Without a replay store, a stolen refresh token would mint a forwardable IdP token on every replay. Outside `PROD_MODE`, with `REDIS_REQUIRED=false`, the proxy falls back to an in-memory replay store (single instance only, log `replay_store_in_memory`).

Non-fatal startup warnings:

- `token_signing_secret_weak` fires when the secret matches an obvious-weakness pattern (all-same byte, repeating period < length, or fewer than 8 distinct byte values) — signals a human-typed / patterned secret whose effective entropy is well below its length.
- `token_seal_rotation_threshold` fires once after 2^28 successful seals per Manager, suggesting `TOKEN_SIGNING_SECRET` rotation before AES-GCM nonce-collision bounds matter (L6).
- `render_consent_page_disabled_without_allowlist` fires when `RENDER_CONSENT_PAGE=false` and `REDIRECT_URIS_ALLOWLIST` is empty, warning that callback browser binding alone cannot prevent silent authorization to untrusted clients.

One `startup_config` INFO line per process start records the runtime posture as booleans (`prod_mode`, `pkce_required`, `cimd_enabled`, `redis_required`, `rate_limit_enabled`, `compat_allow_stateless`, `render_consent_page`, ...) and the set-ness of sensitive values, never the values.

---

## Logged deviations

Other accepted findings, with the condition that reopens each: `docs/deviations.md`. Known non-blocking items accepted during review of `REDIRECT_URIS_ALLOWLIST` globs and redirect-URI logs:

- `manifests/k8s/configmap.yaml` and `manifests/docker-compose/.env.example` summarize `*` entries as "in the path of another entry"; the full constraint (non-loopback, no query) lives in `docs/configuration.md` and `specs.md`.
- Operator-configured patterns containing literal dot segments (e.g. `/a/*/%2e%2e/cb`) remain accepted by `ParseWebRedirectAllowlist`; the `*` substitution itself cannot introduce dot segments or escape its segment.
- `FuzzWebRedirectGlob` fuzzes substituted candidates derived from the entry; arbitrary-input mismatches (origin, case, query, fragment) are covered by unit tests in `config/config_test.go`.
- For indexless DCR sessions (pre-v2.3.0), `token_refreshed.redirect_uris` logs every registered URI of the client, including siblings that were never used; `docs/configuration.md` already instructs operators to verify logged URIs before adding them.
- In `logRedirectURI`, a path mixing a raw non-ASCII byte with `%2F` relies on `url.URL.String()`, which decodes `%2F` when re-escaping the path; operators verify the original URI before adding it to the allowlist.
- In `config/fuzz_test.go`, `browserPath` leaves ASCII `{` literal rather than percent-encoding it to `%7B` as WHATWG URL does; both sides of the fuzz comparison apply the same helper so wildcard segment matching is unaffected.
- `Config.SilentConsentWarning()` is unit-tested in `config/config_test.go`; `main.go` wiring of the startup warning (`render_consent_page_disabled_without_allowlist`) follows the same pattern as `ForwardingScopeWarning()` and `RefreshTTLWarnings()` without a dedicated `main.go` log-capture test.
- On `POST /register`, a host-less URI carrying credentials inside its RFC 3986 path (`https:///u:p@h/cb` with `reason=redirect_uri_no_host`, or `cursor:///u:p@h/cb` with `reason=redirect_uri_not_in_extra_allowlist`) logs that path in `register_rejected`. Per RFC 3986 that segment is a path, not userinfo, and only a broken client puts credentials there; reopen if a real client sends that shape.
