# Configuration reference

Companion to the [README](../README.md). The README lists the five
required environment variables and the production-posture
guarantees; this doc is the full reference for every knob, grouped
by what they affect.

All configuration is via environment variables. Defaults match the
secure production posture (`PROD_MODE=true`); flags listed here as
"loosens X" are rejected by the startup validator unless
`PROD_MODE=false` is set explicitly.

## Required (no defaults)

| Variable | Description |
|---|---|
| `OIDC_ISSUER_URL` | OIDC issuer auto-discovered via `/.well-known/openid-configuration`. Used verbatim and must match the `issuer` field of that document byte for byte: Authentik publishes it with a trailing slash, Keycloak and Entra without. |
| `OIDC_CLIENT_ID` | Client registered on the IdP. |
| `OIDC_CLIENT_SECRET` | IdP client secret. |
| `PROXY_BASE_URL` | Public URL of this proxy. Audience-bound into every sealed token — two deployments accidentally sharing `TOKEN_SIGNING_SECRET` but differing on `PROXY_BASE_URL` cannot replay each other's tokens. |
| `UPSTREAM_MCP_URL` | Upstream MCP URL with explicit path, e.g. `http://mcp:8000/api/v1/mcp`. The path is the proxy's mount AND forwarded verbatim to the upstream. Origin-only (`http://backend`), lone-`/`, query, fragment, userinfo, and paths colliding with control-plane routes (`/healthz`, `/register`, `/authorize`, `/consent`, `/callback`, `/token`, `/.well-known`) are rejected at startup. |
| `TOKEN_SIGNING_SECRET` | ≥ 32 bytes AES-GCM key. Byte-identical across replicas. **Generate with `manifests/scripts/generate-signing-secret.sh`** (a 64-char base64 value, no padding) — that's the canonical path. The validator runs an obvious-weakness check on every secret with three rejection classes: (1) all-same byte (`aaaa…`); (2) short repeating period (`abcabc…`, `0123456789abcdef0123456789abcdef`); (3) tiny alphabet — fewer than 8 distinct byte values, which catches uneven-run-length shapes (`aaaa…b`, `aaaaabbbbbcccccddddd…`) that defeat both period and all-same checks. Real random output of any encoding (raw, hex, base64) is non-periodic AND has well over 8 distinct values in 32+ bytes, so it passes. Under `PROD_MODE=true` a weak secret fails startup; under `PROD_MODE=false` it produces a startup warning instead. |

## Listeners and logging

| Variable | Default | Description |
|---|---|---|
| `LISTEN_ADDR` | `:8080` | Public bind address. |
| `METRICS_ADDR` | `127.0.0.1:9090` | Prometheus + readiness bind address (separate listener). Loopback-only by default so `/metrics` and `/readyz` are never exposed on the public interface. Override (`:9090` / explicit interface) when a scraper must reach the pod. |
| `LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error`. |
| `SHUTDOWN_TIMEOUT` | `120s` | Graceful shutdown deadline. Must be ≥ longest expected SSE stream so rolling deploys don't chop streams mid-flight. Capped at 15 minutes — a longer value keeps a stuck pod lingering past the K8s `terminationGracePeriodSeconds` sweet spot, masking upstream bugs behind an apparently healthy rollout. |

## Identity and authorization

| Variable | Default | Description |
|---|---|---|
| `GROUPS_CLAIM` | `groups` | Flat claim name in the IdP id_token holding user groups. |
| `ALLOWED_GROUPS` | (empty) | Comma-separated allowlist; empty = allow all authenticated users. |
| `MCP_RESOURCE_NAME` | (empty) | Human-readable name advertised under `resource_name` in the RFC 9728 PRM (e.g. `"ACME MCP"`). Used by MCP clients for display / consent UI. Optional; field is omitted when unset. |
| `UPSTREAM_AUTHORIZATION_HEADER` | (empty) | When set, sent verbatim as the `Authorization` header on every request to the upstream MCP backend. Full header value incl. scheme, e.g. `Bearer xyz`. Treat as a secret. Mutually exclusive with `UPSTREAM_FORWARD_IDP_TOKEN`. |
| `UPSTREAM_FORWARD_IDP_TOKEN` | `false` | `true` forwards the signed-in user's IdP access token to the upstream as `Authorization: Bearer`, for upstreams that call other APIs as the user (e.g. on-behalf-of). The proxy keeps the IdP refresh token sealed inside its own tokens (still stateless) and renews the IdP access token on every refresh grant, so refresh then needs the IdP to be reachable. Startup fails when set together with `UPSTREAM_AUTHORIZATION_HEADER`. Always runs with a replay store: `REDIS_URL`, required under `PROD_MODE` (startup fails without it). Outside `PROD_MODE`, with `REDIS_REQUIRED=false` and no `REDIS_URL`, the proxy uses an in-memory store and logs `replay_store_in_memory`: single instance only, state lost on restart. Enabling the mode refuses every pre-existing access token and refresh token, so every user signs in once. The upstream must validate the forwarded token itself (issuer, audience, signature, expiry). See specs.md "Upstream IdP token forwarding". |
| `OIDC_EXTRA_SCOPES` | (empty) | Space-separated scopes appended to `openid email profile` on the IdP authorize request and, in forwarding mode, on every IdP refresh request — e.g. `api://<upstream-app>/access_as_user offline_access` on Entra ID. Operator-only: MCP clients still cannot request scopes and `scopes_supported` stays omitted. Duplicates of the base scopes are ignored; a value that is not an RFC 6749 scope-token fails startup. With forwarding on and this empty, startup logs `upstream_forward_idp_token_scopes_missing`. |
| `REDIRECT_URIS_EXTRA` | (empty) | Comma-separated custom-scheme redirect URIs `POST /register` accepts on top of `https` and loopback `http`, for native MCP clients (RFC 8252 §7.1). Each entry is an exact URI (`warp://dev.warp.Warp-Stable/mcp/callback`, host-less `com.example.app:/cb`; entries cannot contain commas) or `<scheme>://*` for any URI of that scheme passing the same shape checks (`warp://*`). Exact entries match byte-exactly: host and path are case-sensitive (`Warp-Stable` ≠ `warp-stable`), only the scheme is case-insensitive. Prefer exact entries: a `<scheme>://*` wildcard lets any registrant choose the path and query delivered to the native app. `/authorize` still matches the registered URI exactly and re-checks this list, and `/token` re-checks it on code and refresh grants: removing an entry blocks new authorizations and ends, within one access-token lifetime, the sessions of clients registered under the removed entry; `REVOKE_BEFORE` stays the immediate cut for access tokens already issued. Startup fails on any other wildcard, `http`/`https`, the denied schemes `javascript`, `data`, `file`, `vbscript`, `blob`, `about`, `intent`, `view-source`, `jar`, `filesystem`, `chrome`, `chrome-extension`, `moz-extension`, `ms-settings`, `ws`, `wss`, `ms-msdt`, `search-ms`, `search`, `ms-officecmd`, `ms-word`, `ms-excel`, `ms-powerpoint`, `ms-cxh`, `ms-cxh-full`, `ms-appinstaller`, `its`, `ms-its`, `mk`, `hcp`, `res`, `shell`, `smb`, `ms-access`, `ms-visio`, `ms-project`, `ms-publisher`, `ms-spd`, `ms-infopath`, `onenote`, `microsoft-edge`, `ie.http`, `jnlp`, `jnlps`, `ms-search`, `ms-help`, `ldap`, `ms-quick-assist`, `ms-browser-extension`, `x-apple.systempreferences`; fragment, userinfo, opaque form (`warp:foo`), neither host nor path (`myapp://`), an unencoded space, control character, non-ASCII character (IRIs must be percent-encoded), `"`, `<` or `>`, a percent-encoded control character (`%00`–`%1f`, `%7f`), a query with `;` separators or an invalid percent-escape, a non-canonical form (percent-encode `\|`, `{`, `}`, `\`, `^` and backtick in the path; the query accepts them), or an exact entry over 512 bytes. `/register` applies the same checks: under a `<scheme>://*` entry it names the failing one; a URI not byte-equal to an exact entry gets the generic "allowlisted by the operator" message (a URI that does not parse gets `malformed redirect_uri`). A release may extend the denied-scheme list; startup then fails on a now-denied entry. Any local app can claim a custom scheme: `/authorize` requires S256 PKCE for these redirects whatever `PKCE_REQUIRED` says. Finish a rolling upgrade before setting it: older replicas lack the S256 requirement and the re-check. Entries are logged in `startup_config.redirect_uris_extra`. Rollback, if `REDIRECT_URIS_EXTRA` was ever set: downgrading to a release without it drops the custom-scheme S256 requirement and the allowlist re-check for already-registered clients; rotate `TOKEN_SIGNING_SECRET` (without keeping the old one in `TOKEN_SIGNING_SECRETS_PREVIOUS`, see [`runbooks/key-rotation.md`](./runbooks/key-rotation.md)) when downgrading — this hard cut forces every client to re-register and every user to re-authenticate. |
| `REDIRECT_URIS_ALLOWLIST` | (empty) | Comma-separated `http`/`https` redirect URIs `POST /register` accepts; empty = no restriction (any `https` URI, any loopback `http` URI). When set, an `https` or loopback `http` `redirect_uri` must match an entry, and loopback is no longer accepted implicitly. Matching is exact (host, port, path and query byte for byte) except that the scheme is case-insensitive, as for `REDIRECT_URIS_EXTRA`; a loopback entry (`http://127.0.0.1/callback`) also matches any port (RFC 8252 §7.3) and the spelling variants `/authorize` accepts for a registered loopback URI (exact rule: `specs.md`, "redirect_uri shape"), and must be written without a port. An entry may hold one `*` in its path: it stands for one or more letters, digits, `-`, `.`, `_` or `~` (never `/`, `%`, `?`, or `.` or `..` alone), so it stays inside one path segment of the entry's own host: `https://shared.example/redirect/*-0a1b2c3d` admits `https://shared.example/redirect/app1-0a1b2c3d`, not `…/redirect/a/b-0a1b2c3d`, `…/redirect/app1-0a1b2c3d?x=1` or another host. `localhost`, `127.0.0.1` and `[::1]` are distinct entries (write `localhost` in lower case): list the literal the client uses. Every URI of a registration must pass; a refused one gets `invalid_redirect_uri` "redirect_uri is not allowlisted by the operator" and a `register_redirect_uri_not_allowlisted` warning carrying its scheme, host and path (not the query) — the way to spot a typo in the list. To write the list from the clients already in use, read `redirect_uri` in `callback_success` (with `client_id`, matching `internal_id` in `client_registered` for DCR clients or the metadata document URL for CIMD) and `redirect_uris` in `token_refreshed`: both follow a sign-in. `client_registered` also carries `redirect_uris`, but `/register` is unauthenticated: anyone can put a URI there. Treat logged URIs as untrusted observations: verify ownership and the original URI before adding it (logged values are capped at 512 bytes, a trailing `?` marks a dropped query even when truncated, commas separate entries, and a literal `*` in the path becomes a wildcard). Custom schemes are not judged by this list but by `REDIRECT_URIS_EXTRA`: with that one empty, the proxy accepts exactly the listed URIs. `/authorize` re-checks the requested URI and `/token` re-checks the session's URI (the code's `redirect_uri`; the refresh token keeps a record of which one it was, across rotations), so setting or narrowing the list refuses clients registered before the change at their next authorization (on the AS), code redemption or refresh (`invalid_grant`), all with `error_code=redirect_uri_mismatch` and reason `redirect_uri_not_allowlisted`. A DCR session started before v2.3.0, or whose refresh token a release older than v2.3.0 rotated (later rotations do not add the index), records no URI: its refresh is refused unless every registered `http(s)` URI of the client is admitted, so a client whose `http(s)` URIs are not all listed signs in once more, through a listed one. Access tokens already issued stay valid until they expire (at most 1h); `REVOKE_BEFORE` cuts immediately, but for every client and user, not only the de-listed ones. Each entry must be a URI `/register` would accept on its own (one shared check); startup fails on a `*` outside the path (scheme, host, port), in a loopback entry or in an entry with a query, on more than one `*` in an entry, a custom scheme (list it in `REDIRECT_URIS_EXTRA`), a missing scheme, a loopback entry with a port, opaque form, no host, fragment, userinfo, `http` to a non-loopback host, an unparsable URI or an entry over 512 bytes. Entries cannot contain commas; blank items and duplicates are ignored. The restriction is only as narrow as the listed URI: a callback URL shared by many apps on one hosting platform admits all of them, a `*` entry admits every URI it matches (on a host you share with other customers of a platform, `https://shared.example/redirect/*` admits all of theirs: keep in the entry a literal part that only your apps carry), and a loopback entry admits any local app or CLI that listens on that path. Replicas older than v2.3.0 ignore the variable; finish a rolling upgrade before setting it. Entries are logged in `startup_config.redirect_uris_allowlist`. Rollback: a release without it ignores the variable and accepts every `https` and loopback URI again; a release that has the variable but predates `*` entries refuses to start on one, so finish a rolling upgrade before adding a `*` entry and remove it before rolling back. |

## Token signing and rotation

| Variable | Default | Description |
|---|---|---|
| `TOKEN_SIGNING_SECRETS_PREVIOUS` | (empty) | Whitespace-separated retired signing secrets accepted on Open during a rolling rotation. New seals always use the primary `TOKEN_SIGNING_SECRET`; Open tries primary first, then each previous. See [`runbooks/key-rotation.md`](./runbooks/key-rotation.md). |
| `REVOKE_BEFORE` | (empty) | RFC3339 timestamp. Bulk revocation cutoff: tokens and authorization codes issued before this are rejected — access tokens and authorization codes by `iat` (`exp - 60s` for legacy codes), refresh tokens by their family's first issuance (`FamilyIssuedAt`, else `iat`). |
| `CLIENT_REGISTRATION_TTL` | `168h` (7d) | Lifetime of a sealed `client_id` minted by `POST /register`. Default matches the default `REFRESH_TOKEN_TTL` (7 days) so a client holding a still-valid refresh can always exchange it; a shorter value silently kills long-running MCP clients (which treat DCR as one-shot at startup) the moment their access token first expires. A DCR session ends at its `client_id` expiry (checked on every refresh) whatever `REFRESH_TOKEN_TTL` says: with a longer `REFRESH_TOKEN_TTL`, set this to `0` or at least that value. Startup logs `refresh_token_ttl_exceeds_client_registration_ttl` otherwise (only when `REFRESH_TOKEN_TTL` is set; unset, this variable counts as `168h`). CIMD clients have no registration expiry. Go duration syntax (`168h`, `720h`, …); capped at 90d. **Set to `0` to disable expiry entirely** (`client_id_expires_at=0`, "never expires" — mirroring RFC 7591 §3.2.1 `client_secret_expires_at`) — opt-in escape hatch for clients that never re-run DCR on `invalid_client` (e.g. Azure APIM connectors); trades away the reuse-window bound. **Rolling-deploy note:** the TTL is sealed into each `client_id` at registration time, so bumping this env var only affects newly-issued client_ids — existing registrations stay on whatever TTL was in effect when they were minted. See [`runbooks/client-registration-expired.md`](./runbooks/client-registration-expired.md). |
| `REFRESH_TOKEN_TTL` | `168h` (7 days) | Sliding refresh-token lifetime: sealed into each refresh token and re-armed at every rotation, so a client that refreshes at least once per window keeps its session. Go duration syntax (`168h`, `1440h`, …); empty = default; range `[1h, 2160h]` (1h is the access-token lifetime; 2160h = 90 days), anything else (including `0`, negative values or a `d` suffix) fails startup. **Security trade-off:** without `UPSTREAM_FORWARD_IDP_TOKEN` the proxy does not consult the IdP on refresh, so a user disabled at the IdP or removed from an `ALLOWED_GROUPS` group keeps access until the refresh token expires (never, while the client keeps rotating), `REFRESH_FAMILY_MAX_AGE` ends the lineage, or `REVOKE_BEFORE` cuts it; with forwarding, every refresh asks the IdP, so the effective lifetime is also bounded by the IdP's own refresh token. **DCR clients:** a session also ends at the client's registration expiry (absolute, checked on every refresh), so a long session needs `CLIENT_REGISTRATION_TTL=0` or a value ≥ the wanted session; CIMD clients have no registration expiry. **Replay-store sizing:** each rotation leaves a claim key that lives until the rotated token's expiry, so claim keys per active lineage ≈ `REFRESH_TOKEN_TTL` / access-token lifetime (1h by default; with forwarding `min(1h, IdP lifetime − 60 s)`, e.g. 4 min for 5-minute IdP tokens: 1440h then means ~21,600 keys per lineage). See [`redis-production.md`](./redis-production.md#sizing-rules-of-thumb). Above `168h`, startup fails when forwarding runs on the in-memory replay store (`REDIS_URL` empty): its entry cap would fail closed. **Rollout / rollback:** the expiry is sealed per token; raising the TTL applies at each session's next rotation, lowering it does not shorten tokens already minted (use `REFRESH_FAMILY_MAX_AGE` or `REVOKE_BEFORE` to cut them). The refresh-family revocation marker lives a fixed 2160h whatever this value, so it outlives every token of a revoked lineage. Finish a rolling upgrade before raising it: an older replica honours the longer sealed expiries but writes the family marker for 7 days only, so a revoked lineage could rotate again after that. Rollback: a release without this variable mints 7-day tokens again but still honours longer sealed expiries with a 7-day marker; if tokens above 168h are still alive, set `REVOKE_BEFORE` when downgrading. |
| `REFRESH_FAMILY_MAX_AGE` | (empty, off) | Cap on a refresh lineage's total age, counted from its first issuance (the `FamilyIssuedAt` sealed in every refresh token; its `iat` for tokens sealed before that field existed, the stamp `REVOKE_BEFORE` uses), whatever its rotations. Past it, a still-valid refresh gets `400 invalid_grant` "refresh token family exceeded its maximum age" (`error_code=refresh_family_max_age`, `Info` log `refresh_token_family_max_age` with `subject`, `family_id`, `family_issued_at`, `max_age`) and the user signs in again, however recently the client refreshed. Go duration syntax (`2160h`, …); empty, `0` or `0s` = disabled; no upper bound; negative, or non-zero below the effective `REFRESH_TOKEN_TTL`, fails startup (a shorter cap would silently become the real lifetime). The check runs before the replay-store claim: a refused token burns nothing and revokes no family. **Retroactive, targeted:** it is not sealed, so it applies at once to refresh tokens already issued, and ends only lineages older than the cap; `REVOKE_BEFORE` signs every session out. **Security trade-off:** without `UPSTREAM_FORWARD_IDP_TOKEN` the proxy does not consult the IdP on refresh, so a user disabled at the IdP or removed from an `ALLOWED_GROUPS` group keeps access until the refresh token expires or this cap ends the lineage; with forwarding, every refresh asks the IdP, so the IdP's own refresh token also bounds the session. **DCR clients:** a session also ends at the client's registration expiry (absolute, checked on every refresh), so a cap above the registration TTL sealed into a `client_id` never ends that session before its registration expiry (sealed at registration); past both, the refusal is `refresh_family_max_age`, not `client_registration_expired`; startup logs `refresh_family_max_age_exceeds_client_registration_ttl` then (unset, `CLIENT_REGISTRATION_TTL` counts as `168h`) and starts, since it is still the only lineage bound for CIMD clients, which have no registration expiry. **Replay-store sizing:** no effect; claim keys follow `REFRESH_TOKEN_TTL`. Example against a 90-day offboarding policy: `REFRESH_TOKEN_TTL=1440h`, `REFRESH_FAMILY_MAX_AGE=2160h`, and `CLIENT_REGISTRATION_TTL=0` or ≥ `2160h` for DCR clients. **Rollout / rollback:** read at startup; finish a rolling upgrade before setting it, an older replica ignores it and keeps rotating old lineages. Rollback: a release without it ignores the variable, and lineages past the cap rotate again; use `REVOKE_BEFORE` if they must stay cut. |

## Replay store (Redis)

| Variable | Default | Description |
|---|---|---|
| `REDIS_URL` | (empty) | Enables single-use authz codes + refresh-rotation reuse detection + single-use consent / callback-state tokens. `rediss://` for TLS. See [`redis-production.md`](./redis-production.md). |
| `REDIS_REQUIRED` | `true` | Fail startup when `REDIS_URL` is unset. Set `false` only for dev / single-replica; stateless mode leaves codes / refresh tokens replayable within their TTL. Rejected by `PROD_MODE`. |
| `REDIS_KEY_PREFIX` | `mcp-auth-proxy:` | Key prefix for shared Redis. Set to empty to opt out of namespacing. |
| `REFRESH_RACE_GRACE_SEC` | `2` | Grace window in seconds during which a refresh-rotation collision is treated as a benign concurrent submit (parallel-tab refresh, slow-network double-submit) and returns 429 `refresh_concurrent_submit` without revoking the family. Outside the window every collision still revokes. Range `[0, 10]`; `0` disables. The 10s ceiling is a security cap — wider windows are statistically attacker-shaped. |
| `IDP_EXCHANGE_RATE_PER_SEC` | (disabled) | Cap on outbound proxy → IdP token-endpoint requests at `/callback` — and, with `UPSTREAM_FORWARD_IDP_TOKEN=true`, at every `/token` call too (one IdP refresh per code redemption and per refresh), through the same bucket. In forwarding mode, enabling it is recommended: size it for the expected refresh rate, which is active sessions divided by the access-token lifetime in seconds (`min(3600, IdP access-token lifetime − 60)`; 240 with Keycloak's default 5-minute tokens), plus two bucket tokens per sign-in (`/callback` and the code redemption at `/token`), all divided by the replica count. Give `IDP_EXCHANGE_BURST` room for the herd of clients refreshing after a deploy or an IdP blip; a throttled `/token` call leaves the client's code or refresh token usable for its retry, unless its single-use claim cannot be released (400 `invalid_grant`, sign in again). Defense in depth: a flood of `/callback` hits that slips past the per-IP limiter (distributed sources, permissive XFF trust matrix) is bounded by this token bucket before reaching the IdP. Other denied requests get 503 `temporarily_unavailable` + `error_code=idp_exchange_throttled` + `Retry-After` (2-4s, jittered so N replicas' rejected callers do not re-converge on one instant). Set to a positive number (e.g. `20`) to enable. **Per-replica scope:** an `N`-replica deployment admits up to `N × IDP_EXCHANGE_RATE_PER_SEC` to the IdP — divide your IdP-side ceiling by replica count. |
| `GROUPS_CLAIM_MAX_BYTES` | `32768` | Byte budget for the `groups` claim sealed into an access token; the excess is dropped at mint time. Range `[1024, 40960]`. The ceiling is measured, not chosen: the seal expands the claim ~1.39x, so a 40 KB budget already mints a 56 KB `Authorization` header against the 64 KB block. Raise it only if your directory uses long DNs **and** your MCP clients send few other headers; watch `mcp_auth_groups_claim_truncated_total`. With `UPSTREAM_FORWARD_IDP_TOKEN=true` the IdP access token's length comes off this budget first, so the sealed token stays inside the same header envelope (see Limits). |
| `IDP_EXCHANGE_BURST` | `50` | Burst size for the IdP-exchange limiter when `IDP_EXCHANGE_RATE_PER_SEC > 0`. Higher burst absorbs a short spike (e.g. a deploy-time reconnect storm) without 503s; lower burst keeps the ceiling tighter. Ignored when `IDP_EXCHANGE_RATE_PER_SEC` is unset/zero. |

## Limits

Fixed unless the row names a variable; stated here because they are
the ones an operator meets in an incident.

| Limit | Value | On exceed |
| --- | --- | --- |
| Request headers (both listeners) | 64 KB total | `431 Request Header Fields Too Large`, answered by net/http **before** any middleware — so it appears in no access log and no metric |
| Request body (POST endpoints) | 1 MB | `413` + `error_code=consent_body_too_large` on `/consent`; `invalid_request` elsewhere |
| `groups` claim inside an access token | 32 KB default, `GROUPS_CLAIM_MAX_BYTES`; minus the IdP access token's length with `UPSTREAM_FORWARD_IDP_TOKEN=true` | Truncated at mint time, keeping the user's own token inside the 64 KB header budget. At 32 KB that is ~295 long AD DNs, ~520 typical ones, ~885 Entra GUIDs or ~2110 short names — the count depends on your directory's naming scheme, which is why it is tunable. In forwarding mode an 8 KB IdP access token leaves 24 KB, so a quarter fewer groups fit. **Authorization-visible:** the claim is forwarded upstream as `X-User-Groups`, and `ALLOWED_GROUPS` was already checked against the full list, so a truncated user passes this proxy and may still be refused by the MCP server. Non-zero `mcp_auth_groups_claim_truncated_total` warrants investigation; the `groups_claim_truncated` WARN names the subject |
| Sealed `client_id` (`POST /register`) & `redirect_uris` | 16 KiB (`open()` cap); 512 bytes per `redirect_uri`, 512 bytes for `client_name`, count capped by `MAX_REDIRECT_URIS` (default 20, see Advanced); CIMD documents also capped at 5 KiB | `400 invalid_client_metadata` / `invalid_redirect_uri` with a `register_rejected` WARN naming the `reason` (or `register_redirect_uri_not_allowlisted` for `REDIRECT_URIS_ALLOWLIST` refusals); CIMD rejects with `client_metadata_invalid` / `client_metadata_unavailable` |

## Rate limiting and proxy headers

| Variable | Default | Description |
|---|---|---|
| `RATE_LIMIT_ENABLED` | `true` | Per-IP rate limiting on pre-auth endpoints and on the authenticated MCP route. Disable only behind a WAF that already enforces it — the per-IP buckets are the only bound on the unauthenticated pre-auth surface, where a browser-negotiated rejection is ~13x the JSON body (~16x on the throttle path). Rejected by `PROD_MODE`. |
| `TRUSTED_PROXY_CIDRS` | (empty) | Comma-separated CIDRs of peers whose forwarding header (default `X-Forwarded-For`) is walked right-to-left for rate-limit keying. The first hop NOT in the trusted set is the bucket key; everything left of it (typically appended by the client) is ignored. Other peers fall back to RemoteAddr. **Preferred over the legacy `TRUST_PROXY_HEADERS` bool.** |
| `TRUSTED_PROXY_HEADER` | `X-Forwarded-For` | Pin which forwarding header carries the hop list. Allowlist: `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`. Pin `X-Real-IP` / `True-Client-IP` only when the trusted ingress is known to OVERWRITE (not append) that header — otherwise a client behind a passthrough ingress can spoof an unbounded rate-limit bucket per request. |
| `TRUST_PROXY_HEADERS` | `false` | **Legacy.** Blanket trust of every peer's forwarded headers. Superseded by `TRUSTED_PROXY_CIDRS` when both are set; rejected entirely under `PROD_MODE=true` without `TRUSTED_PROXY_CIDRS` because the bucket key becomes attacker-spoofable. |

**Per-replica scope:** the rate limiter is in-process. An `N`-replica
deployment admits up to `N × <per-endpoint rate>` per IP; size your
upstream WAF or external limiter accordingly. The optional outbound
`IDP_EXCHANGE_RATE_PER_SEC` bucket has the same per-replica scope —
divide your IdP-side ceiling by replica count when sizing it.

## Resource management

| Variable | Default | Description |
|---|---|---|
| `MCP_PER_SUBJECT_CONCURRENCY` | `16` | Per-subject in-flight cap on the authenticated MCP route. Excess requests get 503 `temporarily_unavailable` + `Retry-After: 1`. Idle subjects (no in-flight work for ≥5 min) are reclaimed by a background pruner. `0` disables. |

## Production posture toggles

`PROD_MODE=true` rejects unsafe combinations at startup. The
relaxation toggles below are offered for dev / legacy-client paths;
flipping any of them in production silently weakens a security
control.

| Variable | Default | Description |
|---|---|---|
| `PROD_MODE` | `true` | Fails startup if any compatibility flag that weakens a security control is set (`PKCE_REQUIRED=false`, `COMPAT_ALLOW_STATELESS=true`, `REDIS_REQUIRED=false`, `RATE_LIMIT_ENABLED=false`, `REDIS_URL` empty, `OIDC_ALLOW_INSECURE_HTTP=true`, a weak `TOKEN_SIGNING_SECRET`, or legacy `TRUST_PROXY_HEADERS=true` without `TRUSTED_PROXY_CIDRS`). Set `false` explicitly only for dev / single-replica work that needs one of the relaxation toggles. |
| `PKCE_REQUIRED` | `true` | Set `false` for legacy clients that omit PKCE (Cursor, MCP Inspector, ChatGPT). Rejected by `PROD_MODE`. Custom-scheme redirects (`REDIRECT_URIS_EXTRA`) require client S256 regardless. |
| `CIMD_ENABLED` | `true` | Accept an `https` URL as `client_id` (Client ID Metadata Documents, MCP Authorization 2026-07-28): `/authorize` fetches the document at that URL for `client_name` and `redirect_uris`, and the AS metadata advertises `client_id_metadata_document_supported`. Set `false` to treat such a `client_id` as unknown without fetching, at `/authorize` and at `/token` (live CIMD sessions end). Not a `PROD_MODE` violation either way. |
| `CIMD_ALLOWED_HOSTS` | (empty) | Comma-separated hosts an `https` URL `client_id` may name (draft-ietf-oauth-client-id-metadata-document-02 §8.9 trust policy). An entry is a hostname (`app.example.com`) or a suffix glob (`*.example.com`). Matching is case-insensitive; a glob matches any host with at least one label before the suffix (`app.example.com`, `a.b.example.com`) and not the apex (`example.com`: list it separately). Entries are ASCII hostnames: give an internationalised name as its A-label (punycode, `xn--...`). Judged after the URL rules and before any fetch, so a refused host costs no network activity: 400 `invalid_client` with `error_code=client_metadata_host_not_allowed`, metric result `host_not_allowed`, denial reason `cimd_host_not_allowed`. Re-checked at `/token` on the code and refresh grants (same error, no fetch), so narrowing the list ends, within one access-token lifetime, the sessions of clients published outside it. Empty = every public host (the special-purpose address guard still applies). Startup fails on an entry with a scheme, a path or a port, a bare `*`, a `*` anywhere but as the leading `*.`, an empty label (`.example.com`), or a non-hostname character; blank items are skipped. Entries are logged in `startup_config.cimd_allowed_hosts`. Not a `PROD_MODE` item. |
| `COMPAT_ALLOW_STATELESS` | `false` | Synthesize a server-side `state` on `/authorize` when the client omits it. Strict mode refuses the request; counter `mcp_auth_access_denied_total{reason="state_missing"}` fires either way. Rejected by `PROD_MODE`. |
| `RENDER_CONSENT_PAGE` | `true` | Render an explicit proxy-side consent page on `/authorize` so the user sees who's asking and where they'll be redirected before the IdP login. Closes the silent-token-issuance path where a malicious DCR client + an active IdP session = tokens issued without any user interaction. Plain HTML, no JavaScript. Set `false` to fall back to the legacy silent-redirect — only when every caller is non-interactive and known-trusted. Without `REDIRECT_URIS_ALLOWLIST`, startup logs `render_consent_page_disabled_without_allowlist`: callback browser binding alone cannot prevent an untrusted client from collecting codes silently. |
| `CSP_FORM_ACTION_EXTRA` | (empty) | **Deprecated, ignored.** `POST /consent` is now answered with a same-origin navigation interstitial (200 + meta refresh) instead of a 302, which terminates Chromium's form-action redirect-chain enforcement at the proxy — the consent page's `form-action` is `'self'`-only and no IdP / client origin needs to be enumerated. Still parsed and validated so existing deployments keep starting; a `csp_form_action_extra_deprecated` startup warning fires when set. Remove it from your deployment. |
| `OIDC_ALLOW_INSECURE_HTTP` | `false` | Dev-only escape hatch for cleartext `http://` OIDC issuers (Docker Compose Keycloak demo). Rejected when `PROD_MODE=true`. |

## Logging and observability

| Variable | Default | Description |
|---|---|---|
| `MCP_LOG_BODY_MAX` | `65536` | Max bytes buffered per request for JSON-RPC method extraction into access logs. `0` disables buffering (no `rpc_method` / `rpc_tool` / `rpc_id` fields). Raise for large batches; lower or zero when tool names must stay out of logs. |
| `ACCESS_LOG_SKIP_RE` | (empty) | **Go [RE2](https://pkg.go.dev/regexp/syntax) regexp** matched against `r.URL.Path` on the **public listener only**. Matching paths suppress the access-log line; handler response, Prometheus counters, and panic recovery are unaffected. Invalid pattern fails startup. RE2 is linear-time — no ReDoS. Typical: `^/healthz$` (liveness probe noise). **Always anchor with `^…$`** unless intentionally substring-matching: `healthz` (no anchors) also matches `/mcp/healthz-tool`. |
| `MCP_TOOL_METRICS` | `false` | Emit per-tool Prometheus counters (`mcp_auth_rpc_calls_total{tool}`, etc.) on JSON-RPC `tools/call` requests. Disabled by default — the `tool` label increases series cardinality and reveals workflow patterns. |
| `MCP_TOOL_METRICS_MAX_CARDINALITY` | `256` | Cap on distinct `tool` label values. Names past the cap collapse into `_overflow`; unparsed names land in `_unknown`. `0` disables the cap (only safe when the upstream enforces a tool allowlist). Only meaningful when `MCP_TOOL_METRICS=true`. |

## Advanced

| Variable | Default | Description |
|---|---|---|
| `MAX_REDIRECT_URIS` | `20` | Maximum number of `redirect_uris` accepted per client registration (`POST /register`) and per Client ID Metadata Document. Integer in `[1, 100]`; values outside that range fail startup. Logged in `startup_config.max_redirect_uris`. `POST /register` also checks that the sealed `client_id` fits `open()`'s 16 KiB cap (20 × 512-byte unescaped URIs + 512-byte `client_name` seal to ~14.4 KiB); higher counts work for shorter URIs, and an oversized registration fails at `/register` with `400 invalid_client_metadata` instead of minting an unopenable `client_id`. CIMD documents also stay subject to the 5 KiB document size cap. |

---

## Observability

Every series the proxy emits, with the alerting playbook for the
ones operators most often want to wire up.

### Token funnel

- `mcp_auth_authorize_initiated_total{path}` — validated `/authorize`
  requests entering the consent (`path="consent"`) or silent-redirect
  (`path="silent"`) fork. Closes the GET-side of the funnel.
- `mcp_auth_consent_decisions_total{decision}` — `approved` /
  `denied` clicks on the proxy-rendered consent page. Distinct from
  `access_denied_total`: a user clicking Deny is a normal interaction.
- `mcp_auth_tokens_issued_total{grant_type}` — access tokens minted,
  by `authorization_code` / `refresh_token`.
- `mcp_auth_clients_registered_total` — RFC 7591 registrations.
- `mcp_auth_cimd_fetch_total{result}` — Client ID Metadata Document
  resolutions (an `https://` `client_id`): `ok`, `url_invalid`,
  `host_not_allowed` (`CIMD_ALLOWED_HOSTS` refused the host, nothing
  fetched), `ssrf_blocked` (the name resolved to a
  special-purpose address; a sustained rate is a probe), `fetch_error`,
  `too_large`, `doc_invalid`, `auth_method_unsupported`. The
  `cimd_resolve_failed` WARN carries `client_id_host` and `reason`.
  A `/authorize` served from the document cache does not count here.
- `mcp_auth_cimd_cache_total{result}` — lookups in the per-replica cache
  of validated documents, judged after `CIMD_ALLOWED_HOSTS`: `hit` (no
  fetch, no validation, nothing in `cimd_fetch_total`), `miss`, `expired`
  (the entry outlived its TTL and was dropped; a fetch follows). TTL from
  the document response: `s-maxage`, `max-age`, else `Expires` minus
  `Date`, less the current age (`Age`, or the time since `Date` if
  larger); clamped to 60 s to 24 h, 5 min when none is
  given; `no-store`, `no-cache`, `private`, an invalid `Expires` or a
  stale response is not cached. Only a validated document is cached: fetch errors and invalid
  documents never are.
- `mcp_auth_cimd_cache_entries` — documents currently cached, at most
  1 000 per replica and 64 per exact hostname (least recently used evicted first).

PromQL recipes:

```promql
# Fraction of /authorize traffic taking the consent fork:
mcp_auth_authorize_initiated_total{path="consent"}
  / sum(mcp_auth_authorize_initiated_total)

# Consent abandonment (started but didn't click approve OR deny):
1 - sum(mcp_auth_consent_decisions_total)
  / mcp_auth_authorize_initiated_total{path="consent"}

# Approve-but-no-token (consent flow that died at the IdP or callback):
sum(mcp_auth_consent_decisions_total{decision="approved"})
  - mcp_auth_tokens_issued_total{grant_type="authorization_code"}
```

### Denials

A denial has two vocabularies: the metric label below (operator-facing,
stable dashboard keys) and the wire `error_code` the user sees and
quotes — the full code → meaning table lives in
[specs.md](../specs.md#oauth2-error-handling). They match by name except
where a bullet says otherwise. These buckets carry no wire `error_code`
at all — nothing on those paths renders a support code:
`invalid_token`, `token_expired`, `audience_mismatch`,
`resource_mismatch`, `token_revoked_iat_cutoff` (all
`middleware/auth.go`), `subject_concurrency_exceeded`
(`internal/subjectlimiter`), and `state_missing`
(`handlers/authorize.go`, which delivers an RFC 6749 §4.1.2.1 redirect
instead of a rendered error). `idp_token_missing` is counted on two
paths: `/token` answers it as a wire `error_code`, and the MCP route
(`middleware/auth.go`) answers the plain 401 `invalid_token` challenge
with no `error_code`.

- `mcp_auth_access_denied_total{reason}` — buckets:
  - `group` / `group_invalid` — user not in `ALLOWED_GROUPS`, or
    group name contained header-smuggling chars. The user-facing
    `error_code` for the first is `group_not_allowed` (the wire
    vocabulary is `<subject>_<state>`); the metric label stays `group`.
  - `email_unverified` — `email_verified=false` from the IdP. The
    user-facing `error_code` for this one is `email_not_verified`
    (wire contract, pinned by the e2e suite) — a user quoting that
    string is in this bucket.
  - `subject_missing` / `subject_concurrency_exceeded`.
  - `invalid_token` — forged / malformed / signature / AAD failures
    (**attack signal**).
  - `token_expired` — benign aging (separate bucket from
    `invalid_token` so the latter is unambiguously the attack channel).
  - `audience_mismatch` / `resource_mismatch`.
  - `token_revoked_iat_cutoff` — `REVOKE_BEFORE` rejection.
  - `idp_token_missing` — forwarding mode only: an access token
    without an IdP token (minted before `UPSTREAM_FORWARD_IDP_TOKEN`
    was switched on) reached the MCP route and got the 401 challenge,
    or a code or refresh token minted before the switch reached
    `/token` and got `invalid_grant` + `error_code=idp_token_missing`.
    Expected right after enabling the mode. A refresh cannot fix it:
    enabling the mode refuses every pre-existing access token and
    refresh token, so every user signs in once.
  - `id_token_verification_failed` — IdP signature or nonce failures at
    `/callback` (a claim-parse failure there is not counted) and, in
    forwarding mode, a refresh id_token at `/token` that fails
    verification, has unparsable claims, or names a different `sub`.
  - `consent_csrf` / `callback_csrf` — `POST /consent` or `/callback`
    refused because the browser is not the one that rendered the consent
    page or approved the flow (**attack signal**). Benign causes: cookies
    blocked, a sign-in that comes back in another browser (IdP magic
    link, app handoff), and for `callback_csrf` a rolling upgrade across
    the version that added the check, until 10 minutes after the last old
    replica stops. A slow
    sign-in is not one: it answers `session_expired`, uncounted here.
  - `replay_store_unavailable` — Redis down (fail-closed).
  - `state_missing` — `/authorize` without state in strict mode.
  - `refresh_family_revoked` / `refresh_concurrent_submit` —
    refresh-rotation outcomes.
  - `client_id_missing` — `/authorize` received a request with no
    `client_id`. (`/token` folds a missing `client_id` into its generic
    `invalid_request` "missing required parameters", unmetered.)
  - `client_id_invalid` — `/authorize` or `/token` could not decode
    the sealed `client_id` (tampered, truncated, or wrong key), or
    received a URL `client_id` while `CIMD_ENABLED=false` (log field
    `kind=cimd_disabled`). Both
    this and `client_typ_mismatch` surface on the wire as
    `error_code=client_id_unknown` — deliberate: distinct codes would
    tell an unauthenticated caller which of the two happened. The
    metric labels stay distinct for the operator.
  - `client_typ_mismatch` — the blob decoded but is not a client
    registration (sealed-type-confusion defense; should not fire
    absent tampering).
  - `client_audience_mismatch` — sealed `client_id` was issued for a
    different proxy deployment (distinct from `audience_mismatch`,
    which is the access-token binding).
  - `client_registration_expired` — sealed `client_id` outlived
    `CLIENT_REGISTRATION_TTL`. Sustained counts = a client that
    never re-runs DCR; see
    [`runbooks/client-registration-expired.md`](./runbooks/client-registration-expired.md).
  - `cimd_<result>`: a URL `client_id` whose Client ID Metadata
    Document did not resolve at `/authorize`; `<result>` is the
    `mcp_auth_cimd_fetch_total` label (`url_invalid`, `host_not_allowed`,
    `ssrf_blocked`, `fetch_error`, `too_large`, `doc_invalid`,
    `auth_method_unsupported`). On the wire `error_code` is
    `client_metadata_unavailable` (`fetch_error`, `ssrf_blocked`,
    `too_large`: check the client's metadata host; the
    `cimd_resolve_failed` WARN names it), `client_metadata_invalid`
    (`url_invalid`, `doc_invalid`, `auth_method_unsupported`: the
    client's publisher must fix the document) or
    `client_metadata_host_not_allowed` (`host_not_allowed`: the host is
    outside `CIMD_ALLOWED_HOSTS`; widen the list or leave it refused).
    `cimd_host_not_allowed` also counts `/token` grants of a CIMD session
    whose host the list no longer admits (`client_metadata_host_not_allowed`).
  - `redirect_uri_missing` / `redirect_uri_mismatch` — `/authorize`
    `redirect_uri` absent or not among the registered URIs (client
    misconfiguration, not an attack signal).
  - `redirect_uri_not_allowlisted` — a registered `redirect_uri` the
    operator's lists no longer admit: at `/authorize`, a custom-scheme URI
    whose `REDIRECT_URIS_EXTRA` entry was removed or an `http(s)` URI not
    in `REDIRECT_URIS_ALLOWLIST`; at `/token`, a code or refresh grant whose
    session URI either list no longer admits. Logged as
    `access_denied_redirect_uri_not_allowlisted` (`internal_id`, `error`,
    `redirect_uri` without its query, plus `scheme` at `/authorize` or
    `grant_type` at `/token`).
- `mcp_auth_page_render_failed_total{page}` — template failures or
  refused navigation targets, by page (`error` / `consent` /
  `interstitial`). The error page falls back to the JSON body; the
  consent page falls back to the client's `redirect_uri` envelope; the
  interstitial answers a proxy-side 500 `server_error`; a refused
  interstitial target is logged as `nav_interstitial_refused` (`reason`,
  plus `scheme` when the target parses). Zero in a healthy deploy.
- `mcp_auth_groups_claim_truncated_total` — access tokens minted with a
  truncated `groups` claim (`GROUPS_CLAIM_MAX_BYTES`, see Limits). Authorization-visible: the
  claim is forwarded upstream as `X-User-Groups`, so a truncated user
  can pass `ALLOWED_GROUPS` here and still be refused by the MCP
  server. The `groups_claim_truncated` WARN names the subject.
- `mcp_auth_replay_detected_total{kind}` — `code` / `refresh` /
  `consent` / `callback_state` replays caught by the Redis-backed
  store. The `consent` kind answers with a re-rendered consent page
  (200), so it also counts benign double-submits / back-button
  re-POSTs — not a pure attack signal.
- `mcp_auth_groups_claim_shape_mismatch_total` — id_token `groups`
  claim failed to decode as `[]string`. **No denial occurs** — user
  is admitted with empty groups; the counter surfaces an IdP schema
  regression before it cascades into a `group` denial spike.

### Throttling

- `mcp_auth_rate_limited_total{endpoint}` — httprate 429s by
  endpoint (`register` / `authorize` / `consent` / `callback` /
  `token` / `mcp` / `discovery`).
- `mcp_auth_idp_exchange_throttled_total` — outbound proxy → IdP
  token-endpoint exchanges denied by the rate-limit bucket
  (`IDP_EXCHANGE_RATE_PER_SEC`). A spike under steady inbound
  traffic usually means a distributed flood is slipping past the
  per-IP limiter, or the IdP is slow enough that the bucket fills
  faster than it drains. Counts `/callback` and, in forwarding mode,
  `/token`. A throttled `/token` call also increments
  `mcp_auth_idp_refresh_total{result="throttled"}`.

### Upstream IdP token forwarding

Only incremented with `UPSTREAM_FORWARD_IDP_TOKEN=true`. Without it
`mcp_auth_upstream_idp_token_forwarded_total` is still exported, at 0.

- `mcp_auth_idp_refresh_total{result}` — IdP `refresh_token` grants
  made at `/token` (once per code redemption, once per refresh):
  `ok`; `rejected` (the IdP refused the grant, the client signs in
  again — a burst after a password-reset wave or a Conditional Access
  change is expected); `unavailable` (a transport error, a timeout, any 5xx or 429, the IdP
  error codes `temporarily_unavailable` or `server_error` on a 4xx, the
  proxy's own client credentials refused, a 4xx without an `error`
  member, any 3xx, or a 2xx that is not a JSON object, such as a
  maintenance page or a WAF block, or more than 64 refresh calls in
  flight. The client
  keeps its token and retries after `Retry-After`: jittered 2-4 s; an
  IdP `Retry-After` in seconds above 4 on a 5xx, a 429 or a transient
  code replaces it, capped at 120 s; otherwise 60 s on a 3xx, and when a
  4xx other than 429 refused the proxy's client credentials or carried
  no `error` member. Also counts
  a client that hangs up during the IdP call); `failed` (a
  JSON error with an unknown code, a
  JSON 2xx without a usable Bearer token, a 2xx body that broke off, or
  an `expires_in` of zero or less. The client signs in again; any count
  here is worth a look); `throttled` (the `IDP_EXCHANGE_*` bucket was
  empty, no IdP call made; `mcp_auth_idp_exchange_throttled_total`
  increments too). Sustained
  `unavailable` means clients cannot renew once their access token
  expires: see `docs/runbooks/idp-outage.md`.
- `mcp_auth_upstream_idp_token_forwarded_total` — MCP requests proxied
  with the user's IdP access token as the upstream `Authorization:
  Bearer` (once per request; redirect hops are not counted again). It
  should track the MCP request rate; a gap means requests reached the
  proxy handler without a token, which the auth middleware is meant to
  prevent.

### Crypto bookkeeping

- `mcp_auth_token_seals_total{purpose}` — successful AES-GCM seal
  operations, by purpose (`client` / `session` / `code` / `access` /
  `refresh`). Aggregate across replicas to track cumulative seals
  per signing key.

  Alert before nonce-collision matters:

  ```promql
  sum(increase(mcp_auth_token_seals_total[7d])) > 2**28
  ```

  At `2^28` seals/key, rotate `TOKEN_SIGNING_SECRET` via
  `TOKEN_SIGNING_SECRETS_PREVIOUS` (see
  [`runbooks/key-rotation.md`](./runbooks/key-rotation.md)). The
  AES-GCM 96-bit nonce is random, so the practical wall is the
  birthday bound at `2^32`.

### MCP RPC traffic (opt-in)

When `MCP_TOOL_METRICS=true`, additional counters fire only on
JSON-RPC `tools/call` requests — protocol-level methods
(`initialize`, `notifications/*`, `tools/list`, `prompts/*`) do not
contribute, so an alert on `_unknown` flags malformed `tools/call`
payloads, not background chatter.

- `mcp_auth_rpc_calls_total{tool}`
- `mcp_auth_rpc_calls_failed_total{tool}` — status ≥ 400.
- `mcp_auth_rpc_request_bytes_total{tool}` /
  `mcp_auth_rpc_response_bytes_total{tool}` — single-call only;
  per-call attribution is honest only outside batches.
- `mcp_auth_rpc_batches_total`,
  `mcp_auth_rpc_batches_failed_total`,
  `mcp_auth_rpc_batch_bytes_total{direction}` — batch-shape
  counters, disjoint from the per-tool family above so the `tool`
  label stays clean.

JSON-RPC batches fan out into one `rpc_calls_total` increment per
`tools/call` entry, each carrying its own tool label. Cap distinct
labels via `MCP_TOOL_METRICS_MAX_CARDINALITY` (default 256).

### Health probes

- `GET /healthz` (public listener) — liveness; 200 while the process
  is up.
- `GET /readyz` (metrics port only) — readiness. Reflects Redis
  reachability when `REDIS_URL` is set, cached ~1s to resist
  probe-flood amplification.
