# Conformance

This document records what the proxy implements, what is intentionally
not implemented, and what is covered by automated tests.

## Implemented profile

The project targets the MCP Authorization 2026-07-28 profile, which
pins OAuth 2.1 draft-13 behavior for the MCP flow. Later OAuth 2.1
drafts are not claimed as the active profile until this document and
the implementation are updated together.

| Spec | Implemented behavior | Evidence |
|---|---|---|
| OAuth 2.1 draft-13 | Authorization code grant, public clients, PKCE-first behavior, refresh token rotation with Redis-backed reuse detection | `handlers/authorize.go`, `handlers/token.go`, `e2e_test.go` |
| RFC 8414 | Authorization server metadata at `/.well-known/oauth-authorization-server` and per-mount compatibility path | `handlers/discovery.go`, `discovery_routes_test.go` |
| RFC 9728 | Protected resource metadata and `WWW-Authenticate` `resource_metadata` challenge | `handlers/resource_metadata.go`, `middleware/auth.go` |
| RFC 7591 | Dynamic client registration with public-client-only `token_endpoint_auth_method=none`; optional operator policy on `http(s)` redirect URIs via `REDIRECT_URIS_ALLOWLIST` (§2 server may reject requested metadata, §3.2.2 `invalid_redirect_uri`) | `handlers/register.go`, `handlers/handlers_test.go`, `handlers/redirect_allowlist_test.go` |
| Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document-02; auth-method negotiation per -03 §§4.1, 5) | An `https://` `client_id` is resolved at `/authorize` from the document at that URL: URL rules (https, a path, no query, fragment, userinfo or dot-segment, a hostname rather than an IP literal), optional operator host allowlist (`CIMD_ALLOWED_HOSTS`, §8.9; judged before any fetch), guarded fetch (resolved address refused when special-purpose, no redirects, 200 and a JSON content type, 5 KiB body, 5 s, 16 in flight), document rules (`client_id` byte-equal to the URL, 1 to `MAX_REDIRECT_URIS` (default 20) `redirect_uris` passing the `/register` checks and operator lists, public exchange only per draft -03 §§4.1, 5, any `token_endpoint_auth_methods_supported` list must include `none` and the singular preference if present, no client secret). A validated document is cached per instance (§5.2, RFC 9111 §4.2: `s-maxage`/`max-age`, else `Expires` minus `Date`, less the current age (`Age` or time since `Date`), clamped to 60 s to 24 h, 5 min default, `no-store`/`no-cache`/`private`/stale not cached, errors and invalid documents never cached, 1 000 entries). `/token` never fetches: the sealed code and refresh pin the URL and the redirect URI, and the operator lists are re-checked on every rotation. The consent page shows the `client_id` host next to the name (§8.5) and warns when the requested `redirect_uri` is loopback (MCP Authorization, Localhost Redirect URI Risks). `client_id_metadata_document_supported: true` in AS metadata; `CIMD_ENABLED=false` opts out | `handlers/cimd.go`, `handlers/cimd_test.go`, `handlers/cimd_auth_methods_test.go`, `handlers/cimd_flow_test.go`, `e2e_test.go` |
| RFC 7636 | S256 PKCE, verifier/challenge length and charset validation | `handlers/authorize.go`, `handlers/token.go` |
| RFC 8252 | Loopback any-port (§7.3); custom-scheme redirects via `REDIRECT_URIS_EXTRA` (§7.1), PKCE mandatory there (§8.1) and with S256 only; see "Custom-scheme redirects" and "Loopback redirect matching" below for the deviations | `handlers/register.go`, `handlers/authorize.go`, `handlers/redirect_extra_test.go` |
| RFC 8707 | `resource` validation on `/authorize` and `/token`; resource binding sealed into issued tokens | `handlers/authorize.go`, `handlers/token.go`, `middleware/auth.go` |
| RFC 9207 | `iss` parameter on every authorization response, success redirects and §4.1.2.1 error redirects alike; `authorization_response_iss_parameter_supported: true` in AS metadata | `handlers/callback.go`, `handlers/discovery.go`, `handlers/handlers_test.go`, `e2e_test.go` |
| OIDC Core | Upstream OIDC discovery, authorization-code exchange, ID token verification, nonce validation, `email_verified` enforcement when present. Every audience the configured IdP puts in an ID token is trusted: §3.1.3.7 rejects additional audiences "not trusted by the Client", so a token that lists the proxy's client among others is accepted, and `azp` is not checked | `main.go`, `handlers/callback.go` |
| Browser-facing error page | Errors on the three browser-terminated routes (`/authorize`, `/consent`, `/callback`, marked by `handlers.BrowserFacing`) render as an HTML page when the caller's `Accept` lists `text/html` (the pre-rendered 429 and 405 pages additionally require `Sec-Fetch-Dest: document` — a real top-level navigation — and answer JSON otherwise, since neither path is covered by a rate limiter and must not amplify on a spoofed `Accept`; browsers predating Fetch Metadata, notably Safari before 16.4 and some embedded webviews, therefore receive JSON on those two paths); same status, same reason text (rendered as a sentence for the page: first letter capitalised and a period appended, with the capitalisation skipped when the first word contains an underscore — i.e. it opens with a protocol identifier like `client_id`), `error` + `error_code` shown for support, plus advice matched to the failure. Gating on the route keeps `/token` and `/register` on `application/json` per RFC 6749 §5.2 / RFC 7591 §3.2.2 whatever the caller asks for, and discovery is machine-only too; `*/*`, `application/json` and header-less callers always get JSON. Scope is the errors the proxy renders itself — an error §4.1.2.1 delivers to a validated `redirect_uri` leaves as a redirect or interstitial, except the invariant-violation fallback when that URI fails to re-parse | `handlers/error_page.go` (negotiation, titles, advice), `handlers/pages.go` (styles, CSPs, shared render path), `handlers/helpers.go` (the sink + the `error_code` vocabulary), `main.go` (`registerOAuthRoutes`), `handlers/error_page_test.go`, `handlers/error_code_contract_test.go`, `main_test.go` |
| Upstream IdP token forwarding (opt-in) | With `UPSTREAM_FORWARD_IDP_TOKEN=true`, the user's IdP access token is sent upstream as `Authorization: Bearer`; the IdP refresh token rides sealed inside the proxy's codes and refresh tokens and is redeemed at every `/token` call (RFC 6749 §6, explicit `scope` from `OIDC_EXTRA_SCOPES`). The proxy strips the MCP client's `Authorization` header before forwarding. The upstream receives a token the IdP issued to the proxy's own client for the scopes in `OIDC_EXTRA_SCOPES`. Whether the MCP security best practices' "token passthrough" anti-pattern is avoided depends on the operator: the token carries the upstream's audience only when `OIDC_EXTRA_SCOPES` names the upstream's scope (or an audience mapper at the IdP adds it), and the proxy does not check `aud`. With forwarding on and `OIDC_EXTRA_SCOPES` empty the token has the IdP's default audience (a Microsoft Graph token on Entra ID), which the upstream could replay there, so set the upstream scope | `handlers/token.go`, `handlers/idp_refresh.go`, `proxy/proxy.go`, `e2e_forwarding_test.go` |
| Proxy-rendered consent | Default behaviour; set `RENDER_CONSENT_PAGE=false` to opt out (startup logs `render_consent_page_disabled_without_allowlist` unless `REDIRECT_URIS_ALLOWLIST` is set) — `/authorize` stops after parameter validation and renders an HTML consent page, which shows the redirect host in lower case, a non-ASCII one in the ASCII form IDNA maps it to, or percent-escaped when IDNA refuses it or leaves nothing (MCP: "clearly display the redirect URI hostname"); `POST /consent` carries the user's Approve / Deny decision back. Closes the silent-issuance phishing path where a malicious DCR client + an active IdP session = tokens issued without user interaction | `handlers/consent.go`, `handlers/consent_test.go`, `keycloak_e2e_test.go` |

## MCP 2026-07-28 delta

Where the proxy stands on the 2026-07-28 requirements that concern an AS
fronting an MCP endpoint, new or carried over.

| Change | Status | Evidence |
|---|---|---|
| `iss` on authorization responses (RFC 9207, §Authorization Response Validation) | Implemented, success and error paths; advertised in AS metadata | `handlers/callback.go`, `handlers/discovery.go` |
| Refresh token rotation for public clients (Security Considerations §Token Theft, unchanged since 2025-06-18) | Implemented, with reuse detection and family revocation | `handlers/token.go`, `replay/` |
| `offline_access` kept out of `scopes_supported` (§Refresh Tokens) | Implemented: `scopes_supported` is omitted on both PRM and AS metadata (RFC 8414 §3.2, RFC 9728 §3.2) | `handlers/resource_metadata.go`, `handlers/discovery.go` |
| `application_type` in DCR requests (Client Registration) | Accepted and ignored: `/register` decodes without rejecting unknown members; the proxy is not an OIDC registration endpoint, so the OIDC default-to-`web` redirect constraint does not apply | `handlers/register.go` |
| Streamable HTTP revision: `Mcp-Method` / `Mcp-Name` request headers, `subscriptions/listen` long-lived response streams, no `Mcp-Session-Id`, no `Last-Event-ID` resumption | Passthrough: `Mcp-*` headers are not in the sanitized header list, responses stream with `FlushInterval: -1`. One exception: an upstream 5xx on a `POST` `server/discover` is answered `400` with a JSON-RPC `-32000` error, so dual-era clients fall back to `initialize`. Matching the `Mcp-*` headers against the body, which the spec requires of servers that process it, is left to the upstream: the proxy parses small JSON bodies for logs, metrics and that fallback only, and takes no access decision from them | `proxy/proxy.go`, `middleware/rpc_peek.go` |
| Dynamic Client Registration (RFC 7591) deprecated in favour of Client ID Metadata Documents | CIMD implemented; `/register` stays for backward compatibility | `handlers/cimd.go`, `handlers/register.go` |
| `scope` in `WWW-Authenticate`, `insufficient_scope` step-up (§Scope Selection Strategy / §Scope Challenge Handling) | Not implemented: no scope model, see Intentional compatibility behavior | `middleware/auth.go` |
| `Origin` validation on the MCP endpoint (Streamable HTTP §Security & Endpoint, unchanged since 2025-06-18) | Not implemented: left to the upstream MCP server, which owns the endpoint semantics | `proxy/proxy.go` |

## Intentional compatibility behavior

| Area | Behavior | Reason |
|---|---|---|
| Root protected-resource metadata | The root PRM advertises `{PROXY_BASE_URL}/` with a trailing slash | Claude.ai compatibility for RFC 8707 resource matching |
| Per-resource metadata | The path-scoped PRM advertises `{PROXY_BASE_URL}<mount>` exactly | Strict RFC 9728 clients can fetch the path-specific document. Only the exact mount URL is discoverable that way: for `<mount>/` or `<mount>/sub` the 401 challenge still names the mount's document, whose `resource` differs from the URL called (§3.3) |
| Per-resource AS metadata path | `/.well-known/oauth-authorization-server<mount>` returns the same AS document as the root path | Some MCP clients probe the per-resource suffix even though RFC 8414 uses the issuer path |
| Scope model | `scopes_supported` is omitted (RFC 8414 §3.2 and RFC 9728 §3.2 forbid empty-array claims) and scopes are not parsed or enforced. A requested `scope` is ignored and the `/token` answer has no `scope` member, which RFC 6749 §3.3 and §5.1 require when the granted scope differs from the requested one | The proxy delegates identity to OIDC and enforces groups, not OAuth scopes. `OIDC_EXTRA_SCOPES` is an operator setting sent to the IdP only; clients still cannot request scopes |
| Callback errors after the IdP step | A missing `sub`, an unverified email, a group refusal (403), or a 500/502/503 proxy, IdP, or replay-store failure at `/callback` answers on the proxy (page or JSON), where RFC 6749 §4.1.2.1 sends `access_denied`, `server_error`, or `temporarily_unavailable` to the redirect URI | The page tells the user what happened and what to do (verify the address, retry, or contact the operator); the client would only see a generic error code. It gets no answer and waits for its own timeout |
| `state` on `/authorize` | Required, although OAuth 2.1 makes it OPTIONAL and lets a client rely on PKCE for CSRF protection (§2.3.3). `COMPAT_ALLOW_STATELESS=true` accepts a request without it (refused by `PROD_MODE`) | A missing `state` usually means the client skipped its own CSRF check |
| `redirect_uri` on `/authorize` | Always required (400 `redirect_uri_missing`), even when the client registered a single URI, where OAuth 2.1 draft-13 §§2.3.2 and 4.1.1 make it optional | Keeps the destination explicit on every authorization request and on the consent page |
| `/token` transient 503 responses | Replay-store outages (`503 server_error`) and IdP throttle/outage errors in forwarding mode (`503 temporarily_unavailable`) return 503 with RFC 6749 §4.1.2.1 error codes, where RFC 6749 §5.2 defines 400/401 on `/token`. When the single-use claim cannot be given back after an IdP error, the answer is `400 invalid_grant` | Signals transient server-side unavailability without `invalid_grant`, so clients do not discard still-valid grants |
| Consent page and `OIDC_EXTRA_SCOPES` | The proxy consent page does not list `OIDC_EXTRA_SCOPES` | They are operator-configured and identical for every client, and the IdP shows its own consent for them |
| `client_name` in a Client ID Metadata Document | Optional: a document without it is accepted and the consent page names the `client_id` host alone. MCP 2026-07-28 lists `client_name` among the fields a client MUST include | draft -02 makes it optional (RFC 7591 metadata); the host is the trust cue (§8.5) and refusing a nameless document would only break such clients |
| Public clients only | Dynamic registration accepts `token_endpoint_auth_method=none`; `/token` rejects a request whose first `Authorization` header has a value (a further one is not read), and rejects `client_assertion`, `client_assertion_type` and `client_secret` form parameters for CIMD clients (ignored for registered ones) | MCP clients are public clients in this deployment model. MCP Authorization, Overview item 1, asks authorization servers for "appropriate security measures for both confidential and public clients"; confidential clients are not supported |
| Compatibility flags | `PKCE_REQUIRED=false`, `COMPAT_ALLOW_STATELESS=true`, `REDIS_REQUIRED=false`, `RATE_LIMIT_ENABLED=false`, `OIDC_ALLOW_INSECURE_HTTP=true`, an unset `REDIS_URL`, a weak `TOKEN_SIGNING_SECRET`, and legacy `TRUST_PROXY_HEADERS` trust exist | Dev and legacy-client support; `PROD_MODE=true` rejects unsafe production combinations |
| Consent page switched off | `RENDER_CONSENT_PAGE=false` sends a valid request to the IdP with no page, where MCP requires user consent for each dynamically registered client (Confused Deputy Problem) and a clear display of the redirect hostname (Localhost Redirect URI Risks). `PROD_MODE` accepts it; without `REDIRECT_URIS_ALLOWLIST`, startup logs `render_consent_page_disabled_without_allowlist` and any registered URI can receive a code. With the list, a loopback entry or `REDIRECT_URIS_EXTRA` still lets a self-registered client obtain one silently | Non-interactive, known-trusted callers. The default is `true` |
| Custom-scheme redirects | `REDIRECT_URIS_EXTRA` admits private-use schemes, where MCP (Communication Security) requires redirect URIs to be `localhost` or HTTPS. A scheme without a period (`myapp://host/cb`) is accepted, where RFC 8252 §8.4 says it SHOULD be rejected | Opt-in, empty by default, for native clients that have no other callback |
| `access_token` outside the `Authorization` header | Never used as a credential, but forwarded: the proxy strips credentials from the headers (`Authorization`, `Proxy-Authorization`, `Cookie`), not from the URL query or a form body, so an `access_token` there reaches the upstream. MCP (Token Handling) forbids transiting other tokens, and OAuth 2.1 §5.1 forbids clients to send one in the query or by two methods at once | Only a client that breaks those rules triggers it. The upstream must not accept such a parameter as a credential |
| Upstream 401 | Passed through with its own `WWW-Authenticate`, internal URLs included. A strict client discards the metadata it points to when its `resource` is not the URL it called (RFC 9728 §3.3); any other may try to sign in there | The upstream must not emit its own OAuth challenge |
| `client_id` on refresh | Required by `/token`, where OAuth 2.1 §§3.2.2 and 4.3.1 make it optional | Checked again at every rotation: for a registered client, the registration and its lifetime; for a metadata-document client, that the feature is on and its host allowed (the document is not fetched); for both, the redirect lists |
| `/token` 413, 429 and 500 responses | A form-encoded body over 1 MiB answers `413 invalid_request` (another content type is not read and gets 400), the per-IP limiter `429 temporarily_unavailable`, a racing refresh `429 invalid_grant` (`refresh_concurrent_submit`), and a token that cannot be sealed `500 server_error` (`400 invalid_grant` in forwarding mode), where RFC 6749 §5.2 defines 400 and 401 | The status tells the client whether to shrink, wait or report |
| Code replay and access tokens | With a replay store, a replayed code is refused and its refresh family revoked; if that write fails, the refusal stands and `refresh_family_revoke_failed` is logged. Without a store (`REDIS_URL` unset outside forwarding mode, refused by `PROD_MODE`), a code can be redeemed again during its 60 s, PKCE still applying. An access token already issued stays valid until it expires or `REVOKE_BEFORE` passes it, where RFC 6749 §4.1.2 says all tokens issued from the code SHOULD be revoked | Access tokens are stateless and live 1 h at most |
| `grant_types` and `response_types` in a Client ID Metadata Document | `grant_types`, when present and not `null`, must list `authorization_code`; `response_types` is not read, and a refresh token is issued even when `refresh_token` is not declared. Draft -03 §6, which intersects both lists with what the server supports, is not claimed | Draft -02 has no such rule |
| Loopback redirect matching | At `/authorize`, two loopback URIs match on more than a different port: a few spelling variants of the scheme, host and path, and a trailing bare `#`, are accepted too (exact rule: `specs.md`, "redirect_uri shape"), where RFC 8252 §8.4 requires an exact match except for the port | Refusing them would break clients that rely on it today |
| Trailing `#` | A `resource` value that ends in a bare `#` is accepted as if it had none, where RFC 8707 §2 forbids a fragment. A non-empty fragment is refused | Refusing it would break clients that send one today |
| Cleartext issuers | `http://` is accepted for `PROXY_BASE_URL` and `OIDC_ISSUER_URL` on a loopback host, `PROD_MODE` included, and `OIDC_ALLOW_INSECURE_HTTP=true` accepts it for any IdP host outside `PROD_MODE`, where MCP (Communication Security), RFC 8414 §2 and OIDC Core §1.2 require HTTPS | Local development and the Docker Compose demo |

## Not implemented

- Client-secret authentication at `/token`.
- OAuth scope authorization or consent by scope.
- Multi-resource authorization beyond the single configured MCP mount.
- Token introspection or revocation endpoints.
- Userinfo proxying.
- OIDC back-channel logout.
- Client authentication other than `none` (`private_key_jwt`,
  `tls_client_auth`, ...) for Client ID Metadata Document clients: a
  document that does not offer `none` is refused
  (`error_code: client_metadata_invalid`); a valid one that also offers
  `none` is used as a public client.
- `logo_uri` display from a Client ID Metadata Document.
- Re-validation of a Client ID Metadata Document during a session: the
  document is re-read at `/authorize` when its cache entry expires
  (lifetime from the response headers, clamped to 60 s to 24 h, 5 min default) or on every
  `/authorize` when not cacheable; a session in progress is never checked
  against a changed document. Operator redirect lists are still re-checked
  on every refresh.
- Scope challenges (`scope` in `WWW-Authenticate`, `insufficient_scope` step-up).

## Automated evidence

The regular test suite covers:

- sealed payload purpose separation,
- audience and resource binding,
- dynamic registration validation,
- PKCE validation,
- authorization-code and refresh-token replay behavior,
- RFC 9207 `iss` on success and error authorization redirects,
- Client ID Metadata Documents: URL rules, SSRF guard on the resolved
  address, document validation, end-to-end flow with exactly one fetch,
- OIDC callback nonce and claim enforcement,
- protected MCP proxy header sanitization,
- Redis replay-store behavior,
- end-to-end mock OIDC flow, including upstream IdP token forwarding
  (refresh at the IdP, forwarded Bearer, no IdP token in any client
  response), with handler tests asserting that no IdP token reaches a
  log line on any `/callback` or `/token` path.

Current CI runs `go vet`, `go test -race`, coverage reporting,
`golangci-lint`, fuzz smoke tests for token parsing, and
`govulncheck`.

## Interoperability status

| IdP | Status | Notes |
|---|---|---|
| Mock OIDC provider | Automated | In-process e2e test exercises the full flow |
| Keycloak | Automated | CI starts the Docker Compose demo stack and runs the tagged real-IdP e2e test |
| Entra ID | Manual | Validated against a real tenant on 2026-04-27 |
