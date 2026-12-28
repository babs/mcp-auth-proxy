package config

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/token"
)

type Config struct {
	OIDCIssuerURL    string
	OIDCClientID     string
	OIDCClientSecret string
	ProxyBaseURL     string
	UpstreamMCPURL   string
	// UpstreamMCPMountPath is the path component extracted from
	// UPSTREAM_MCP_URL. It is always non-empty (the validator rejects
	// origin-only URLs) and is used as both the public mount on this
	// proxy and — verbatim — as the path forwarded upstream.
	UpstreamMCPMountPath string
	// ResourceName is an optional human-readable name for this
	// protected resource. When non-empty it's advertised under
	// "resource_name" in the RFC 9728 PRM (§2 — OPTIONAL field).
	// Clients use it for UI display (e.g. consent prompts that list
	// the resource by name). env: MCP_RESOURCE_NAME.
	ResourceName       string
	ListenAddr         string
	MetricsAddr        string
	TokenSigningSecret []byte
	// TokenSigningSecretsPrevious carries zero or more retired signing
	// secrets that must still open existing (not-yet-expired) sealed
	// payloads during a rolling key rotation. New payloads are always
	// sealed with TokenSigningSecret (the primary); Open tries primary
	// first, then each previous secret in order. See
	// docs/runbooks/key-rotation.md for the rollout procedure. env:
	// TOKEN_SIGNING_SECRETS_PREVIOUS (whitespace-separated list).
	TokenSigningSecretsPrevious [][]byte
	LogLevel                    string
	GroupsClaim                 string        // flat claim name in id_token (default "groups")
	AllowedGroups               []string      // empty = allow all authenticated users
	RevokeBefore                time.Time     // tokens issued before this time are rejected (zero = disabled)
	PKCERequired                bool          // require PKCE on /authorize (default true, set false for Cursor/MCP Inspector)
	CIMDEnabled                 bool          // accept https URL client_ids (Client ID Metadata Documents; default true, false = unknown client, no fetch)
	ShutdownTimeout             time.Duration // graceful shutdown deadline; raise to drain long-lived SSE streams
	RedisURL                    string        // optional; when set, enables single-use authorization codes (replay protection)
	RedisKeyPrefix              string        // prefix applied to every Redis key (for shared-Redis deployments); default "mcp-auth-proxy:"
	RateLimitEnabled            bool          // enable per-IP rate limiting on pre-auth endpoints (default true)
	// RedisRequired fails startup when REDIS_URL is unset. Default true —
	// stateless codes/refresh tokens are replayable within TTL (C3/C4); the
	// safe default is Redis-enforced single-use. Set REDIS_REQUIRED=false
	// only for dev / single-replica deployments that accept the trade-off.
	RedisRequired bool
	// RefreshRaceGrace is the window inside which a refresh-rotation
	// claim collision is treated as a benign concurrent submit
	// (parallel-tab refresh, slow-network double-submit) and surfaces
	// as 429 `refresh_concurrent_submit` without revoking the family.
	// Outside the window the strict "every collision revokes" behavior
	// applies. Default 2s; clamped to [0, 10s] at Load. Set to 0 to
	// keep the strict pre-grace behavior. env: REFRESH_RACE_GRACE_SEC.
	RefreshRaceGrace time.Duration
	// IdPExchangeRatePerSec caps the proxy → IdP token-endpoint
	// fan-out at /callback. Defense in depth: a flood of /callback
	// hits that slips past the per-IP limiter (distributed sources,
	// permissive XFF trust matrix) is bounded by this token-bucket
	// before reaching the IdP. 0 disables (no outbound throttling).
	// env: IDP_EXCHANGE_RATE_PER_SEC.
	IdPExchangeRatePerSec float64
	// IdPExchangeBurst is the burst size for the IdP-exchange limiter
	// when IdPExchangeRatePerSec > 0. env: IDP_EXCHANGE_BURST.
	IdPExchangeBurst int
	// ClientRegistrationTTL is the lifetime of a sealed client_id
	// minted by POST /register. Defaults to 168h, the default
	// REFRESH_TOKEN_TTL, so the envelope covers a full refresh-token
	// cycle — a shorter value would silently kill long-running MCP
	// clients (which treat DCR as one-shot at startup) the moment
	// their access token first expired. env: CLIENT_REGISTRATION_TTL
	// (Go duration: 168h, 168h0m0s, etc.; "d" suffix not supported by
	// time.ParseDuration).
	ClientRegistrationTTL time.Duration
	// RefreshTokenTTL is the sliding refresh-token lifetime: every
	// rotation re-arms it. Default DefaultRefreshTokenTTL, bounded to
	// [1h, MaxRefreshTokenTTL]. env: REFRESH_TOKEN_TTL.
	RefreshTokenTTL time.Duration
	// RefreshFamilyMaxAge caps a refresh lineage's total age, counted
	// from its first issuance; 0 disables. Never below RefreshTokenTTL.
	// env: REFRESH_FAMILY_MAX_AGE.
	RefreshFamilyMaxAge time.Duration
	// refreshTTLExplicit keeps existing configurations silent: the
	// RefreshTTLWarnings cross-check runs only when the operator set
	// REFRESH_TOKEN_TTL.
	refreshTTLExplicit bool
	// CompatAllowStateless keeps the legacy Cursor/MCP Inspector behavior of
	// accepting /authorize requests without a client-supplied state. Default
	// false — strict mode refuses stateless requests so the client cannot
	// silently lose its CSRF protection. Set COMPAT_ALLOW_STATELESS=true to
	// opt into the compat mode (emits mcp_auth_access_denied_total{reason=
	// "state_missing"} as a denial counter either way for visibility).
	CompatAllowStateless bool
	// RenderConsentPage gates the proxy-rendered consent screen on
	// /authorize. Default true: /authorize stops after parameter
	// validation and renders an HTML page that requires an explicit
	// user click before the upstream IdP redirect — closes the
	// silent-issuance phishing path where a malicious DCR client +
	// an active IdP session = a token issued without the user ever
	// seeing the proxy. Set RENDER_CONSENT_PAGE=false to fall back
	// to the legacy silent-redirect path; only do that when every
	// caller is non-interactive and known-trusted. Startup logs a
	// warning when REDIRECT_URIS_ALLOWLIST is empty.
	// env: RENDER_CONSENT_PAGE.
	RenderConsentPage bool
	// MCPLogBodyMax is the max bytes buffered per request for JSON-RPC method
	// extraction into access logs. 0 disables buffering entirely (no method
	// logging). Default 65536 (64 KiB).
	MCPLogBodyMax int64 // env: MCP_LOG_BODY_MAX
	// GroupsClaimMaxBytes bounds the groups claim sealed into an access
	// token. Tunable because the budget is bytes, so how many groups
	// survive depends on the directory's naming scheme (per-shape counts
	// in the Limits table of docs/configuration.md — not repeated here,
	// since a measured figure copied twice drifts the moment the budget
	// moves). Above ~40 KB the sealed token alone exceeds the 64 KB
	// header block and every request 431s before any middleware runs.
	// env: GROUPS_CLAIM_MAX_BYTES.
	GroupsClaimMaxBytes int
	// AccessLogSkipRE, when non-nil, suppresses access-log lines whose
	// request path matches. Typical use: quiet liveness-probe noise with
	// "^/healthz$" (probes on every replica, every periodSeconds, bury
	// real requests otherwise). Metrics, rate-limit counters, and the
	// handler response are unaffected — only the zap "request" log line
	// is skipped. Go regexp is RE2 → linear-time, no ReDoS. Invalid
	// pattern fails startup. Default nil (log everything).
	// env: ACCESS_LOG_SKIP_RE.
	AccessLogSkipRE *regexp.Regexp
	// ToolMetricsEnabled gates per-tool Prometheus counters
	// (mcp_auth_rpc_calls_total{tool}, …). Off by default — the
	// `tool` label increases series cardinality and may reveal
	// which workflows tenants invoke. Enable when the visibility
	// is worth the cardinality + privacy trade. env: MCP_TOOL_METRICS.
	ToolMetricsEnabled bool
	// ToolMetricsMaxCardinality caps the number of distinct tool
	// labels the proxy will mint. Names past the cap collapse into
	// the `_overflow` bucket so a malicious client that probes
	// thousands of fictional tool names cannot blow up Prometheus
	// memory. Default 256 — comfortably above any real upstream's
	// tool count, low enough to detect runaways. env:
	// MCP_TOOL_METRICS_MAX_CARDINALITY.
	ToolMetricsMaxCardinality int
	// TrustProxyHeaders is the legacy "trust every peer's XFF" switch.
	// Kept for backward compatibility; prefer TrustedProxyCIDRs in new
	// deployments. When true AND TrustedProxyCIDRs is empty, every
	// inbound request is treated as if it came from a trusted proxy —
	// which is correct only if the pod literally cannot be reached
	// except through one. env: TRUST_PROXY_HEADERS.
	TrustProxyHeaders bool
	// TrustedProxyCIDRs scopes the XFF/X-Real-IP/True-Client-IP trust
	// to peers whose immediate RemoteAddr falls inside one of the
	// listed networks. Typical value for a k8s deployment:
	// "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16" (RFC1918) or the
	// specific pod-CIDR of the ingress controller. When this is set
	// it takes precedence over TRUST_PROXY_HEADERS. env:
	// TRUSTED_PROXY_CIDRS (comma-separated list of CIDRs).
	TrustedProxyCIDRs []*net.IPNet
	// TrustedProxyHeader names the forwarding header the rate-limit
	// keying walks right-to-left when the immediate peer is inside
	// TrustedProxyCIDRs. Default "X-Forwarded-For" — that is the
	// only header most ingresses actually OVERWRITE rather than
	// pass through verbatim. Operators whose ingress is known to
	// emit a single trusted hop in `X-Real-IP` or `True-Client-IP`
	// can pin those instead. The legacy
	// `httprate.KeyByRealIP`-style behaviour (read True-Client-IP,
	// X-Real-IP, leftmost-XFF in that order, no validation) is
	// gone — it bucketed per attacker-spoofed value because none
	// of those headers are gated on the peer being trusted. env:
	// TRUSTED_PROXY_HEADER.
	TrustedProxyHeader string
	// PerSubjectConcurrency caps the number of in-flight requests per
	// authenticated subject on the MCP route group. Default 16. A single
	// runaway or compromised client identity cannot saturate the proxy's
	// goroutine / upstream pool at the expense of others. env:
	// MCP_PER_SUBJECT_CONCURRENCY (0 disables the limit).
	PerSubjectConcurrency int64
	// ProdMode, when true, fails startup if any compatibility flag
	// that weakens a security control is set (PKCE_REQUIRED=false,
	// COMPAT_ALLOW_STATELESS=true, REDIS_REQUIRED=false, REDIS_URL
	// empty, or legacy TRUST_PROXY_HEADERS=true without
	// TRUSTED_PROXY_CIDRS).
	//
	// Default true — the strict OAuth 2.1 / MCP posture that the
	// published metadata already advertises, so operators cannot
	// silently ship a laxer runtime than what clients expect. Set
	// PROD_MODE=false explicitly for dev / single-replica work that
	// needs one of the compatibility toggles.
	// env: PROD_MODE.
	ProdMode bool
	// UpstreamAuthorization, when non-empty, is set verbatim as the
	// Authorization header on every request forwarded to the upstream
	// MCP backend. Full header value including the scheme, e.g.
	// "Bearer s3cr3t" or "Basic dXNlcjpwYXNz". Empty = no header
	// (upstream sees the proxy-injected X-User-* headers only).
	// env: UPSTREAM_AUTHORIZATION_HEADER. Treat as a secret in
	// deployment (mount from a Secret, not a ConfigMap).
	UpstreamAuthorization string
	// UpstreamForwardIdPToken switches on upstream IdP token forwarding:
	// the proxy keeps the IdP refresh token sealed inside its own tokens
	// and sends the user's IdP access token upstream as
	// `Authorization: Bearer` on every MCP request, renewing it at the
	// IdP on every refresh grant. Mutually exclusive with
	// UpstreamAuthorization — both own the upstream Authorization header.
	// env: UPSTREAM_FORWARD_IDP_TOKEN (default false).
	UpstreamForwardIdPToken bool
	// OIDCExtraScopes are appended to baseOIDCScopes on the IdP
	// authorize request and, in forwarding mode, on every IdP refresh
	// request. Operator-only: clients still cannot request scopes, and
	// scopes_supported stays omitted. Duplicates of the base scopes are
	// dropped. env: OIDC_EXTRA_SCOPES (space-separated).
	OIDCExtraScopes []string
	// CSPFormActionExtra is DEPRECATED and ignored. The consent POST
	// is now answered with a same-origin navigation interstitial
	// (handlers.renderNavInterstitial), which ends Chromium's
	// form-action redirect-chain enforcement at the proxy — no IdP or
	// client origin needs to be listed, so form-action is 'self'-only
	// again. The variable is still parsed and validated so existing
	// deployments keep starting; a startup warning flags it for
	// removal. env: CSP_FORM_ACTION_EXTRA, comma-separated.
	CSPFormActionExtra []string
	// RedirectURIsExtra lets /register accept custom-scheme redirect
	// URIs (native MCP clients, RFC 8252 §7.1) beyond the built-in
	// https / loopback-http rules. env: REDIRECT_URIS_EXTRA,
	// comma-separated exact URIs or `<scheme>://*`.
	RedirectURIsExtra RedirectAllowlist
	// RedirectURIsAllowlist, when set, limits the http(s) redirect URIs
	// /register, /authorize and /token accept to the listed ones (loopback
	// entries match any port, RFC 8252 §7.3). Custom schemes stay under
	// RedirectURIsExtra. env: REDIRECT_URIS_ALLOWLIST, comma-separated
	// URIs accepted by ParseWebRedirectAllowlist (exact, or with one * in
	// a non-loopback path).
	RedirectURIsAllowlist WebRedirectAllowlist
	// MaxRedirectURIs caps the number of redirect_uris accepted per client
	// registration (POST /register) and per Client ID Metadata Document
	// (handlers/cimd.go). Default DefaultMaxRedirectURIs (20), bounded to
	// [1, MaxRedirectURIsCap] (100). env: MAX_REDIRECT_URIS.
	MaxRedirectURIs int
	// CIMDAllowedHosts, when set, limits the hosts an https URL client_id
	// may name (Client ID Metadata Documents, draft -02 §8.9). Empty =
	// every public host. env: CIMD_ALLOWED_HOSTS, comma-separated
	// hostnames or `*.example.com` suffix globs.
	CIMDAllowedHosts CIMDHostAllowlist
	// secretWeakWarning is non-empty when TOKEN_SIGNING_SECRET matches
	// an obvious-weakness pattern (all-same byte, or short repeating
	// period). Exposed via
	// SecretWeaknessWarning() so the caller can emit a structured log
	// event at startup without Load() taking a *zap.Logger dependency.
	secretWeakWarning string
}

// DefaultRefreshTokenTTL is the refresh-token lifetime when
// REFRESH_TOKEN_TTL is unset.
const DefaultRefreshTokenTTL = 7 * 24 * time.Hour

// MaxRefreshTokenTTL caps REFRESH_TOKEN_TTL. The refresh-family
// revocation marker lives this long whatever the configured TTL, so it
// outlives every token of a lineage even after the TTL is lowered.
const MaxRefreshTokenTTL = 90 * 24 * time.Hour

// minRefreshTokenTTL is the access-token lifetime: a shorter refresh
// ends every session at its first renewal.
const minRefreshTokenTTL = time.Hour

func Load() (*Config, error) {
	c := &Config{
		ListenAddr: envOrDefault("LISTEN_ADDR", ":8080"),
		// MetricsAddr binds to loopback by default so /metrics and /readyz are
		// not exposed on the public interface of a host. Operators who front
		// the pod with a Prometheus sidecar on another interface must opt in
		// explicitly (e.g. METRICS_ADDR=:9090 or 0.0.0.0:9090).
		MetricsAddr: envOrDefault("METRICS_ADDR", "127.0.0.1:9090"),
		LogLevel:    envOrDefault("LOG_LEVEL", "info"),
		GroupsClaim: envOrDefault("GROUPS_CLAIM", "groups"),
		ProdMode:    strings.ToLower(os.Getenv("PROD_MODE")) != "false",
	}
	allowInsecureOIDCHTTP := strings.ToLower(os.Getenv("OIDC_ALLOW_INSECURE_HTTP")) == "true"

	var missing []string

	// Kept verbatim: go-oidc requires byte-equality with the discovery
	// document's issuer, and Authentik publishes it with a trailing slash.
	c.OIDCIssuerURL = os.Getenv("OIDC_ISSUER_URL")
	if c.OIDCIssuerURL == "" {
		missing = append(missing, "OIDC_ISSUER_URL")
	} else if err := validateOIDCIssuerURL(c.OIDCIssuerURL, allowInsecureOIDCHTTP); err != nil {
		return nil, err
	}

	c.OIDCClientID = os.Getenv("OIDC_CLIENT_ID")
	if c.OIDCClientID == "" {
		missing = append(missing, "OIDC_CLIENT_ID")
	}

	c.OIDCClientSecret = os.Getenv("OIDC_CLIENT_SECRET")
	if c.OIDCClientSecret == "" {
		missing = append(missing, "OIDC_CLIENT_SECRET")
	}

	c.ProxyBaseURL = strings.TrimRight(os.Getenv("PROXY_BASE_URL"), "/")
	if c.ProxyBaseURL == "" {
		missing = append(missing, "PROXY_BASE_URL")
	} else if err := validateProxyBaseURL(c.ProxyBaseURL); err != nil {
		return nil, err
	}

	c.UpstreamMCPURL = os.Getenv("UPSTREAM_MCP_URL")
	if c.UpstreamMCPURL == "" {
		missing = append(missing, "UPSTREAM_MCP_URL")
	} else {
		normalized, mount, err := validateUpstreamMCPURL(c.UpstreamMCPURL)
		if err != nil {
			return nil, err
		}
		c.UpstreamMCPURL = normalized
		c.UpstreamMCPMountPath = mount
	}

	secret := os.Getenv("TOKEN_SIGNING_SECRET")
	switch {
	case secret == "":
		missing = append(missing, "TOKEN_SIGNING_SECRET")
	case len(secret) < 32:
		return nil, fmt.Errorf("TOKEN_SIGNING_SECRET must be at least 32 bytes")
	default:
		c.TokenSigningSecret = []byte(secret)
		// Detect obvious-weakness patterns (all-same byte, or short
		// repeating period). The AES-GCM key derived via SHA-256 is
		// still 256 bits wide, but the secret itself has near-zero
		// effective entropy when it's `aaaa…` or `abcabc…`. Warn
		// unconditionally; the PROD_MODE violations block below
		// promotes it to a hard error when strict mode is on, so dev
		// / single-replica work that knowingly uses a patterned
		// secret keeps working under PROD_MODE=false. Use
		// `manifests/scripts/generate-signing-secret.sh` to produce
		// a known-good 64-char base64 value.
		if reason := weakSecretReason(c.TokenSigningSecret); reason != "" {
			c.secretWeakWarning = "TOKEN_SIGNING_SECRET " + reason
		}
	}

	// G4.1: previous signing secrets for rolling rotation. Whitespace-
	// separated so operators can paste multi-line blocks from a
	// secret manager. Each entry must be ≥32 bytes, same floor as the
	// primary. A mid-rotation deploy carries the NEW secret as
	// TOKEN_SIGNING_SECRET and the OLD one(s) here; after every
	// cached token expires (1h access / REFRESH_TOKEN_TTL refresh, as
	// sealed when minted), the operator redeploys with this var emptied.
	if raw := os.Getenv("TOKEN_SIGNING_SECRETS_PREVIOUS"); raw != "" {
		for _, s := range strings.Fields(raw) {
			if len(s) < 32 {
				return nil, fmt.Errorf("TOKEN_SIGNING_SECRETS_PREVIOUS: each secret must be at least 32 bytes")
			}
			c.TokenSigningSecretsPrevious = append(c.TokenSigningSecretsPrevious, []byte(s))
		}
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required env vars: %s", strings.Join(missing, ", "))
	}

	c.PKCERequired = strings.ToLower(os.Getenv("PKCE_REQUIRED")) != "false"
	c.CIMDEnabled = strings.ToLower(os.Getenv("CIMD_ENABLED")) != "false"

	c.ShutdownTimeout = 120 * time.Second
	if st := os.Getenv("SHUTDOWN_TIMEOUT"); st != "" {
		d, err := time.ParseDuration(st)
		if err != nil {
			return nil, fmt.Errorf("SHUTDOWN_TIMEOUT must be a duration (e.g. 120s, 2m): %w", err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("SHUTDOWN_TIMEOUT must be positive, got %s", d)
		}
		// L2: cap at 15 minutes. A larger value keeps a crashed/stuck pod
		// lingering past the K8s terminationGracePeriodSeconds sweet spot,
		// masking upstream bugs behind an apparently healthy rollout.
		if d > 15*time.Minute {
			return nil, fmt.Errorf("SHUTDOWN_TIMEOUT exceeds 15m cap, got %s", d)
		}
		c.ShutdownTimeout = d
	}

	if rb := os.Getenv("REVOKE_BEFORE"); rb != "" {
		t, err := time.Parse(time.RFC3339, rb)
		if err != nil {
			return nil, fmt.Errorf("REVOKE_BEFORE must be RFC3339 (e.g. 2026-03-28T12:00:00Z): %w", err)
		}
		c.RevokeBefore = t
	}

	// REFRESH_RACE_GRACE_SEC: integer seconds, default 2, clamped to
	// [0, 10]. The 10s ceiling is a security cap — any collision wider
	// than 10s is statistically attacker-shaped (real parallel-tab
	// races complete sub-second; HTTP clients retry at single-digit
	// seconds). 0 disables the grace window (every collision revokes
	// the family — pre-grace behavior).
	c.RefreshRaceGrace = 2 * time.Second
	if raw := os.Getenv("REFRESH_RACE_GRACE_SEC"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return nil, fmt.Errorf("REFRESH_RACE_GRACE_SEC must be an integer: %w", err)
		}
		if n < 0 {
			return nil, fmt.Errorf("REFRESH_RACE_GRACE_SEC must be >= 0; got %d", n)
		}
		if n > 10 {
			return nil, fmt.Errorf("REFRESH_RACE_GRACE_SEC must be <= 10; got %d (wider windows are statistically attacker-shaped)", n)
		}
		c.RefreshRaceGrace = time.Duration(n) * time.Second
	}

	// GROUPS_CLAIM_MAX_BYTES: default 32 KB, clamped to [1 KB, 40 KB].
	// The ceiling is measured, not chosen: the seal expands the claim
	// ~1.39x, so a 40 KB budget already mints a 57 KB Authorization
	// header against a 64 KB block (TestGroupsCeilingFitsHeaderBudget).
	// The floor keeps a typo from truncating every user to nothing.
	c.GroupsClaimMaxBytes = token.DefaultGroupsMaxBytes
	if raw := os.Getenv("GROUPS_CLAIM_MAX_BYTES"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return nil, fmt.Errorf("GROUPS_CLAIM_MAX_BYTES must be an integer: %w", err)
		}
		if n < 1024 {
			return nil, fmt.Errorf("GROUPS_CLAIM_MAX_BYTES must be >= 1024; got %d", n)
		}
		if n > 40960 {
			return nil, fmt.Errorf("GROUPS_CLAIM_MAX_BYTES must be <= 40960; got %d (above that the sealed token no longer fits the 64 KB header block and every request fails with 431 before any middleware runs)", n)
		}
		c.GroupsClaimMaxBytes = n
	}

	// MAX_REDIRECT_URIS: per-client redirect_uris count cap shared by DCR
	// (/register) and CIMD. Default 20, bounded to [1, MaxRedirectURIsCap].
	// /register also enforces token.Manager.FitsOpenCap so a sealed
	// client_id never exceeds open()'s 16 KiB cap.
	c.MaxRedirectURIs = DefaultMaxRedirectURIs
	if raw := os.Getenv("MAX_REDIRECT_URIS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return nil, fmt.Errorf("MAX_REDIRECT_URIS must be an integer: %w", err)
		}
		if n < 1 {
			return nil, fmt.Errorf("MAX_REDIRECT_URIS must be >= 1; got %d", n)
		}
		if n > MaxRedirectURIsCap {
			return nil, fmt.Errorf("MAX_REDIRECT_URIS must be <= %d; got %d", MaxRedirectURIsCap, n)
		}
		c.MaxRedirectURIs = n
	}

	// IDP_EXCHANGE_RATE_PER_SEC + IDP_EXCHANGE_BURST tune the
	// outbound rate-limit bucket on the proxy → IdP /token leg.
	// 0 disables. Default off — operators behind a permissive XFF
	// trust matrix or facing distributed flood patterns opt in
	// explicitly.
	if raw := os.Getenv("IDP_EXCHANGE_RATE_PER_SEC"); raw != "" {
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, fmt.Errorf("IDP_EXCHANGE_RATE_PER_SEC must be a number: %w", err)
		}
		if f < 0 {
			return nil, fmt.Errorf("IDP_EXCHANGE_RATE_PER_SEC must be >= 0; got %v", f)
		}
		c.IdPExchangeRatePerSec = f
	}
	c.IdPExchangeBurst = 50
	if raw := os.Getenv("IDP_EXCHANGE_BURST"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return nil, fmt.Errorf("IDP_EXCHANGE_BURST must be an integer: %w", err)
		}
		if n < 1 {
			return nil, fmt.Errorf("IDP_EXCHANGE_BURST must be >= 1; got %d", n)
		}
		c.IdPExchangeBurst = n
	}

	// CLIENT_REGISTRATION_TTL: how long a sealed client_id stays
	// openable. Default 168h so a client holding a still-valid
	// refresh token under the default REFRESH_TOKEN_TTL can always
	// exchange it.
	// Hard cap at 90d — a longer envelope materially extends the
	// window an exfiltrated client_id (which is unauthenticated
	// metadata) can be reused.
	//
	// Set to 0 to disable expiry entirely (emits client_id_expires_at=0,
	// "never expires" — mirroring RFC 7591 §3.2.1 client_secret_expires_at).
	// Opt-in escape hatch for fleets whose MCP clients never re-run DCR
	// on invalid_client (e.g. Azure APIM connectors) and would otherwise
	// break on every TTL window. Trades away the reuse-window bound — see
	// docs/runbooks/client-registration-expired.md.
	c.ClientRegistrationTTL = 7 * 24 * time.Hour
	if raw := os.Getenv("CLIENT_REGISTRATION_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return nil, fmt.Errorf("CLIENT_REGISTRATION_TTL must be a Go duration (e.g. 168h, 24h, 720h, or 0 to never expire): %w", err)
		}
		if d < 0 {
			return nil, fmt.Errorf("CLIENT_REGISTRATION_TTL must not be negative (use 0 to never expire), got %s", d)
		}
		if d > 90*24*time.Hour {
			return nil, fmt.Errorf("CLIENT_REGISTRATION_TTL exceeds 90d cap, got %s", d)
		}
		c.ClientRegistrationTTL = d
	}

	c.RefreshTokenTTL = DefaultRefreshTokenTTL
	if raw := os.Getenv("REFRESH_TOKEN_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return nil, fmt.Errorf("REFRESH_TOKEN_TTL must be a Go duration (e.g. 168h, 1440h): %w", err)
		}
		if d < minRefreshTokenTTL {
			return nil, fmt.Errorf("REFRESH_TOKEN_TTL must be at least %s (the access-token lifetime), got %s", minRefreshTokenTTL, d)
		}
		if d > MaxRefreshTokenTTL {
			return nil, fmt.Errorf("REFRESH_TOKEN_TTL exceeds %s (90d) cap, got %s", MaxRefreshTokenTTL, d)
		}
		c.RefreshTokenTTL = d
		c.refreshTTLExplicit = true
	}

	if raw := os.Getenv("REFRESH_FAMILY_MAX_AGE"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return nil, fmt.Errorf("REFRESH_FAMILY_MAX_AGE must be a Go duration (e.g. 2160h, or 0 to disable): %w", err)
		}
		if d < 0 {
			return nil, fmt.Errorf("REFRESH_FAMILY_MAX_AGE must not be negative (use 0 to disable), got %s", d)
		}
		// A cap shorter than one token's lifetime silently becomes the real lifetime.
		if d > 0 && d < c.RefreshTokenTTL {
			return nil, fmt.Errorf("REFRESH_FAMILY_MAX_AGE must be 0 or at least REFRESH_TOKEN_TTL (%s), got %s", c.RefreshTokenTTL, d)
		}
		c.RefreshFamilyMaxAge = d
	}

	if ag := os.Getenv("ALLOWED_GROUPS"); ag != "" {
		for _, g := range strings.Split(ag, ",") {
			if g = strings.TrimSpace(g); g != "" {
				c.AllowedGroups = append(c.AllowedGroups, g)
			}
		}
	}

	c.RedisURL = os.Getenv("REDIS_URL")
	// LookupEnv so operators can opt into an empty prefix explicitly
	// (REDIS_KEY_PREFIX="") without tripping the default.
	if v, ok := os.LookupEnv("REDIS_KEY_PREFIX"); ok {
		// L3: redis-cluster hash-tag syntax "{...}" forces all keys into
		// one slot, and CR/LF / non-printable bytes turn the prefix into a
		// RESP-injection or log-injection foothold. ASCII-printable only.
		if err := validateRedisKeyPrefix(v); err != nil {
			return nil, err
		}
		c.RedisKeyPrefix = v
	} else {
		c.RedisKeyPrefix = "mcp-auth-proxy:"
	}
	c.RateLimitEnabled = strings.ToLower(os.Getenv("RATE_LIMIT_ENABLED")) != "false"

	// REDIS_REQUIRED defaults to true. Stateless defaults are too lenient on
	// replay (C3/C4); require a conscious opt-out for dev deployments.
	c.RedisRequired = strings.ToLower(os.Getenv("REDIS_REQUIRED")) != "false"

	// COMPAT_ALLOW_STATELESS defaults to false. H7: a server-synthesized
	// state hides a client-side CSRF bug; strict mode refuses the request.
	c.CompatAllowStateless = strings.ToLower(os.Getenv("COMPAT_ALLOW_STATELESS")) == "true"

	// Default true: only an explicit "false" opts out. Mirrors the
	// PKCE_REQUIRED / REDIS_REQUIRED / RATE_LIMIT_ENABLED shape so
	// every "secure-by-default" toggle behaves the same way.
	c.RenderConsentPage = strings.ToLower(os.Getenv("RENDER_CONSENT_PAGE")) != "false"

	c.ResourceName = os.Getenv("MCP_RESOURCE_NAME")

	c.MCPLogBodyMax = 65536
	if v := os.Getenv("MCP_LOG_BODY_MAX"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("MCP_LOG_BODY_MAX must be a non-negative integer, got %q", v)
		}
		c.MCPLogBodyMax = n
	}

	// TrimSpace so a stray space or trailing newline (common with .env
	// loaders / heredocs) is treated as "unset" instead of compiling
	// into a regex that quietly matches paths containing that whitespace.
	if v := strings.TrimSpace(os.Getenv("ACCESS_LOG_SKIP_RE")); v != "" {
		re, err := regexp.Compile(v)
		if err != nil {
			return nil, fmt.Errorf("ACCESS_LOG_SKIP_RE is not a valid regexp: %w", err)
		}
		c.AccessLogSkipRE = re
	}

	c.ToolMetricsEnabled = strings.ToLower(os.Getenv("MCP_TOOL_METRICS")) == "true"
	c.ToolMetricsMaxCardinality = 256
	if v := os.Getenv("MCP_TOOL_METRICS_MAX_CARDINALITY"); v != "" {
		n, err := strconv.Atoi(v)
		// 0 is a documented sentinel meaning "disable the cap entirely"
		// — only safe when the upstream enforces a tool allowlist.
		// Negative values stay rejected (no semantic).
		if err != nil || n < 0 {
			return nil, fmt.Errorf("MCP_TOOL_METRICS_MAX_CARDINALITY must be a non-negative integer (0 disables the cap), got %q", v)
		}
		c.ToolMetricsMaxCardinality = n
	}

	// TRUST_PROXY_HEADERS defaults to false. Honoring XFF/X-Real-IP behind an
	// untrusted frontend lets any client mint its own rate-limit bucket key.
	c.TrustProxyHeaders = strings.ToLower(os.Getenv("TRUST_PROXY_HEADERS")) == "true"

	// TRUSTED_PROXY_CIDRS: comma-separated CIDR list of peers whose
	// forwarding headers may be trusted. Takes precedence over the
	// legacy TRUST_PROXY_HEADERS bool. Parsing failure is fatal so a
	// typo ("10.0.0.0/80") does not silently disable header-based
	// keying (which would then fall back to the less-discerning
	// default).
	if raw := os.Getenv("TRUSTED_PROXY_CIDRS"); raw != "" {
		for _, s := range strings.Split(raw, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			_, n, err := net.ParseCIDR(s)
			if err != nil {
				return nil, fmt.Errorf("TRUSTED_PROXY_CIDRS contains invalid CIDR %q: %w", s, err)
			}
			c.TrustedProxyCIDRs = append(c.TrustedProxyCIDRs, n)
		}
	}

	// Pin the forwarding header the rate-limit keying walks
	// right-to-left when the immediate peer is in
	// TRUSTED_PROXY_CIDRS. Allowlist three forms operators
	// realistically use; reject everything else so a typo cannot
	// silently fall back to "no header keying".
	if raw := strings.TrimSpace(os.Getenv("TRUSTED_PROXY_HEADER")); raw != "" {
		switch http.CanonicalHeaderKey(raw) {
		case "X-Forwarded-For", "X-Real-Ip", "True-Client-Ip":
			c.TrustedProxyHeader = http.CanonicalHeaderKey(raw)
		default:
			return nil, fmt.Errorf("TRUSTED_PROXY_HEADER must be one of X-Forwarded-For, X-Real-IP, True-Client-IP, got %q", raw)
		}
	}

	c.UpstreamAuthorization = os.Getenv("UPSTREAM_AUTHORIZATION_HEADER")

	c.UpstreamForwardIdPToken = strings.ToLower(os.Getenv("UPSTREAM_FORWARD_IDP_TOKEN")) == "true"
	// Both settings write the upstream Authorization header; letting one
	// silently win would send the upstream a credential the operator did
	// not expect, so the combination is refused outright.
	if c.UpstreamForwardIdPToken && c.UpstreamAuthorization != "" {
		return nil, fmt.Errorf("UPSTREAM_FORWARD_IDP_TOKEN=true and UPSTREAM_AUTHORIZATION_HEADER are mutually exclusive: both set the upstream Authorization header")
	}

	// Without a replay store nothing is single-use: a stolen refresh
	// token would mint a forwardable IdP token on every replay. Outside
	// PROD_MODE main falls back to an in-memory store instead.
	if c.UpstreamForwardIdPToken && c.RedisURL == "" && c.ProdMode {
		return nil, fmt.Errorf("UPSTREAM_FORWARD_IDP_TOKEN=true requires REDIS_URL under PROD_MODE: forwarding needs a shared replay store for single-use codes and refresh-token reuse detection")
	}
	// Claim keys per lineage grow with the TTL; the in-memory store's
	// entry cap would then fail closed for every client.
	if c.UpstreamForwardIdPToken && c.RedisURL == "" && c.RefreshTokenTTL > DefaultRefreshTokenTTL {
		return nil, fmt.Errorf("REFRESH_TOKEN_TTL above %s requires REDIS_URL when UPSTREAM_FORWARD_IDP_TOKEN=true: the in-memory replay store is bounded, got %s", DefaultRefreshTokenTTL, c.RefreshTokenTTL)
	}

	extraScopes, err := parseExtraScopes(os.Getenv("OIDC_EXTRA_SCOPES"))
	if err != nil {
		return nil, err
	}
	c.OIDCExtraScopes = extraScopes

	if raw := os.Getenv("CSP_FORM_ACTION_EXTRA"); raw != "" {
		for _, o := range strings.Split(raw, ",") {
			o = strings.TrimSpace(o)
			if o == "" {
				continue
			}
			canon, err := CanonicalCSPHostSource(o)
			if err != nil {
				return nil, fmt.Errorf("CSP_FORM_ACTION_EXTRA: %w", err)
			}
			c.CSPFormActionExtra = append(c.CSPFormActionExtra, canon)
		}
	}

	c.RedirectURIsExtra, err = ParseRedirectAllowlist(os.Getenv("REDIRECT_URIS_EXTRA"))
	if err != nil {
		return nil, fmt.Errorf("REDIRECT_URIS_EXTRA: %w", err)
	}
	c.RedirectURIsAllowlist, err = ParseWebRedirectAllowlist(os.Getenv("REDIRECT_URIS_ALLOWLIST"))
	if err != nil {
		return nil, fmt.Errorf("REDIRECT_URIS_ALLOWLIST: %w", err)
	}
	c.CIMDAllowedHosts, err = ParseCIMDHostAllowlist(os.Getenv("CIMD_ALLOWED_HOSTS"))
	if err != nil {
		return nil, err
	}

	c.PerSubjectConcurrency = 16
	if v := os.Getenv("MCP_PER_SUBJECT_CONCURRENCY"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("MCP_PER_SUBJECT_CONCURRENCY must be a non-negative integer, got %q", v)
		}
		c.PerSubjectConcurrency = n
	}

	// PROD_MODE fails closed on every compatibility flag that relaxes
	// a security control. None of these flags are exploitable when
	// used intentionally (dev, legacy clients, stateless dev
	// replicas), but leaving them set in a production pod is usually
	// a paste-error from a dev config. Failing startup turns a quiet
	// misconfiguration into a loud crash — the whole point of a
	// hardened-mode gate.
	if c.ProdMode {
		var violations []string
		if !c.PKCERequired {
			violations = append(violations, "PKCE_REQUIRED=false (PKCE downgrade risk)")
		}
		if c.CompatAllowStateless {
			violations = append(violations, "COMPAT_ALLOW_STATELESS=true (hides client-side CSRF bugs)")
		}
		if !c.RedisRequired {
			violations = append(violations, "REDIS_REQUIRED=false (authorization codes + refresh tokens become replayable within TTL)")
		}
		// The per-IP buckets are the only bound on the unauthenticated
		// pre-auth surface, and the browser error page makes a typical
		// rejection ~13x the JSON body it replaced.
		if !c.RateLimitEnabled {
			violations = append(violations, "RATE_LIMIT_ENABLED=false (pre-auth endpoints unbounded; the browser error page amplifies a typical rejection ~13x)")
		}
		if c.RedisURL == "" {
			violations = append(violations, "REDIS_URL unset (no replay store → no single-use codes, no refresh-rotation reuse detection)")
		}
		if c.TrustProxyHeaders && len(c.TrustedProxyCIDRs) == 0 {
			violations = append(violations, "TRUST_PROXY_HEADERS=true without TRUSTED_PROXY_CIDRS (forwarded-header spoofing can bypass per-IP limits)")
		}
		if allowInsecureOIDCHTTP {
			violations = append(violations, "OIDC_ALLOW_INSECURE_HTTP=true (cleartext OIDC exposes the client secret)")
		}
		// Promote the obvious-weakness warning to a hard fail under
		// PROD_MODE. A patterned secret (all-same byte, or short
		// repeating period) leaves the AES-GCM key derived from
		// SHA-256 trivially recoverable. Dev / single-replica work
		// that intentionally uses a patterned secret should set
		// PROD_MODE=false.
		if reason := weakSecretReason(c.TokenSigningSecret); reason != "" {
			violations = append(violations, "TOKEN_SIGNING_SECRET "+reason)
		}
		for i, prev := range c.TokenSigningSecretsPrevious {
			if reason := weakSecretReason(prev); reason != "" {
				violations = append(violations, fmt.Sprintf("TOKEN_SIGNING_SECRETS_PREVIOUS[%d] %s", i, reason))
			}
		}
		if len(violations) > 0 {
			return nil, fmt.Errorf("PROD_MODE=true rejects unsafe settings: %s", strings.Join(violations, "; "))
		}
	}

	return c, nil
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// SecretWeaknessWarning returns a non-empty human-readable message when
// TOKEN_SIGNING_SECRET has low byte-entropy, or "" when the secret looks
// sane. Caller logs it at startup (main.go) so Load() stays logger-free.
func (c *Config) SecretWeaknessWarning() string {
	return c.secretWeakWarning
}

// Warning is a startup warning: main logs Reason under the Event name.
type Warning struct {
	Event  string
	Reason string
}

// RefreshTTLWarnings returns the refresh-lifetime settings that a
// non-zero CLIENT_REGISTRATION_TTL undercuts: a DCR session ends at its
// client's registration expiry. A warning, not an error — CIMD clients
// have no registration expiry.
func (c *Config) RefreshTTLWarnings() []Warning {
	var out []Warning
	if c.refreshTTLExplicit && c.ClientRegistrationTTL > 0 && c.ClientRegistrationTTL < c.RefreshTokenTTL {
		out = append(out, Warning{
			Event:  "refresh_token_ttl_exceeds_client_registration_ttl",
			Reason: fmt.Sprintf("REFRESH_TOKEN_TTL=%s exceeds CLIENT_REGISTRATION_TTL=%s: DCR sessions end at the client registration expiry; set CLIENT_REGISTRATION_TTL=0 or at least REFRESH_TOKEN_TTL", c.RefreshTokenTTL, c.ClientRegistrationTTL),
		})
	}
	if c.RefreshFamilyMaxAge > 0 && c.ClientRegistrationTTL > 0 && c.ClientRegistrationTTL < c.RefreshFamilyMaxAge {
		out = append(out, Warning{
			Event:  "refresh_family_max_age_exceeds_client_registration_ttl",
			Reason: fmt.Sprintf("REFRESH_FAMILY_MAX_AGE=%s exceeds CLIENT_REGISTRATION_TTL=%s: DCR sessions end at the client registration expiry first; set CLIENT_REGISTRATION_TTL=0 or at least REFRESH_FAMILY_MAX_AGE", c.RefreshFamilyMaxAge, c.ClientRegistrationTTL),
		})
	}
	return out
}

// baseOIDCScopes are always requested from the IdP: the proxy needs an
// id_token carrying the subject, email and profile claims.
var baseOIDCScopes = []string{"openid", "email", "profile"}

// OIDCScopes returns the scope list sent to the IdP: baseOIDCScopes
// followed by OIDC_EXTRA_SCOPES. A fresh slice on every call, so a
// caller appending to it cannot alias another caller's list.
func (c *Config) OIDCScopes() []string {
	return append(slices.Clone(baseOIDCScopes), c.OIDCExtraScopes...)
}

// ForwardingScopeWarning returns a non-empty message when forwarding is
// on but no extra scope names the upstream API. The IdP then issues an
// access token for its own default audience (a Graph token on Entra),
// which a correctly configured upstream rejects on the audience check:
// every MCP call fails with 401 although sign-in succeeded. A warning,
// not an error — an IdP that stamps the upstream audience through a
// protocol mapper needs no extra scope.
func (c *Config) ForwardingScopeWarning() string {
	if !c.UpstreamForwardIdPToken || len(c.OIDCExtraScopes) > 0 {
		return ""
	}
	return "UPSTREAM_FORWARD_IDP_TOKEN=true with OIDC_EXTRA_SCOPES empty: the IdP access token is issued for the IdP's default audience; add the upstream API scope (and offline_access where the IdP requires it for a refresh token)"
}

// SilentConsentWarning reports when RENDER_CONSENT_PAGE=false is paired
// with an empty REDIRECT_URIS_ALLOWLIST: callback browser binding alone
// cannot stop an unlisted client from collecting codes silently.
func (c *Config) SilentConsentWarning() string {
	if c.RenderConsentPage || len(c.RedirectURIsAllowlist.entries) > 0 {
		return ""
	}
	return "RENDER_CONSENT_PAGE=false without REDIRECT_URIS_ALLOWLIST: callback browser binding alone does not prevent silent authorization to untrusted clients; enable RENDER_CONSENT_PAGE or configure REDIRECT_URIS_ALLOWLIST"
}

// parseExtraScopes splits OIDC_EXTRA_SCOPES on whitespace, drops
// duplicates and base scopes, and rejects anything that is not an
// RFC 6749 §3.3 scope-token — a quote or backslash would otherwise
// reach the IdP authorize URL and fail there with an opaque error.
func parseExtraScopes(raw string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, s := range baseOIDCScopes {
		seen[s] = true
	}
	for _, s := range strings.Fields(raw) {
		for i := range len(s) {
			if c := s[i]; c < 0x21 || c == '"' || c == '\\' || c > 0x7E {
				return nil, fmt.Errorf("OIDC_EXTRA_SCOPES contains invalid scope %q (RFC 6749 §3.3: printable ASCII except space, '\"' and '\\')", s)
			}
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// RedirectAllowlist holds operator-approved custom-scheme redirect
// URIs: exact strings, plus schemes whose every URI is accepted.
type RedirectAllowlist struct {
	entries []string
	exact   map[string]bool
	schemes map[string]bool
}

// Entries returns the validated list as configured, for startup logging.
func (a RedirectAllowlist) Entries() []string {
	return slices.Clone(a.entries)
}

// Errors Check returns; /register maps each to a fixed description.
// Adding one: add a case in handlers.checkCustomRedirect and its test.
var (
	ErrRedirectNotAllowlisted = errors.New("not a URI allowlisted by the operator")
	ErrRedirectNoHostOrPath   = errors.New("must include a host or a path")
	ErrRedirectForbiddenChar  = errors.New(`must not contain unencoded spaces, non-ASCII characters, '"', '<' or '>', or percent-encoded control characters`)
	ErrRedirectQuerySemicolon = errors.New("query must not use ';' separators")
	ErrRedirectQueryEscape    = errors.New("query contains an invalid percent-escape")
	ErrRedirectNonCanonical   = errors.New("must be in canonical form; percent-encode special characters")
)

// Check returns nil when the allowlist accepts the redirect URI raw,
// ErrRedirectNotAllowlisted when no entry covers it, or the shape error
// for a URI under a `<scheme>://*` entry. http(s) never match: they keep
// their own rules.
func (a RedirectAllowlist) Check(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || IsWebScheme(u.Scheme) {
		return ErrRedirectNotAllowlisted
	}
	if !a.schemes[u.Scheme] {
		// Exact entries are canonical, so a byte-equal raw passes every shape check.
		if a.exact[lowerScheme(raw, u)] {
			return nil
		}
		return ErrRedirectNotAllowlisted
	}
	_, err = canonicalCustomRedirect(raw, u)
	return err
}

// MaxRedirectURILength caps a redirect URI at /register and an entry of
// REDIRECT_URIS_EXTRA or REDIRECT_URIS_ALLOWLIST, so a listed entry is
// always registrable.
const MaxRedirectURILength = 512

// DefaultMaxRedirectURIs is the default per-client redirect_uris count
// cap shared by POST /register and Client ID Metadata Documents.
const DefaultMaxRedirectURIs = 20

// MaxRedirectURIsCap is the upper bound for MAX_REDIRECT_URIS. Bounds
// unauthenticated /register validation and log array size; /register
// independently enforces token.Manager.FitsOpenCap (16 KiB).
const MaxRedirectURIsCap = 100

var (
	uriSchemeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)
	// Schemes a browser executes, resolves locally or hands to a
	// privileged handler instead of a native app.
	deniedRedirectSchemes = map[string]bool{
		"javascript": true, "data": true, "file": true, "vbscript": true,
		"blob": true, "about": true, "intent": true, "view-source": true,
		"jar": true, "filesystem": true, "chrome": true, "chrome-extension": true,
		"moz-extension": true, "ms-settings": true, "ws": true, "wss": true,
		"ms-msdt": true, "search-ms": true, "search": true, "ms-officecmd": true,
		"ms-word": true, "ms-excel": true, "ms-powerpoint": true,
		"ms-cxh": true, "ms-cxh-full": true, "ms-appinstaller": true, "its": true,
		"ms-its": true, "mk": true, "hcp": true, "res": true, "shell": true, "smb": true,
		"ms-access": true, "ms-visio": true, "ms-project": true, "ms-publisher": true,
		"ms-spd": true, "ms-infopath": true, "onenote": true,
		"microsoft-edge": true, "ie.http": true, "jnlp": true, "jnlps": true,
		"ms-search": true, "ms-help": true, "ldap": true, "ms-quick-assist": true,
		"ms-browser-extension": true, "x-apple.systempreferences": true,
	}
)

// IsWebScheme reports whether scheme (any case) is http or https.
func IsWebScheme(scheme string) bool {
	return strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")
}

// IsDeniedRedirectScheme reports whether scheme (any case) must never
// be a redirect target.
func IsDeniedRedirectScheme(scheme string) bool {
	return deniedRedirectSchemes[strings.ToLower(scheme)]
}

func checkRedirectScheme(entry, scheme string) error {
	if IsWebScheme(scheme) || IsDeniedRedirectScheme(scheme) {
		return fmt.Errorf("%q: scheme %q is not allowed", entry, scheme)
	}
	return nil
}

// canonicalCustomRedirect returns raw with its scheme lower-cased, or
// an error when raw is not a well-formed custom-scheme redirect URI in
// the exact form /callback re-emits.
func canonicalCustomRedirect(raw string, u *url.URL) (string, error) {
	switch {
	case len(raw) > MaxRedirectURILength:
		return "", fmt.Errorf("exceeds %d bytes", MaxRedirectURILength)
	case u.Opaque != "":
		return "", errors.New("opaque URI (want <scheme>://... or <scheme>:/path)")
	case strings.Contains(raw, "#"):
		return "", errors.New("must not contain a fragment")
	case u.User != nil:
		return "", errors.New("must not contain userinfo")
	case u.Host == "" && u.Path == "":
		return "", ErrRedirectNoHostOrPath
	}
	if hasForbiddenRedirectByte(raw) {
		return "", ErrRedirectForbiddenChar
	}
	if strings.Contains(u.RawQuery, ";") {
		return "", ErrRedirectQuerySemicolon
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return "", ErrRedirectQueryEscape
	}
	norm := lowerScheme(raw, u)
	if u.String() != norm {
		return "", ErrRedirectNonCanonical
	}
	return norm, nil
}

// lowerScheme returns raw with the scheme u.Scheme parsed from it lower-cased.
func lowerScheme(raw string, u *url.URL) string { return u.Scheme + raw[len(u.Scheme):] }

// hasForbiddenRedirectByte reports an unencoded space, non-ASCII byte,
// '"', '<' or '>', or a percent-encoded control byte (%00-%1f, %7f).
// url.Parse already rejects raw control bytes; IRIs must arrive percent-encoded.
func hasForbiddenRedirectByte(raw string) bool {
	for i := range len(raw) {
		switch c := raw[i]; {
		case c == ' ' || c > 0x7e || c == '"' || c == '<' || c == '>':
			return true
		case c == '%' && i+3 <= len(raw):
			if v, err := strconv.ParseUint(raw[i+1:i+3], 16, 8); err == nil && (v < 0x20 || v == 0x7f) {
				return true
			}
		}
	}
	return false
}

// ParseRedirectAllowlist parses REDIRECT_URIS_EXTRA; accepted forms and
// rejections are documented in docs/configuration.md.
func ParseRedirectAllowlist(raw string) (RedirectAllowlist, error) {
	a := RedirectAllowlist{exact: map[string]bool{}, schemes: map[string]bool{}}
	for _, e := range strings.Split(raw, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if scheme, ok := strings.CutSuffix(e, "://*"); ok && !strings.Contains(scheme, "*") {
			s, err := parseSchemeWildcard(e, scheme)
			if err != nil {
				return RedirectAllowlist{}, err
			}
			if !a.schemes[s] {
				a.schemes[s] = true
				a.entries = append(a.entries, s+"://*")
			}
			continue
		}
		x, err := parseExactRedirect(e)
		if err != nil {
			return RedirectAllowlist{}, err
		}
		if !a.exact[x] {
			a.exact[x] = true
			a.entries = append(a.entries, x)
		}
	}
	return a, nil
}

func parseSchemeWildcard(entry, scheme string) (string, error) {
	if !uriSchemeRE.MatchString(scheme) {
		return "", fmt.Errorf("%q: missing or invalid scheme", entry)
	}
	scheme = strings.ToLower(scheme)
	return scheme, checkRedirectScheme(entry, scheme)
}

func parseExactRedirect(e string) (string, error) {
	if strings.Contains(e, "*") {
		return "", fmt.Errorf("%q: wildcards are only supported as <scheme>://*", e)
	}
	u, err := url.Parse(e)
	if err != nil {
		return "", fmt.Errorf("%q: invalid URI: %w", e, err)
	}
	if u.Scheme == "" {
		return "", fmt.Errorf("%q: missing or invalid scheme", e)
	}
	if err := checkRedirectScheme(e, u.Scheme); err != nil {
		return "", err
	}
	norm, err := canonicalCustomRedirect(e, u)
	if err != nil {
		return "", fmt.Errorf("%q: %w", e, err)
	}
	return norm, nil
}

// Errors CheckRedirectShape returns; /register maps each to a fixed
// description. Adding one: add a case in handlers.writeRedirectShapeError
// and its test.
var (
	ErrRedirectTooLong         = errors.New("exceeds maximum length")
	ErrRedirectMalformed       = errors.New("malformed URI")
	ErrRedirectOpaque          = errors.New("must not be opaque")
	ErrRedirectNoHost          = errors.New("must include a host")
	ErrRedirectFragment        = errors.New("must not contain a fragment")
	ErrRedirectUserinfo        = errors.New("must not contain userinfo")
	ErrRedirectHTTPNotLoopback = errors.New("must use HTTPS for non-loopback addresses")
)

// CheckRedirectShape applies the redirect URI rules /register enforces
// before any operator list, and returns the parsed URI. Custom schemes
// get their remaining checks from RedirectAllowlist.Check. Shared with
// the REDIRECT_URIS_ALLOWLIST startup check, so a listed entry is always
// registrable.
//
// OAuth 2.1 §1.5: non-loopback redirect URIs must use HTTPS. Fragments
// are forbidden by OAuth 2.1 §2.3; userinfo amplifies phishing
// (https://attacker:pass@legit.example/cb visually legit).
func CheckRedirectShape(raw string) (*url.URL, error) {
	if len(raw) > MaxRedirectURILength {
		return nil, fmt.Errorf("%w (%d bytes)", ErrRedirectTooLong, MaxRedirectURILength)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRedirectMalformed, err)
	}
	// url.Parse("https:foo") → Opaque="foo"; url.Parse("https:///x") →
	// Host="". Neither is a valid http(s) redirect target per RFC 3986
	// §3, and /callback would emit a broken Location header for them.
	if u.Opaque != "" {
		return nil, ErrRedirectOpaque
	}
	if IsWebScheme(u.Scheme) && u.Host == "" {
		return nil, ErrRedirectNoHost
	}
	// Also trip on a trailing bare "#" (url.Parse leaves Fragment
	// empty for "https://x/cb#" even though the marker is present).
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, ErrRedirectFragment
	}
	if u.User != nil {
		return nil, ErrRedirectUserinfo
	}
	if u.Scheme == "http" && !IsLoopbackHost(u.Hostname()) {
		return nil, ErrRedirectHTTPNotLoopback
	}
	return u, nil
}

// WebRedirectAllowlist holds operator-approved http(s) redirect URIs,
// scheme lower-cased. Empty means no restriction.
type WebRedirectAllowlist struct {
	entries []string
	// loopback holds the loopback entries again, so a loopback request
	// runs the relaxed rule against those only.
	loopback []string
	// globs holds the `*` entries again, cut for matching.
	globs []webRedirectGlob
}

// webRedirectGlob is an entry cut at its `*`.
type webRedirectGlob struct{ prefix, suffix string }

// matches reports whether raw is the entry with its `*` replaced by one or
// more RFC 3986 §2.3 unreserved characters, which cannot leave the segment.
func (g webRedirectGlob) matches(raw string) bool {
	if len(raw) <= len(g.prefix)+len(g.suffix) || !strings.HasPrefix(raw, g.prefix) || !strings.HasSuffix(raw, g.suffix) {
		return false
	}
	mid := raw[len(g.prefix) : len(raw)-len(g.suffix)]
	// Dots alone could complete a dot segment, which resolves to another path.
	if mid == "." || mid == ".." {
		return false
	}
	for i := range len(mid) {
		if !isUnreserved(mid[i]) {
			return false
		}
	}
	return true
}

func isUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// Entries returns the validated entries (scheme lower-cased), for
// startup logging.
func (a WebRedirectAllowlist) Entries() []string {
	return slices.Clone(a.entries)
}

// Allows reports whether the list admits the http(s) redirect URI raw:
// always when the list is empty; otherwise when raw equals an entry
// (scheme case-insensitive), matches a `*` entry or, for a loopback raw
// only, when loopbackMatch(raw, entry) holds — the caller passes the
// loopback rule /authorize applies to registered URIs.
func (a WebRedirectAllowlist) Allows(raw string, loopbackMatch func(requested, entry string) bool) bool {
	if len(a.entries) == 0 {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	raw = lowerScheme(raw, u)
	// `*` entries sit in entries too: a literal `*` must not equal one.
	if !strings.Contains(raw, "*") && slices.Contains(a.entries, raw) {
		return true
	}
	if slices.ContainsFunc(a.globs, func(g webRedirectGlob) bool { return g.matches(raw) }) {
		return true
	}
	return IsLoopbackHost(u.Hostname()) && slices.ContainsFunc(a.loopback, func(e string) bool { return loopbackMatch(raw, e) })
}

// ParseWebRedirectAllowlist parses REDIRECT_URIS_ALLOWLIST:
// comma-separated http(s) URIs, each one /register would accept, exact
// or with one `*` in the path (see webRedirectGlob.matches).
func ParseWebRedirectAllowlist(raw string) (WebRedirectAllowlist, error) {
	var a WebRedirectAllowlist
	for _, e := range strings.Split(raw, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		norm, loopback, err := checkWebRedirectEntry(e)
		if err != nil {
			return WebRedirectAllowlist{}, fmt.Errorf("%q: %w", e, err)
		}
		if slices.Contains(a.entries, norm) {
			continue
		}
		a.entries = append(a.entries, norm)
		if loopback {
			a.loopback = append(a.loopback, norm)
		}
		if prefix, suffix, glob := strings.Cut(norm, "*"); glob {
			a.globs = append(a.globs, webRedirectGlob{prefix, suffix})
		}
	}
	return a, nil
}

// checkWebRedirectEntry returns e with its scheme lower-cased and
// whether it is a loopback entry, or why it cannot be an entry.
func checkWebRedirectEntry(e string) (string, bool, error) {
	glob := strings.Contains(e, "*")
	if glob {
		if strings.Count(e, "*") > 1 {
			return "", false, errors.New("only one * is supported per entry")
		}
		if scheme, rest, ok := strings.Cut(e, "://"); ok {
			if authority, _, _ := strings.Cut(rest, "/"); strings.Contains(scheme+authority, "*") {
				return "", false, errors.New("* is only supported in the path")
			}
		}
	}
	// A `*` entry is judged as a URI it matches; x cannot complete a
	// percent-escape, so a `*` never sits inside one.
	u, err := CheckRedirectShape(strings.Replace(e, "*", "x", 1))
	if err != nil {
		return "", false, err
	}
	loopback := IsLoopbackHost(u.Hostname())
	switch {
	case u.Scheme == "":
		return "", false, errors.New("missing or invalid scheme")
	case !IsWebScheme(u.Scheme):
		return "", false, fmt.Errorf("scheme %q is not http or https; list custom-scheme URIs in REDIRECT_URIS_EXTRA", u.Scheme)
	// A loopback entry matches any port (RFC 8252 §7.3); a port here
	// would read as a restriction that does not exist.
	case loopback && u.Port() != "":
		return "", false, errors.New("loopback entries match any port; drop the port")
	case glob && loopback:
		return "", false, errors.New("* is not supported in a loopback entry")
	// With no query and no fragment, a `*` past the authority is in the path.
	case glob && (u.RawQuery != "" || u.ForceQuery):
		return "", false, errors.New("* is not supported in an entry with a query")
	}
	return lowerScheme(e, u), loopback, nil
}

// IsLoopbackHost reports whether host (a URL hostname, port stripped) is
// a loopback address: the 127/8 range and its IPv4-mapped form
// (::ffff:127.0.0.1), ::1, or the literal localhost with at most one
// trailing dot. net.IP.IsLoopback covers the IP forms; a verbatim list of
// "127.0.0.1" and "::1" would miss the rest of 127/8 and the mapped form.
func IsLoopbackHost(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// CIMDHostAllowlist holds the hosts an https URL client_id may name,
// lower-cased. Empty means every public host.
type CIMDHostAllowlist struct {
	exact []string
	// suffixes holds the `*.example.com` entries as ".example.com".
	suffixes []string
}

// Entries returns the validated entries (lower-cased, globs with their
// `*.` prefix), for startup logging.
func (a CIMDHostAllowlist) Entries() []string {
	out := slices.Clone(a.exact)
	for _, s := range a.suffixes {
		out = append(out, "*"+s)
	}
	return out
}

// Allows reports whether the list admits host (a URL hostname, port
// stripped): always when the list is empty; otherwise on an exact
// entry, or on a glob entry when host has at least one label before the
// suffix.
func (a CIMDHostAllowlist) Allows(host string) bool {
	if len(a.exact) == 0 && len(a.suffixes) == 0 {
		return true
	}
	host = strings.ToLower(host)
	if slices.Contains(a.exact, host) {
		return true
	}
	return slices.ContainsFunc(a.suffixes, func(s string) bool { return strings.HasSuffix(host, s) })
}

// ParseCIMDHostAllowlist parses CIMD_ALLOWED_HOSTS: comma-separated
// hostnames (`app.example.com`) or suffix globs (`*.example.com`),
// case-insensitive; blank items are skipped.
func ParseCIMDHostAllowlist(raw string) (CIMDHostAllowlist, error) {
	var a CIMDHostAllowlist
	for _, e := range strings.Split(raw, ",") {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		name, glob := strings.CutPrefix(e, "*.")
		if err := checkCIMDHostEntry(name); err != nil {
			return CIMDHostAllowlist{}, fmt.Errorf("CIMD_ALLOWED_HOSTS: %q: %w", e, err)
		}
		if glob {
			// Stored with its dot: `*.example.com` must not match the apex
			// `example.com` (the operator lists it) nor `notexample.com`.
			a.suffixes = append(a.suffixes, "."+name)
		} else {
			a.exact = append(a.exact, name)
		}
	}
	return a, nil
}

// checkCIMDHostEntry returns why name (an entry without its `*.`
// prefix) is not a hostname: a URL part, a stray wildcard, or an empty
// or non-hostname label.
func checkCIMDHostEntry(name string) error {
	switch {
	case strings.Contains(name, "://"), strings.Contains(name, "/"):
		return errors.New("a hostname, not a URL")
	case strings.Contains(name, ":"):
		return errors.New("a hostname, without a port")
	case strings.Contains(name, "*"):
		return errors.New("a wildcard is allowed only as a leading `*.`")
	}
	return CheckHostname(name)
}

// CheckHostname returns why name (already lower-cased) is not a DNS
// hostname: labels of 1 to 63 `[a-z0-9-]` characters, no hyphen at either
// end (RFC 1123 §2.1). IDNs are given as their A-label (punycode). Shared
// by CIMD_ALLOWED_HOSTS and the client_id URL so the two cannot disagree.
func CheckHostname(name string) error {
	for label := range strings.SplitSeq(name, ".") {
		switch {
		case label == "":
			return errors.New("empty label")
		case len(label) > 63:
			return errors.New("label longer than 63 characters")
		case label[0] == '-' || label[len(label)-1] == '-':
			return errors.New("label starts or ends with a hyphen")
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("invalid character %q in hostname", c)
			}
		}
	}
	return nil
}

// weakSecretReason returns a non-empty human-readable reason when b
// matches an obvious-weakness pattern, or "" when b looks sane.
// Catches three classes:
//
//  1. All-same byte (period 1).
//  2. Repeating period < len(b) — e.g. `abcabc…`,
//     `0123456789abcdef0123456789abcdef`.
//  3. Tiny alphabet (< 8 distinct bytes). Closes shapes that
//     defeat the period check by having uneven run-lengths
//     (`aaaa…b`, `aaaaabbbbbcccccddddd…`) but obviously cluster
//     around a small symbol set.
//
// Threshold choice for class 3: 8 is the most defensive floor
// that still has zero practical false-positive rate on real
// random output. A 32-char hex secret over a 16-symbol alphabet
// has expected ~14 distinct chars (P(<8 distinct in 64 chars) is
// essentially zero); base64 (64 symbols) and raw bytes (256)
// cluster even higher. 4 was the prior choice and accepted
// shapes like 5-symbol clustered runs; 8 closes that and stays
// well below the random-hex distribution.
func weakSecretReason(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	for period := 1; period*2 <= len(b); period++ {
		repeats := true
		for i := period; i < len(b); i++ {
			if b[i] != b[i%period] {
				repeats = false
				break
			}
		}
		if repeats {
			if period == 1 {
				return fmt.Sprintf("is %d copies of a single byte (effectively zero entropy)", len(b))
			}
			return fmt.Sprintf("repeats with period %d (truly random secrets are non-periodic; use manifests/scripts/generate-signing-secret.sh)", period)
		}
	}
	const minDistinct = 8
	var seen [256]bool
	distinct := 0
	for _, v := range b {
		if !seen[v] {
			seen[v] = true
			distinct++
			if distinct >= minDistinct {
				return ""
			}
		}
	}
	return fmt.Sprintf("uses only %d distinct byte values (use manifests/scripts/generate-signing-secret.sh)", distinct)
}

// validateRedisKeyPrefix enforces ASCII-printable only (no cluster-hash
// tags {}, no CR/LF, no control bytes). See L3 in PLAN notes.
func validateRedisKeyPrefix(p string) error {
	for i := range len(p) {
		b := p[i]
		if b < 0x20 || b > 0x7E || b == '{' || b == '}' {
			return fmt.Errorf("REDIS_KEY_PREFIX contains forbidden byte 0x%02x at offset %d; ASCII-printable only (no { } CR LF control)", b, i)
		}
	}
	return nil
}

// validateOIDCIssuerURL enforces https:// (or http:// to a loopback host
// for dev, mirroring the PROXY_BASE_URL posture). The explicit
// allowInsecureHTTP escape hatch exists for the Docker Compose demo,
// where Keycloak is reached over a single-host bridge network. PROD_MODE
// rejects that escape hatch so production cannot silently ship cleartext
// OIDC. Without this, go-oidc would allow discovery, code exchange, and
// the confidential client secret over HTTP.
func validateOIDCIssuerURL(raw string, allowInsecureHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("OIDC_ISSUER_URL is not a valid URL: %w", err)
	}
	if u.Opaque != "" || u.Host == "" {
		return fmt.Errorf("OIDC_ISSUER_URL must include a host, got %q", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowInsecureHTTP {
			return nil
		}
		host := strings.TrimSuffix(u.Hostname(), ".")
		if IsLoopbackHost(host) {
			return nil
		}
		return fmt.Errorf("OIDC_ISSUER_URL uses http:// but host %q is not loopback; https required (cleartext OIDC exposes the client secret)", host)
	default:
		return fmt.Errorf("OIDC_ISSUER_URL must use https:// (or http:// to a loopback host), got scheme %q", u.Scheme)
	}
}

// cspHostSourceHostPort matches the CSP3 host-source grammar's
// host-part + optional port-part, minus wildcards (we reject those
// upstream). See https://w3c.github.io/webappsec-csp/#grammardef-host-source
//
//	host-part = 1*host-char *( "." 1*host-char ) / IP-literal
//	host-char = ALPHA / DIGIT / "-"
//	IP-literal = "[" ( IPv6 / IPvFuture ) "]"   (from RFC 3986)
//	port-part = ":" 1*DIGIT
//
// Intentionally stricter than RFC 3986 reg-name (which accepts
// sub-delims like ";", ",", "&"): an operator-supplied origin that
// round-trips through url.Parse may still contain CSP-meaningful
// characters that break out of the directive when emitted into the
// header ("https://host.com;foo" terminates form-action and starts
// a bogus directive). Mirroring the CSP grammar verbatim closes
// that header-injection foot-gun, which is operator-foot-gun rather
// than RCE but still warrants fail-loud over fail-silent.
var cspHostSourceHostPort = regexp.MustCompile(
	`^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)(?::[0-9]+)?$`,
)

// CanonicalCSPHostSource validates an operator-supplied CSP host-source
// (scheme://host[:port]) and returns the lower-cased canonical form.
// Returns an error with the offending input quoted on any validation
// failure.
//
// Since the consent interstitial removed form-action origin
// enumeration, the only caller is the deprecated
// CSP_FORM_ACTION_EXTRA parse path: the result is validated but
// discarded (nothing emits it into a header anymore). Kept so a
// malformed value still fails startup loud instead of silently
// changing meaning; delete together with CSP_FORM_ACTION_EXTRA.
//
// Canonicalisation: scheme and host are ASCII-lower-cased per CSP3
// §6.7.2.5 (host-source matching is case-insensitive); operators
// who paste `HTTPS://Foo.example.com` get `https://foo.example.com`
// in the emitted header so a grep returns the form they expect.
//
// Rejection classes (paste-error shapes that should fail startup
// rather than silently weaken the deployment's CSP):
//   - wildcards (`*` anywhere — the directive's role is an explicit
//     allowlist; smuggling wildcards in defeats it under a
//     misleading name)
//   - missing scheme (`host.com` with a `/` in it but no `://`)
//   - any path / query / fragment / userinfo component
//   - host containing any character outside the CSP host-char set
//     (catches "https://host.com;foo", "https://host_name.com", and
//     similar header-injection-shaped paste errors)
func CanonicalCSPHostSource(in string) (string, error) {
	if in == "*" || strings.Contains(in, "*") {
		return "", fmt.Errorf("%q wildcard sources are not supported; supply explicit origins", in)
	}
	if strings.Contains(in, "/") && !strings.Contains(in, "://") {
		return "", fmt.Errorf("%q is not a valid origin (want scheme://host[:port])", in)
	}
	u, err := url.Parse(in)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("%q is not a valid origin (want scheme://host[:port], no path/query/fragment/userinfo)", in)
	}
	if !cspHostSourceHostPort.MatchString(u.Host) {
		return "", fmt.Errorf("%q host component contains characters not allowed in a CSP host-source (must be ALPHA/DIGIT/'-'/'.' or [IPv6])", in)
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

// validateUpstreamMCPURL enforces the shape the reverse-proxy relies
// on: absolute URL with a real authority, http(s) scheme, no
// userinfo/fragment/query, no opaque form, and a non-empty path
// component. The path is the MCP mount on this proxy (public) and
// simultaneously the upstream path — they match verbatim, no rewrite.
// Requiring a path up-front keeps discovery metadata unambiguous and
// turns typo/bogus paths into a 404 at the router instead of opaque
// upstream errors. A path that collides with a control-plane route
// owned by the proxy is rejected so the MCP reverse-proxy cannot
// silently shadow /token, /authorize, etc.
//
// Returns the normalized URL and the mount path. The trailing "/" on
// a multi-segment path is stripped ("/api/" → "/api") so downstream
// comparisons are canonical.
func validateUpstreamMCPURL(raw string) (string, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("UPSTREAM_MCP_URL is not a valid URL: %w", err)
	}
	if u.Opaque != "" || u.Host == "" {
		return "", "", fmt.Errorf("UPSTREAM_MCP_URL must be an absolute URL with a host, got %q", raw)
	}
	switch u.Scheme {
	case "http", "https":
		// both ok — operator picks in-cluster transport
	default:
		return "", "", fmt.Errorf("UPSTREAM_MCP_URL must use http:// or https://, got scheme %q", u.Scheme)
	}
	if u.User != nil {
		return "", "", fmt.Errorf("UPSTREAM_MCP_URL must not contain userinfo")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return "", "", fmt.Errorf("UPSTREAM_MCP_URL must not contain a fragment")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", "", fmt.Errorf("UPSTREAM_MCP_URL must not contain a query string")
	}
	if len(u.Path) > 1 && strings.HasSuffix(u.Path, "/") {
		u.Path = strings.TrimRight(u.Path, "/")
	}
	if u.Path == "" || u.Path == "/" {
		return "", "", fmt.Errorf("UPSTREAM_MCP_URL must include an explicit path (e.g. %q), got origin-only %q", strings.TrimRight(raw, "/")+"/mcp", raw)
	}
	if strings.Contains(u.Path, "//") {
		return "", "", fmt.Errorf("UPSTREAM_MCP_URL path must not contain empty segments, got %q", u.Path)
	}
	// The mount path is treated as opaque: no normalization, no
	// dot-segment resolution, no case folding. Whatever the operator
	// types is what chi mounts and what the upstream sees.
	//
	// Restrict to RFC 3986 unreserved + "/". RFC 3986 also allows
	// pct-encoded and sub-delims (`:`, `*`, `{`, `}`, `!`, `$`, `&`,
	// `'`, `(`, `)`, `,`, `;`, `=`, `@`, `+`) in paths, but several of
	// those have meaning to chi's router (`:` = path param, `*` =
	// catchall, `{` / `}` = regex param) and the rest have no
	// established use in MCP mounts. The conservative allowlist keeps
	// the literal/pattern boundary unambiguous; expand only with a
	// concrete operator need (none today).
	for i := range len(u.Path) {
		c := u.Path[i]
		switch {
		case c >= 'A' && c <= 'Z',
			c >= 'a' && c <= 'z',
			c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~', c == '/':
			continue
		default:
			return "", "", fmt.Errorf("UPSTREAM_MCP_URL path may only contain unreserved characters and '/', got %q", u.Path)
		}
	}
	reserved := []string{"/healthz", "/register", "/authorize", "/consent", "/callback", "/token", "/.well-known"}
	for _, r := range reserved {
		if u.Path == r || strings.HasPrefix(u.Path, r+"/") {
			return "", "", fmt.Errorf("UPSTREAM_MCP_URL path %q collides with reserved route %q", u.Path, r)
		}
	}
	return u.String(), u.Path, nil
}

// validateProxyBaseURL enforces the invariants downstream code relies on:
// https (or http+loopback for dev), no userinfo, no fragment, empty path
// (already trim-slashed by the caller). A violation here would surface as
// a subtle bug in redirect handling or OIDC metadata rather than a clear
// startup failure.
func validateProxyBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("PROXY_BASE_URL is not a valid URL: %w", err)
	}
	// Reject opaque (scheme:path without "//") and hostless URLs. Both
	// pass url.Parse but poison downstream issuer/resource metadata
	// and the WWW-Authenticate resource_metadata link.
	if u.Opaque != "" {
		return fmt.Errorf("PROXY_BASE_URL must be an absolute URL with authority (no opaque form), got %q", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("PROXY_BASE_URL must include a host, got %q", raw)
	}
	switch u.Scheme {
	case "https":
		// ok
	case "http":
		host := strings.TrimSuffix(u.Hostname(), ".")
		if !IsLoopbackHost(host) {
			return fmt.Errorf("PROXY_BASE_URL uses http:// but host %q is not loopback; https required", host)
		}
	default:
		return fmt.Errorf("PROXY_BASE_URL must use https:// (or http:// to a loopback host), got scheme %q", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("PROXY_BASE_URL must not contain userinfo")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return fmt.Errorf("PROXY_BASE_URL must not contain a fragment")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("PROXY_BASE_URL must not contain a query string")
	}
	// TrimRight already stripped one trailing slash; anything left is a path.
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("PROXY_BASE_URL must not contain a path, got %q", u.Path)
	}
	return nil
}
