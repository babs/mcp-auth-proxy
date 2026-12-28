package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/config"
	"github.com/babs/mcp-auth-proxy/v2/metrics"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"go.uber.org/zap"
)

// OAuthError represents an RFC 6749 error response.
type OAuthError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
	ErrorCode        string `json:"error_code,omitempty"`
}

type contextKey string

// ctxBrowserFacing marks a route whose errors terminate in the user's
// browser. Negotiation is gated on it, not on Accept alone: RFC 6749
// §5.2 and RFC 7591 §3.2.2 require /token and /register to answer
// application/json, and discovery is machine-only too — a stray
// `Accept: text/html` must not turn any of them into a web page.
const ctxBrowserFacing contextKey = "browser_facing"

// BrowserFacing marks every request routed through it as
// browser-terminated. Wire it OUTSIDE the rate limiter so a throttled
// user gets the page too.
func BrowserFacing(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxBrowserFacing, true)))
	})
}

// browserFacing reports whether this request came through BrowserFacing,
// i.e. whether its error response has two representations at all.
// nil-safe because writeOAuthError is the error path: a panic here would
// mask the failure the caller was trying to report, and one test calls
// the sink with a nil request for exactly that reason.
func browserFacing(r *http.Request) bool {
	if r == nil {
		return false
	}
	marked, _ := r.Context().Value(ctxBrowserFacing).(bool)
	return marked
}

// error_code values — the wire vocabulary, documented in specs.md.
// Every call site that passes an error_code passes one of these, no
// bare literals: the classification maps in error_page.go are keyed on
// them, so a rename cannot leave a map keyed on a string nothing emits
// any more — the compiler catches it instead of a user silently
// getting the wrong advice.
const (
	// /authorize client validation.
	codeClientIDMissing           = "client_id_missing"
	codeClientIDUnknown           = "client_id_unknown"
	codeClientAudienceMismatch    = "client_audience_mismatch"
	codeClientRegistrationExpired = "client_registration_expired"
	codeRedirectURIMissing        = "redirect_uri_missing"
	codeRedirectURIMismatch       = "redirect_uri_mismatch"
	codeRedirectURIMalformed      = "redirect_uri_malformed"
	// Client ID Metadata Document resolution (an https URL client_id):
	// the document could not be fetched, or it is not a usable client.
	codeClientMetadataUnavailable    = "client_metadata_unavailable"
	codeClientMetadataInvalid        = "client_metadata_invalid"
	codeClientMetadataHostNotAllowed = "client_metadata_host_not_allowed"

	// /callback session and IdP leg.
	codeSessionUnknown          = "session_unknown"
	codeSessionExpired          = "session_expired"
	codeSessionAudienceMismatch = "session_audience_mismatch"
	codeCallbackParamsMissing   = "callback_params_missing"
	codeCallbackStateReplay     = "callback_state_replay"
	codeCallbackCookieInvalid   = "callback_cookie_invalid"
	codeIdPExchangeFailed       = "idp_exchange_failed"
	codeIdPExchangeThrottled    = "idp_exchange_throttled"
	codeReplayStoreUnavailable  = "replay_store_unavailable"

	// id_token verification and claims policy.
	codeIDTokenMissing = "id_token_missing"
	// gosec G101 sees "token" beside a string literal and calls it a
	// hardcoded credential. It is a wire-visible error code, printed to
	// end users on the error page. Annotated here rather than excluding
	// the whole file, which holds every sealed-token struct.
	codeIDTokenVerificationFailed = "id_token_verification_failed" //nolint:gosec // G101 false positive: an error code, not a credential
	codeIDTokenClaimsUnparsable   = "id_token_claims_unparsable"
	codeSubjectMissing            = "subject_missing"
	codeEmailNotVerified          = "email_not_verified"
	codeGroupNotAllowed           = "group_not_allowed"
	codeGroupInvalid              = "group_invalid"

	// /consent request shape and token.
	codeConsentTokenMissing          = "consent_token_missing"
	codeConsentTokenInvalid          = "consent_token_invalid"
	codeConsentTokenExpired          = "consent_token_expired"
	codeConsentTokenAudienceMismatch = "consent_token_audience_mismatch"
	codeConsentOriginMismatch        = "consent_origin_mismatch"
	codeConsentCookieInvalid         = "consent_cookie_invalid"
	codeConsentQueryParamsForbidden  = "consent_query_params_forbidden"
	codeConsentAuthHeaderPresent     = "consent_auth_header_present"
	codeConsentBodyTooLarge          = "consent_body_too_large"
	codeConsentFormMalformed         = "consent_form_malformed"
	codeConsentActionInvalid         = "consent_action_invalid"

	// Cross-route.
	codeMethodNotAllowed   = "method_not_allowed"
	codeNotFound           = "not_found"
	codeParameterRepeated  = "parameter_repeated"
	codeCodeSealFailed     = "code_seal_failed"
	codeInterstitialFailed = "interstitial_render_failed"

	// /token grant failures. Not browser-reachable, but declared here
	// so every error_code has one home and a rename stays compiler-
	// checked — codeReplayStoreUnavailable in particular is a
	// transientCodes key emitted from both /callback and /token.
	codeCodeReplay           = "code_replay"
	codeRefreshConcurrent    = "refresh_concurrent_submit"
	codeRefreshFamilyRevoked = "refresh_family_revoked"
	codeRefreshFamilyMaxAge  = "refresh_family_max_age"
	codeRefreshRevokedCutoff = "refresh_revoked_iat_cutoff"
	codeRefreshReuse         = "refresh_reuse_detected"
	codeTokenIssueFailed     = "token_issue_failed"

	// Upstream IdP token forwarding (UPSTREAM_FORWARD_IDP_TOKEN). The
	// first is emitted by /callback, the others by /token.
	codeIdPRefreshTokenMissing = "idp_refresh_token_missing" //nolint:gosec // G101 false positive: an error code, not a credential
	codeIdPRefreshRejected     = "idp_refresh_rejected"
	codeIdPRefreshUnavailable  = "idp_refresh_unavailable"
	codeIdPRefreshFailed       = "idp_refresh_failed"
	codeIdPTokenMissing        = "idp_token_missing"
)

// Sealed types: all OAuth flow state is encrypted into tokens/parameters,
// enabling stateless multi-instance deployment without shared storage.
//
// Every sealed type carries an Audience field bound to the proxy base URL
// at creation time. Verifying it on every Open prevents cross-deployment
// replay if two proxies accidentally share the same TOKEN_SIGNING_SECRET.
//
// Every sealed type also carries a Typ discriminator matching its
// token.Purpose AAD tag. The AAD tag is the primary defense against
// sealed-type confusion; the Typ check is
// belt-and-braces so a regression in AAD wiring is still caught.

// sealedClient is the encrypted payload inside a client_id (stateless DCR).
type sealedClient struct {
	ID           string    `json:"id"`
	RedirectURIs []string  `json:"r"`
	ClientName   string    `json:"n"`
	Typ          string    `json:"typ"`
	Audience     string    `json:"aud"`
	ExpiresAt    time.Time `json:"exp"`
}

// sealedSession holds authorize flow state, encrypted into the IdP state parameter.
// Nonce is the upstream OIDC nonce (random 32 hex) verified in the id_token at
// /callback, defending against upstream code-injection. PKCEVerifier is a
// server-side verifier used on the upstream authorization request so even a
// leaked upstream code cannot be exchanged without also leaking the state.
//
// SvrVerifier / SvrChallenge are the DOWNSTREAM server-side PKCE pair used
// when PKCE_REQUIRED=false and the client omits code_challenge (H6). They
// are deliberately distinct from PKCEVerifier, which is the UPSTREAM PKCE
// verifier used on the proxy-to-IdP leg (H3). Mixing the two would cause
// the upstream exchange to fail against a downstream-bound verifier.
type sealedSession struct {
	ClientID      string `json:"cid"`
	RedirectURI   string `json:"ru"`
	CodeChallenge string `json:"cc"`
	OriginalState string `json:"os"`
	Nonce         string `json:"nonce"`
	PKCEVerifier  string `json:"pv"`
	SvrVerifier   string `json:"sv,omitempty"`
	SvrChallenge  string `json:"sch,omitempty"`
	// SessionID is a per-session unique id used as the replay-store
	// claim key at /callback so a captured `state` cannot be replayed
	// against the IdP token endpoint (audit + outbound-fan-out
	// defense).
	SessionID string `json:"sid,omitempty"`
	// BrowserNonce is the digest of the flow cookie held by the browser
	// that approved this flow. /callback refuses a session without one.
	BrowserNonce string `json:"bn,omitempty"`
	Typ          string `json:"typ"`
	Audience     string `json:"aud"`
	// Resource is the canonical RFC 8707 resource indicator the
	// downstream tokens will be bound to. Captured at /authorize so
	// the binding is fixed BEFORE the upstream IdP round trip — a
	// later code-substitution attempt cannot retarget the issued
	// token to a different mount on a future multi-mount proxy
	// (RFC 8707 §2.2). Empty on legacy sessions sealed before this
	// field existed.
	Resource  string    `json:"res,omitempty"`
	ExpiresAt time.Time `json:"exp"`
}

// sealedCode is the encrypted payload inside an authorization code.
// TokenID uniquely identifies the code and is used as the key for single-use
// enforcement when a replay store is wired (RFC 6749 §4.1.2: codes MUST NOT
// be reusable). Without a store, the code is still unique but replayable
// within its TTL.
//
// FamilyID seeds the refresh-rotation lineage minted from this code.
// On RFC 6749 §4.1.2 "revoke previously issued tokens on code reuse",
// detecting a replay of this code is sufficient to revoke the whole
// family of refresh tokens that derived from the first redemption —
// the family marker in the replay store blocks the thief's already-
// issued refresh chain from rotating further.
type sealedCode struct {
	TokenID       string   `json:"tid"`
	FamilyID      string   `json:"fam"`
	ClientID      string   `json:"cid"`
	RedirectURI   string   `json:"ru"`
	CodeChallenge string   `json:"cc"`
	Subject       string   `json:"sub"`
	Email         string   `json:"email"`
	Name          string   `json:"name"`
	Groups        []string `json:"grp,omitempty"`
	// Resource is inherited from the originating sealedSession so the
	// downstream access + refresh tokens carry the same RFC 8707
	// resource binding the client requested at /authorize. Empty on
	// codes minted before this field existed.
	Resource string `json:"res,omitempty"`
	// ServerPKCE is true when the proxy minted the PKCE pair itself
	// because the client omitted code_challenge in relaxed mode (H6).
	// In that case CodeChallenge and SvrVerifier are both populated from
	// the server-generated pair; /token validates them internally so the
	// code is never redeemed without a PKCE anchor, even when the client
	// doesn't participate in PKCE itself.
	ServerPKCE  bool      `json:"spkce,omitempty"`
	SvrVerifier string    `json:"sv,omitempty"`
	Typ         string    `json:"typ"`
	Audience    string    `json:"aud"`
	IssuedAt    time.Time `json:"iat,omitempty"`
	ExpiresAt   time.Time `json:"exp"`
	// IdPRefreshToken is the IdP refresh token from the /callback code
	// exchange, set only in upstream IdP token forwarding mode. /token
	// redeems it once for the IdP access token. The IdP access token
	// itself stays out of the code: the code travels in a redirect URL,
	// and an access token with a groups claim can run to several KB.
	IdPRefreshToken string `json:"idp_rt,omitempty"`
}

// sealedConsent carries validated /authorize parameters and the
// browser-binding cookie digest (BrowserNonce) across the
// proxy-rendered consent screen, so POST /consent can verify browser
// origin and replay /authorize Phase 3 (mint nonce + upstream PKCE
// verifier, seal sealedSession, redirect to IdP) without re-validating
// the client_id and redirect_uri the user just saw on the screen.
//
// Lifetime is bounded to consentTTL (5 min — long enough for a
// human to read the page, short enough to bound a stolen blob's
// usefulness). AAD purpose binding keeps it from being opened as
// any other sealed type.
type sealedConsent struct {
	// JTI is a per-render unique id used as the single-use claim key
	// at POST /consent. Each GET /authorize render mints a fresh JTI
	// (back-button-safe: a re-render gets a new claim slot, the prior
	// one is dead once redeemed). Empty on tokens sealed before this
	// field existed — /consent then falls through to the prior
	// stateless behavior for that token.
	JTI string `json:"jti,omitempty"`
	// BrowserNonce is the base64url SHA-256 digest of the per-browser
	// consent cookie set when rendering the consent page. POST /consent
	// refuses any token whose digest is empty or does not match the
	// caller's cookie, preventing cross-site submission of a token
	// pre-fetched server-side from GET /authorize.
	BrowserNonce string `json:"bn,omitempty"`
	ClientID     string `json:"cid"`
	ClientName   string `json:"cn,omitempty"`
	// ClientHost is the client_id URL host (port kept) of a Client ID
	// Metadata Document client, shown next to the name; empty for DCR.
	ClientHost string `json:"ch,omitempty"`
	// LoopbackRedirect is true when the requested redirect_uri is loopback:
	// the page then warns that any local program could be the requester.
	LoopbackRedirect bool   `json:"lb,omitempty"`
	RedirectURI      string `json:"ru"`
	OriginalState    string `json:"os"`
	CodeChallenge    string `json:"cc,omitempty"`
	// SvrChallengeRequested is true when /authorize is operating
	// under PKCE_REQUIRED=false AND the client omitted
	// code_challenge — POST /consent then mints the server-side
	// PKCE pair (H6) so the issued code stays anchored to a
	// verifier even though the client never participates.
	SvrChallengeRequested bool      `json:"spkce,omitempty"`
	Resource              string    `json:"res,omitempty"`
	Typ                   string    `json:"typ"`
	Audience              string    `json:"aud"`
	ExpiresAt             time.Time `json:"exp"`
}

// sealedRefresh is the encrypted payload inside a refresh token.
// FamilyIssuedAt (IssuedAt on legacy tokens) drives REVOKE_BEFORE and
// REFRESH_FAMILY_MAX_AGE; without it, a compromised refresh token would
// survive a cutoff and silently mint fresh access tokens.
//
// TokenID is unique per refresh; FamilyID is constant across rotations
// (minted at the initial authorization_code grant, inherited by every
// rotated token). When a replay store is wired, TokenID is claimed
// single-use and a reuse past the race grace window revokes the whole
// FamilyID — OAuth 2.1 §4.3.1 / RFC 6749 §10.4. Without a store
// both fields are set but unused (stateless fallback).
type sealedRefresh struct {
	TokenID  string   `json:"tid"`
	FamilyID string   `json:"fam"`
	Subject  string   `json:"sub"`
	Email    string   `json:"email"`
	Groups   []string `json:"grp,omitempty"`
	ClientID string   `json:"cid"`
	Typ      string   `json:"typ"`
	Audience string   `json:"aud"`
	// Resource is inherited from the originating code and stays
	// constant across rotations — every access token in the family
	// must remain bound to the same RFC 8707 resource the client
	// requested at /authorize. Empty on refresh tokens sealed before
	// this field existed.
	Resource string `json:"res,omitempty"`
	// RedirectURIIndex is the 1-based position, in the client's
	// registered redirect_uris, of the one the originating code was
	// issued for; inherited across rotations, so the refresh grant
	// re-checks the operator's redirect lists against the URI this
	// session used. An index, not the URI, so a long redirect URI cannot
	// make the refresh token outgrow its code (both share one open()
	// size cap). 0 on refresh tokens sealed before this field existed.
	RedirectURIIndex int `json:"rui,omitempty"`
	// RedirectURI is the URI itself for a Client ID Metadata Document
	// client, which has no registered list to index at /token (the
	// document is fetched only at /authorize); inherited across rotations
	// like RedirectURIIndex. Empty for sealed (DCR) clients.
	RedirectURI string    `json:"ru,omitempty"`
	IssuedAt    time.Time `json:"iat"`
	// FamilyIssuedAt is the IssuedAt of the FIRST refresh in this
	// rotation lineage (the one minted at code redemption) and is
	// inherited verbatim by every rotated descendant. REVOKE_BEFORE
	// is compared against this value, NOT IssuedAt — otherwise a
	// quietly rotating attacker's refresh would survive a bulk
	// revocation cutoff because each rotation pushed IssuedAt
	// forward. Zero on tokens sealed before this field existed; the
	// refresh handler falls back to IssuedAt in that case so a
	// rolling deploy keeps active sessions valid.
	FamilyIssuedAt time.Time `json:"fiat,omitempty"`
	ExpiresAt      time.Time `json:"exp"`
	// IdPRefreshToken is the latest IdP refresh token, set only in
	// upstream IdP token forwarding mode. Every refresh grant redeems it
	// at the IdP and seals the rotated one into the next refresh token,
	// so the proxy stays stateless.
	IdPRefreshToken string `json:"idp_rt,omitempty"`
}

// maxBodySize limits POST request bodies to prevent memory exhaustion.
const maxBodySize = 1 << 20 // 1 MB

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// Encode errors here mean the client went away mid-write; nothing to do.
	_ = json.NewEncoder(w).Encode(v)
}

// writeOAuthError writes an RFC 6749 error, negotiated on the
// BrowserFacing route marker AND Accept.
//
// /authorize, /consent and /callback terminate in the user's BROWSER,
// not in the MCP client, and are marked as such by the router. A raw
// JSON body is a dead end for whoever is reading it, so on those routes
// a caller asking for text/html gets the same error rendered as a page
// (see error_page.go). Every other caller — and every caller of an
// unmarked route, /token and /register included — keeps the JSON body
// byte-for-byte.
//
// desc MUST be a compile-time literal (threat-model invariant, enforced
// by TestWriteOAuthError_DescriptionsAreLiterals): sanitizeErrorDescription
// strips control bytes, not markup. Write it lowercase and unterminated;
// sentence() re-cases it for the page unless the first word contains an
// underscore — so spell protocol artifacts as identifiers (id_token),
// prose otherwise, and keep one spelling per subject across sites.
func writeOAuthError(w http.ResponseWriter, r *http.Request, status int, oauthError, desc string, errorCode ...string) {
	// Defense in depth: clamp + strip control bytes at the sink so a
	// future caller piping caller-controlled data through (e.g. an
	// upstream IdP message, a config-supplied prefix) cannot inject
	// CR/LF or unprintable bytes into either representation.
	desc = sanitizeErrorDescription(desc)
	var errCode string
	if len(errorCode) > 0 {
		errCode = errorCode[0]
	}
	// Vary only where the response genuinely has two representations:
	// /token and /register answer application/json by RFC mandate, and
	// advertising negotiation on them would invite a cache to key on an
	// Accept that changes nothing. Set, not Add — the value is constant,
	// and Add would duplicate it if a caller ever routed two errors
	// through one ResponseWriter.
	if browserFacing(r) {
		w.Header().Set("Vary", "Accept")
	}
	noStore(w.Header())
	// A page that fails to render writes nothing, so the JSON body below
	// still answers the request — the caller never gets a blank 4xx.
	body := OAuthError{Error: oauthError, ErrorDescription: desc, ErrorCode: errCode}
	if wantsHTML(r) && renderErrorPage(w, status, newErrorPageData(status, body)) {
		return
	}
	writeJSON(w, status, body)
}

// dropEmptyParams removes the parameters sent without a value: RFC 6749
// §§3.1, 3.2 treat them as omitted. Run it before any presence or
// repetition check, so an empty first value cannot hide a second one.
func dropEmptyParams(values url.Values) {
	for name, vs := range values {
		vs = slices.DeleteFunc(vs, func(v string) bool { return v == "" })
		if len(vs) == 0 {
			delete(values, name)
			continue
		}
		values[name] = vs
	}
}

func rejectRepeatedParams(w http.ResponseWriter, r *http.Request, values url.Values, names ...string) bool {
	for _, name := range names {
		if len(values[name]) > 1 {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", name+" must not be repeated", codeParameterRepeated)
			return true
		}
	}
	return false
}

func matchAnyResource(resource string, accepted []string) bool {
	for _, candidate := range accepted {
		if matchResource(resource, candidate) {
			return true
		}
	}
	return false
}

// hasOverlap returns true if any element in userGroups matches an element in allowed.
func hasOverlap(userGroups, allowed []string) bool {
	for _, ug := range userGroups {
		for _, ag := range allowed {
			if ug == ag {
				return true
			}
		}
	}
	return false
}

// recordClientDenial records a client_id-validation rejection: it
// increments AccessDenied{reason} and emits a matching
// access_denied_<reason> WARN log — the repo's denial-logging
// convention (see callback.go / authorize.go state path). reason is a
// METRIC label, always a bare literal — never a code* constant, whose
// wire vocabulary deliberately diverges from the metric one (specs.md
// documents the pairs). Pairing metric+log in one call keeps the series
// and the log in lockstep; the caller still writes the (path-specific)
// RFC 6749 OAuth error and returns. writeOAuthError is otherwise silent, so without this a stuck
// client looping on e.g. expired registration shows up only as raw 4xx
// access logs. Under a retry storm the log volume is bounded by the
// per-IP rate limiter (main.go) plus zap's production sampling — keep
// both enabled.
func recordClientDenial(logger *zap.Logger, reason string, fields ...zap.Field) {
	metrics.AccessDenied.WithLabelValues(reason).Inc()
	logger.Warn("access_denied_"+reason, fields...)
}

// clientExpired reports whether a sealed client_id has passed its TTL.
// A zero ExpiresAt means "never expires" (CLIENT_REGISTRATION_TTL=0) and
// is never stale — the 0=never semantic mirrors RFC 7591 §3.2.1
// client_secret_expires_at applied to our client_id_expires_at extension
// field. Single source for this rule, shared by /authorize and /token so
// the two validation sites cannot diverge.
func clientExpired(c *sealedClient) bool {
	return !c.ExpiresAt.IsZero() && time.Now().After(c.ExpiresAt)
}

// openAndValidateClient decodes a client_id sealed payload and runs
// the four invariants both /token grant handlers need: AAD purpose
// match, belt-and-braces typ discriminator, audience binding, and TTL.
// On any failure it writes the RFC 6749 §5.2 response directly and
// returns nil; callers use the nil return as a short-circuit signal.
// Factoring this out removes the near-identical 20-line block from
// each grant handler; error shapes are preserved verbatim so the
// existing test matrix against both paths keeps exercising them.
//
// A Client ID Metadata Document client_id (cfg.CIMDEnabled) is returned
// without a fetch: the sealed code or refresh already pins the URL and
// the redirect URI, so the grant handlers' string comparisons bind it.
func openAndValidateClient(w http.ResponseWriter, r *http.Request, tm *token.Manager, logger *zap.Logger, clientIDStr, audience string, cfg TokenConfig) *sealedClient {
	if isCIMDClientID(clientIDStr) {
		if !cfg.CIMDEnabled {
			recordClientDenial(logger, "client_id_invalid", zap.String("kind", "cimd_disabled"))
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "invalid client_id", codeClientIDUnknown)
			return nil
		}
		// The host policy must reach sessions already issued, like the
		// redirect-list re-check: /authorize ran under the list of its day.
		if u, err := url.Parse(clientIDStr); err != nil || !cfg.CIMDAllowedHosts.Allows(u.Hostname()) {
			recordClientDenial(logger, "cimd_host_not_allowed", zap.String("client_id_host", sanitizeErrorDescription(cimdClientHost(clientIDStr))))
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_client", "client_id host is not allowed by the operator", codeClientMetadataHostNotAllowed)
			return nil
		}
		return &sealedClient{ID: clientIDStr, Typ: token.PurposeClient, Audience: audience}
	}
	var client sealedClient
	if err := tm.OpenJSON(clientIDStr, &client, token.PurposeClient); err != nil {
		recordClientDenial(logger, "client_id_invalid", zap.Error(err))
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "invalid client_id", codeClientIDUnknown)
		return nil
	}
	if client.Typ != token.PurposeClient {
		recordClientDenial(logger, "client_typ_mismatch")
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "invalid client_id", codeClientIDUnknown)
		return nil
	}
	if client.Audience != audience {
		recordClientDenial(logger, "client_audience_mismatch", zap.String("internal_id", client.ID))
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_client", "client registered for a different audience", codeClientAudienceMismatch)
		return nil
	}
	if clientExpired(&client) {
		recordClientDenial(logger, "client_registration_expired", zap.String("internal_id", client.ID), zap.Time("expired_at", client.ExpiresAt))
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_client", "client registration expired", codeClientRegistrationExpired)
		return nil
	}
	return &client
}

// matchResource reports whether a client-supplied RFC 8707 `resource`
// parameter identifies this proxy's base URL. Comparison is
// case-insensitive on scheme and host (per RFC 3986 §3.1, §3.2.2),
// default-port-insensitive (`:443` on https and `:80` on http are
// equivalent to a bare host), and trailing-slash-insensitive on the
// path, so clients may send either the raw PROXY_BASE_URL or the
// trailing-slash form advertised by
// /.well-known/oauth-protected-resource (Claude.ai compatibility).
// Empty resource returns false so callers can distinguish "absent"
// from "present but mismatched".
//
// RFC 8707 §2 also requires the resource value to be an absolute URI
// and forbids a fragment component (MUST NOT) / discourages a query
// (SHOULD NOT). Reject those up front rather than silently ignoring
// them — otherwise `https://proxy#x` would match on host/scheme alone.
func matchResource(resource, baseURL string) bool {
	if resource == "" {
		return false
	}
	ru, err := url.Parse(resource)
	if err != nil {
		return false
	}
	// RFC 8707 §2: resource MUST be an absolute URI (scheme+authority)
	// — not a path-relative reference or an opaque form.
	if !ru.IsAbs() || ru.Host == "" || ru.Opaque != "" {
		return false
	}
	// RFC 8707 §2: MUST NOT include a fragment; SHOULD NOT include a
	// query. Both would otherwise slip through the scheme/host/path
	// comparison below.
	if ru.Fragment != "" || ru.RawFragment != "" {
		return false
	}
	if ru.RawQuery != "" || ru.ForceQuery {
		return false
	}
	bu, err := url.Parse(baseURL)
	if err != nil {
		return false
	}
	if !strings.EqualFold(ru.Scheme, bu.Scheme) {
		return false
	}
	if !equalHostPort(ru, bu) {
		return false
	}
	return strings.TrimRight(ru.Path, "/") == strings.TrimRight(bu.Path, "/")
}

// equalHostPort compares host+port with default-port normalization
// (https→443, http→80) so a client that explicitly appends the default
// port still matches a bare-host baseURL. Hostname compare is
// case-insensitive per RFC 3986 §3.2.2.
func equalHostPort(a, b *url.URL) bool {
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return normalizePort(a) == normalizePort(b)
}

func normalizePort(u *url.URL) string {
	p := u.Port()
	if p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// redirectURIMatches reports whether a client-supplied redirect_uri
// matches a value registered via DCR. Default is strict string
// equality (OAuth 2.1 §2.3.1, RFC 6749 §3.1.2). Exception for
// loopback redirects per RFC 8252 §7.3: the AS MUST allow any port
// so native apps that bind an ephemeral port at launch do not need
// to re-register on every run. Between two loopback URIs it also ignores
// the case of the scheme and host, a trailing dot on the host and a
// trailing bare "#". Paths are compared through EscapedPath, so "/é"
// matches "/%C3%A9" but "/a" does not match "/%61". The query has to
// match exactly.
func redirectURIMatches(requested, registered string) bool {
	if requested == registered {
		return true
	}
	ru, err := url.Parse(requested)
	if err != nil {
		return false
	}
	re, err := url.Parse(registered)
	if err != nil {
		return false
	}
	// Port-agnostic relaxation applies ONLY when both URIs are
	// loopback. A registered loopback URI cannot silently match a
	// non-loopback requested URI (or vice versa).
	if !isLoopback(ru) || !isLoopback(re) {
		return false
	}
	// RFC 8252 §7.3 port relaxation is for http(s) loopback listeners;
	// a custom scheme carries no listening port.
	if !strings.EqualFold(ru.Scheme, re.Scheme) || !config.IsWebScheme(ru.Scheme) {
		return false
	}
	// Compare host literals after trailing-dot / case normalization.
	// "127.0.0.1" ≠ "localhost" by design — RFC 8252 §7.3 asks
	// clients to use the same loopback literal they registered.
	if !strings.EqualFold(strings.TrimSuffix(ru.Hostname(), "."), strings.TrimSuffix(re.Hostname(), ".")) {
		return false
	}
	if ru.User != nil || re.User != nil {
		return false
	}
	if ru.EscapedPath() != re.EscapedPath() {
		return false
	}
	if ru.RawQuery != re.RawQuery || ru.ForceQuery != re.ForceQuery {
		return false
	}
	if ru.Fragment != "" || re.Fragment != "" || ru.RawFragment != "" || re.RawFragment != "" {
		return false
	}
	// Port is free to differ; that's the whole point.
	return true
}

// errNotInWebAllowlist is the log cause when REDIRECT_URIS_ALLOWLIST
// refuses an http(s) redirect URI at /authorize or /token.
var errNotInWebAllowlist = errors.New("not in REDIRECT_URIS_ALLOWLIST")

// webRedirectAllowed reports whether REDIRECT_URIS_ALLOWLIST admits the
// http(s) redirect URI raw, with redirectURIMatches as the loopback rule
// so /register, /authorize and /token cannot disagree.
func webRedirectAllowed(raw string, allow config.WebRedirectAllowlist) bool {
	return allow.Allows(raw, redirectURIMatches)
}

// registeredRedirectCheck returns why the operator's current lists no
// longer admit a registered redirect URI, or one a code was issued for
// under it, or nil: REDIRECT_URIS_EXTRA judges custom schemes, as at
// /authorize, and REDIRECT_URIS_ALLOWLIST the rest.
func registeredRedirectCheck(uri string, extra config.RedirectAllowlist, allow config.WebRedirectAllowlist) error {
	if u, err := url.Parse(uri); err == nil && !config.IsWebScheme(u.Scheme) {
		return extra.Check(uri)
	}
	if !webRedirectAllowed(uri, allow) {
		return errNotInWebAllowlist
	}
	return nil
}

// logRedirectURI renders a client-chosen redirect URI for a log line:
// never its query values, fragment or userinfo, which may hold a secret.
// A trailing "?" marks a dropped query and is preserved on truncation.
func logRedirectURI(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return ""
	}
	hadQuery := u.RawQuery != "" || u.ForceQuery
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	limit := config.MaxRedirectURILength
	if hadQuery {
		limit--
	}
	out := printableASCII(u.String(), limit)
	if hadQuery {
		return out + "?"
	}
	return out
}

func logRedirectURIs(uris []string) []string {
	out := make([]string, len(uris))
	for i, uri := range uris {
		out[i] = logRedirectURI(uri)
	}
	return out
}

// isLoopback returns true if the URL targets a loopback address, which
// is exempt from the HTTPS requirement per OAuth 2.1 §1.5.
func isLoopback(u *url.URL) bool {
	return config.IsLoopbackHost(u.Hostname())
}

// loopbackRedirect reports whether the requested redirect URI is
// loopback: the consent page then cannot tell the user which local
// program is asking (MCP Authorization, Localhost Redirect URI Risks).
func loopbackRedirect(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && isLoopback(u)
}

// clientNameForbidden reports a client_name the proxy refuses: C0/DEL/C1
// control characters, `,` (the X-User-Groups delimiter), and Unicode bidi
// controls, which would reorder the consent-page text after the name.
func clientNameForbidden(name string) bool {
	for _, r := range name {
		switch {
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			return true
		case r == ',':
			return true
		case r == '\u061c' || r == '\u200e' || r == '\u200f' ||
			(r >= '\u202a' && r <= '\u202e') ||
			(r >= '\u2066' && r <= '\u2069'):
			return true
		}
	}
	return false
}

// cimdClientHost returns the host (port kept) of a Client ID Metadata
// Document client_id, "" for a sealed DCR id.
func cimdClientHost(clientID string) string {
	if !isCIMDClientID(clientID) {
		return ""
	}
	u, err := url.Parse(clientID)
	if err != nil {
		return ""
	}
	return u.Host
}
