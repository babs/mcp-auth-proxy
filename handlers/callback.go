package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/babs/mcp-auth-proxy/metrics"
	"github.com/babs/mcp-auth-proxy/replay"
	"github.com/babs/mcp-auth-proxy/token"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/oauth2"
	"golang.org/x/time/rate"
)

const (
	// OAuth 2.1 §4.1.3 / Security BCP §2.1.1: authorization codes must be
	// short-lived. 60s is tight enough to narrow the replay window while
	// still tolerating slow clients and network hops. Combined with PKCE
	// and, when configured, the replay store, this approximates single-use.
	codeTTL         = 60 * time.Second
	oidcExchangeTTL = 10 * time.Second
)

// verifyIDTokenFunc abstracts OIDC id_token verification for testability.
type verifyIDTokenFunc func(ctx context.Context, rawToken string) (*oidc.IDToken, error)

// relayedIdPErrors is the subset of the RFC 6749 §4.1.2.1 `error` values
// that mean the same thing to the MCP client as to the proxy. The others
// (invalid_scope, unauthorized_client, ...) describe the proxy's own
// request to the IdP, which the client neither sent nor can fix.
var relayedIdPErrors = map[string]struct{}{
	"access_denied":           {},
	"server_error":            {},
	"temporarily_unavailable": {},
}

// normalizeIdPError returns the input if it is in relayedIdPErrors,
// otherwise "server_error". Keeps attacker-controlled strings from
// reaching downstream MCP clients that pattern-match on `error`.
func normalizeIdPError(s string) string {
	if _, ok := relayedIdPErrors[s]; ok {
		return s
	}
	return "server_error"
}

// sanitizeErrorDescription clamps the IdP-supplied error_description to
// 200 bytes and strips any byte outside the ASCII-printable range
// (0x20..0x7E). CR/LF would enable header smuggling when this value is
// later copied into a header or log line; tabs/other control bytes add
// no value to a human-readable description.
func sanitizeErrorDescription(s string) string {
	return printableASCII(s, 200)
}

// printableASCII clamps s to limit bytes and drops every byte outside
// 0x20..0x7E.
func printableASCII(s string, limit int) string {
	if len(s) > limit {
		s = s[:limit]
	}
	b := make([]byte, 0, len(s))
	for i := range len(s) {
		c := s[i]
		if c >= 0x20 && c <= 0x7E {
			b = append(b, c)
		}
	}
	return string(b)
}

// CallbackConfig holds optional dependencies for the callback handler.
type CallbackConfig struct {
	AllowedGroups []string // empty = allow all authenticated users
	GroupsClaim   string   // flat claim name in id_token (default "groups")
	// ReplayStore, when non-nil, enforces single-use semantics on the
	// sealed `state` parameter via its embedded SessionID: a captured
	// /callback URL cannot be replayed to fan out to the upstream IdP
	// (audit-noise + outbound-fan-out defense — the IdP authorization
	// code is itself single-use, so a successful replay would just
	// burn the IdP's `invalid_grant` quota anyway). nil = stateless
	// fallback (configured opt-out).
	ReplayStore replay.Store
	// IdPExchangeLimiter, when non-nil, throttles the proxy → IdP
	// token-endpoint exchange (the second leg of /callback). Defense
	// in depth: if a flood of /callback hits slips past the per-IP
	// rate limiter (e.g. distributed across IPs, behind a permissive
	// XFF trust matrix), the limiter caps the rate at which the
	// proxy can fan out to the IdP. Denied requests get a 503 +
	// `idp_exchange_throttled` log + metric; the user can retry once
	// the bucket refills. nil = no outbound throttling.
	IdPExchangeLimiter *rate.Limiter
	// ForwardIdPToken (UPSTREAM_FORWARD_IDP_TOKEN) keeps the IdP refresh
	// token from the code exchange and seals it into the authorization
	// code, so /token can obtain the IdP access token the upstream will
	// receive. An IdP that returns no refresh token fails the sign-in
	// with idp_refresh_token_missing: without one the proxy could not
	// renew the forwarded token past its first expiry.
	ForwardIdPToken bool
}

// Callback handles GET /callback (IdP redirect after user authentication).
// audience binds the issued authorization code to a specific proxy deployment.
func Callback(tm *token.Manager, logger *zap.Logger, audience string, oauth2Cfg *oauth2.Config, verifier *oidc.IDTokenVerifier, cbCfg CallbackConfig) http.HandlerFunc {
	return callbackHandler(tm, logger, audience, oauth2Cfg, verifier.Verify, cbCfg)
}

// CallbackWithVerifyFunc allows injecting a custom ID token verification function (for testing).
func CallbackWithVerifyFunc(tm *token.Manager, logger *zap.Logger, audience string, oauth2Cfg *oauth2.Config, verifyFunc verifyIDTokenFunc, cbCfg CallbackConfig) http.HandlerFunc {
	return callbackHandler(tm, logger, audience, oauth2Cfg, verifyFunc, cbCfg)
}

// rejectForeignBrowser refuses a /callback from a browser other than the
// one that approved the flow. Without it, whoever approved can hand the
// IdP URL to a signed-in victim and collect the victim's code.
func rejectForeignBrowser(w http.ResponseWriter, r *http.Request, logger *zap.Logger, audience string, session *sealedSession) bool {
	name, _ := flowCookieConfig(audience)
	ok, reason := consentCookieMatches(r, name, session.BrowserNonce)
	if ok {
		return false
	}
	metrics.AccessDenied.WithLabelValues("callback_csrf").Inc()
	logger.Warn("callback_csrf_rejected",
		zap.String("reason", reason),
		zap.String("client_id", session.ClientID),
	)
	writeOAuthError(w, r, http.StatusForbidden, "invalid_request", "sign-in was started in another browser, or its session cookie is missing", codeCallbackCookieInvalid)
	return true
}

func callbackHandler(tm *token.Manager, logger *zap.Logger, audience string, oauth2Cfg *oauth2.Config, verify verifyIDTokenFunc, cbCfg CallbackConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if rejectRepeatedParams(w, r, q,
			"code",
			"state",
			"error",
			"error_description",
		) {
			return
		}

		// RFC 6749 §4.1.2.1: the IdP may redirect with error instead of
		// code. When the session is still decodable, we forward the
		// error back to the client's registered redirect_uri (plus
		// OriginalState) so the MCP client sees a spec-compliant error
		// response and can correlate against the state it sent. Only
		// when the session is unreachable (tampered/expired state) do
		// we fall through to a proxy-hosted error response (negotiated:
		// JSON, or the page on this browser-facing route).
		//
		// The IdP-supplied `error` is allowlisted by relayedIdPErrors
		// (anything else collapses to server_error, the log keeps it) and
		// `error_description` is discarded and replaced with a fixed
		// literal, so neither can smuggle attacker-controlled text
		// through the redirect or the proxy-hosted response.
		idpError := q.Get("error")
		internalState := q.Get("state")

		if idpError != "" {
			// Deliberately NO ClaimOnce on this branch even when the
			// session opens cleanly. The error redirect produces no
			// IdP fan-out (no token-endpoint call) and no token
			// issuance — just an idempotent 302 to the registered
			// redirect_uri carrying `error=…`. Claiming here would
			// burn the state on the first transient IdP error and
			// force the user through full re-auth on the next legit
			// retry. Trade-off accepted: the browser that
			// approved the flow can replay its own error redirect.
			safeError := normalizeIdPError(idpError)
			loggedError := zap.String("idp_error", sanitizeErrorDescription(idpError))
			// `error_description` from a /callback hit is fully
			// attacker-controlled — anyone can craft a /callback URL
			// with arbitrary query params even after stealing or
			// guessing a fresh sealed state. The sanitizer strips
			// control bytes, but ASCII URLs / phishing instructions
			// survive intact. Forwarding it to the client (in either
			// the redirect or the JSON body) would let a phisher
			// host attacker text on a legit-domain page or have it
			// rendered inside a legit MCP-client error UI under the
			// proxy's branding. Substitute a fixed description on
			// both branches so neither response carries
			// caller-controlled text. The RFC 6749 §4.1.2.1 `error`
			// code is still allowlisted and forwarded so a client's
			// machine-readable handling stays useful.
			fixedDesc := "authorization denied by identity provider"
			var idpSession sealedSession
			if internalState != "" &&
				tm.OpenJSON(internalState, &idpSession, token.PurposeSession) == nil &&
				idpSession.Typ == token.PurposeSession &&
				idpSession.Audience == audience &&
				time.Now().Before(idpSession.ExpiresAt) {
				if rejectForeignBrowser(w, r, logger, audience, &idpSession) {
					return
				}
				logger.Info("idp_authorization_error", loggedError, zap.String("client_id", idpSession.ClientID))
				redirectAuthzError(w, r, idpSession.RedirectURI, idpSession.OriginalState, safeError, fixedDesc, audience)
				return
			}
			// Debug: with no session, any caller can write this line.
			logger.Debug("idp_authorization_error_unmatched", loggedError)
			writeOAuthError(w, r, http.StatusBadRequest, safeError, "authorization request could not be matched to a known session", codeSessionUnknown)
			return
		}

		upstreamCode := q.Get("code")

		if upstreamCode == "" || internalState == "" {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "missing code or state", codeCallbackParamsMissing)
			return
		}

		var session sealedSession
		if err := tm.OpenJSON(internalState, &session, token.PurposeSession); err != nil {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "unknown or expired state", codeSessionUnknown)
			return
		}

		if session.Typ != token.PurposeSession {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "unknown or expired state", codeSessionUnknown)
			return
		}

		if session.Audience != audience {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "session bound to a different audience", codeSessionAudienceMismatch)
			return
		}

		if time.Now().After(session.ExpiresAt) {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "session expired", codeSessionExpired)
			return
		}

		// Before the throttle and the claim, so a foreign browser can
		// neither spend IdP quota nor burn the approver's state.
		if rejectForeignBrowser(w, r, logger, audience, &session) {
			return
		}

		// Outbound rate-limit (defense in depth). When a limiter is
		// wired, fail fast with 503 if the bucket is empty rather
		// than queueing. Queueing ties up proxy connection budget on
		// behalf of the IdP and cascades the IdP outage into a proxy
		// outage. The limiter is nil for unit tests / operators who
		// opt out by leaving IDP_EXCHANGE_RATE_PER_SEC unset.
		//
		// The throttle check runs BEFORE the SessionID replay claim
		// so a transiently-throttled legitimate user can retry the
		// same /callback URL once the bucket refills — placing it
		// after the claim would burn the slot and force a 400
		// callback_state_replay on the retry. Replay defense is
		// per-state (claim slot is unique to one user); throttling
		// is global IdP-protection — they don't need to share a
		// fail-fast point.
		if cbCfg.IdPExchangeLimiter != nil && !cbCfg.IdPExchangeLimiter.Allow() {
			metrics.IdPExchangeThrottled.Inc()
			logger.Warn("idp_exchange_throttled",
				zap.String("client_id", session.ClientID),
			)
			retryAfterIdPExchange(w.Header())
			writeOAuthError(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "upstream IdP exchange throttled; retry shortly", codeIdPExchangeThrottled)
			return
		}

		// Single-use claim on the sealed state's SessionID. Applies
		// BEFORE the upstream IdP exchange so a replayed /callback
		// URL never fans out to the IdP. Same nil-store /
		// ErrAlreadyClaimed / fail-closed-on-error policy as the
		// /token code claim.
		if cbCfg.ReplayStore != nil {
			remaining := max(time.Until(session.ExpiresAt), time.Second)
			key := replay.NamespacedKey("callback_state", session.SessionID)
			if err := cbCfg.ReplayStore.ClaimOnce(r.Context(), key, remaining); err != nil {
				if errors.Is(err, replay.ErrAlreadyClaimed) {
					metrics.ReplayDetected.WithLabelValues("callback_state").Inc()
					logger.Warn("callback_state_replay",
						zap.String("session_id", session.SessionID),
						zap.String("client_id", session.ClientID),
					)
					writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "callback state already used", codeCallbackStateReplay)
					return
				}
				logger.Error("replay_store_error", zap.String("op", "claim_callback_state"), zap.Error(err))
				metrics.AccessDenied.WithLabelValues("replay_store_unavailable").Inc()
				retryAfterReplayStore(w.Header())
				writeOAuthError(w, r, http.StatusServiceUnavailable, "server_error", "replay store unavailable", codeReplayStoreUnavailable)
				return
			}
		}

		// Explicit timeout for upstream OIDC token exchange
		exchangeCtx, cancel := context.WithTimeout(r.Context(), oidcExchangeTTL)
		defer cancel()

		// Upstream PKCE verifier (H3): bound to the session at /authorize.
		// Even a leaked upstream code cannot be exchanged without the session.
		oauth2Token, err := oauth2Cfg.Exchange(exchangeCtx, upstreamCode,
			oauth2.VerifierOption(session.PKCEVerifier),
		)
		if err != nil {
			logger.Error("upstream_token_exchange_failed", zap.Error(err))
			// No Retry-After: the single-use state claim above already
			// ran, so retrying THIS URL can only yield
			// callback_state_replay (and a false replay-attack signal).
			// The page hint sends the user back to the application
			// instead; a machine caller has nothing correct to retry.
			writeOAuthError(w, r, http.StatusBadGateway, "server_error", "upstream authentication failed", codeIdPExchangeFailed)
			return
		}

		rawIDToken, ok := oauth2Token.Extra("id_token").(string)
		if !ok {
			writeOAuthError(w, r, http.StatusBadGateway, "server_error", "no id_token in upstream response", codeIDTokenMissing)
			return
		}

		verifyCtx, verifyCancel := context.WithTimeout(r.Context(), oidcExchangeTTL)
		defer verifyCancel()
		idToken, err := verify(verifyCtx, rawIDToken)
		if err != nil {
			logger.Error("id_token_verification_failed", zap.Error(err))
			metrics.AccessDenied.WithLabelValues("id_token_verification_failed").Inc()
			writeOAuthError(w, r, http.StatusBadGateway, "server_error", "id_token verification failed", codeIDTokenVerificationFailed)
			return
		}

		// Upstream OIDC nonce check (H3): defends against code-injection
		// using any victim upstream code (sibling OIDC client, open
		// redirect, log leak). The nonce was bound to the session at
		// /authorize and echoed by the IdP inside the signed id_token.
		// Distinguish "IdP didn't echo anything" from "attacker-supplied
		// mismatch" in the log — the first is usually an IdP config bug
		// worth surfacing to the operator separately.
		if idToken.Nonce != session.Nonce {
			reason := "nonce_mismatch"
			if idToken.Nonce == "" {
				reason = "nonce_missing"
			}
			logger.Warn("id_token_nonce_mismatch",
				zap.String("subject", idToken.Subject),
				zap.String("reason", reason),
			)
			// Same denial reason as the verifier failure above:
			// runbooks treat both as "id_token_verification_failed"
			// for alerting because the operator response is the
			// same (check the IdP signing keys, scope, audience).
			metrics.AccessDenied.WithLabelValues("id_token_verification_failed").Inc()
			writeOAuthError(w, r, http.StatusForbidden, "server_error", "id_token nonce mismatch", codeIDTokenVerificationFailed)
			return
		}

		// /token needs the IdP refresh token to obtain what it forwards.
		// Checked after the id_token is authenticated, so a forged
		// response cannot reach this branch.
		if cbCfg.ForwardIdPToken && oauth2Token.RefreshToken == "" {
			logger.Error("idp_refresh_token_missing",
				zap.String("subject", idToken.Subject),
				zap.String("hint", "the IdP returned no refresh token; grant offline access (e.g. add offline_access to OIDC_EXTRA_SCOPES) or allow refresh tokens for this client"),
			)
			writeOAuthError(w, r, http.StatusBadGateway, "server_error", "identity provider returned no refresh token", codeIdPRefreshTokenMissing)
			return
		}

		var claims struct {
			Sub           string `json:"sub"`
			Email         string `json:"email"`
			EmailVerified *bool  `json:"email_verified"`
			Name          string `json:"name"`
		}
		if err := idToken.Claims(&claims); err != nil {
			logger.Error("id_token_claims_parse_failed", zap.Error(err))
			writeOAuthError(w, r, http.StatusInternalServerError, "server_error", "failed to parse claims", codeIDTokenClaimsUnparsable)
			return
		}

		// L5: an IdP that issues a verified id_token without a `sub` claim
		// is non-compliant (OIDC Core 1.0 §2 REQUIRED), but if we let it
		// through the downstream propagates X-User-Sub="" and any
		// upstream ACL keyed on subject would authorize every caller as
		// the same (empty) principal.
		if claims.Sub == "" {
			metrics.AccessDenied.WithLabelValues("subject_missing").Inc()
			logger.Warn("access_denied_subject_missing", zap.String("email", claims.Email))
			writeOAuthError(w, r, http.StatusForbidden, "access_denied", "id_token is missing the subject claim", codeSubjectMissing)
			return
		}

		groups, _, denial := checkIdentityPolicy(idToken, claims.EmailVerified, cbCfg.GroupsClaim, cbCfg.AllowedGroups, logger, claims.Sub)
		switch denial {
		case denyEmailUnverified:
			logger.Warn("access_denied_email_unverified",
				zap.String("subject", claims.Sub),
				zap.String("email", claims.Email),
			)
			writeOAuthError(w, r, http.StatusForbidden, "access_denied", "email address is not verified", codeEmailNotVerified)
			return
		case denyGroupInvalid:
			logger.Warn("access_denied_group_invalid",
				zap.String("subject", claims.Sub),
			)
			writeOAuthError(w, r, http.StatusForbidden, "access_denied", "group name contains invalid characters", codeGroupInvalid)
			return
		case denyGroup:
			logger.Warn("access_denied_group",
				zap.String("subject", claims.Sub),
				zap.Strings("user_groups", groups),
				zap.Strings("allowed_groups", cbCfg.AllowedGroups),
			)
			// Wire code and metric label differ here, like the email
			// pair: the vocabulary is <subject>_<state> and a bare
			// "group" is the odd one out on a page a user reads. Both
			// pairs are documented in the specs.md error-code table.
			writeOAuthError(w, r, http.StatusForbidden, "access_denied", "user not in any allowed group", codeGroupNotAllowed)
			return
		}

		// H6: propagate the server-minted downstream PKCE pair (if any)
		// into the code so /token can verify it internally when the client
		// itself does not participate in PKCE. session.SvrVerifier is set
		// only when /authorize minted the pair (PKCE_REQUIRED=false AND
		// client omitted code_challenge).
		now := time.Now()
		sc := sealedCode{
			TokenID: uuid.New().String(),
			// FamilyID is the refresh-rotation lineage seed. Minted
			// here so a detected code replay can revoke the entire
			// family of refresh tokens that derived from the first
			// (legitimate) redemption (RFC 6749 §4.1.2 SHOULD).
			FamilyID:      uuid.New().String(),
			ClientID:      session.ClientID,
			RedirectURI:   session.RedirectURI,
			CodeChallenge: session.CodeChallenge,
			Subject:       claims.Sub,
			Email:         claims.Email,
			Name:          claims.Name,
			Groups:        groups,
			ServerPKCE:    session.SvrVerifier != "",
			SvrVerifier:   session.SvrVerifier,
			Typ:           token.PurposeCode,
			Audience:      audience,
			Resource:      session.Resource,
			IssuedAt:      now,
			ExpiresAt:     now.Add(codeTTL),
		}
		if cbCfg.ForwardIdPToken {
			sc.IdPRefreshToken = oauth2Token.RefreshToken
		}

		code, err := tm.SealJSON(sc, token.PurposeCode)
		if err == nil && cbCfg.ForwardIdPToken && !tm.FitsOpenCap(code, token.PurposeCode) {
			// The IdP refresh token pushed the code past its open() cap
			// (usually a very large groups claim on top of it): refuse
			// now rather than issue a code /token cannot open.
			err = token.ErrSealedTooLarge
		}
		if err != nil {
			logger.Error("authorization_code_seal_failed", zap.Error(err))
			writeOAuthError(w, r, http.StatusInternalServerError, "server_error", "internal error", codeCodeSealFailed)
			return
		}

		params := url.Values{"code": {code}}
		if session.OriginalState != "" {
			params.Set("state", session.OriginalState)
		}
		// RFC 9700 §2.1.4 (mix-up defense): include the AS issuer
		// identifier on the authorization response so a client that
		// talks to multiple ASes can verify the response came from the
		// AS it actually sent the request to. Value matches the
		// `issuer` field published in RFC 8414 AS metadata.
		params.Set("iss", audience)
		redirectURL, err := authzResponseURL(session.RedirectURI, params)
		if err != nil {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "malformed redirect_uri", codeRedirectURIMalformed)
			return
		}

		logger.Info("callback_success", zap.String("subject", claims.Sub),
			zap.String("client_id", session.ClientID), zap.String("redirect_uri", logRedirectURI(session.RedirectURI)))
		noStore(w.Header())
		http.Redirect(w, r, redirectURL, http.StatusFound)
	}
}

// redirectAuthzError forwards an RFC 6749 §4.1.2.1 error back to the
// client's registered redirect_uri, carrying the original state so the
// client can correlate, and stripping any fragment (defense-in-depth;
// DCR already rejects fragment-bearing URIs). Used by both the /callback
// IdP-error path AND every /authorize failure that occurs after
// client_id + redirect_uri have been validated — §4.1.2.1 mandates
// redirect (not AS-rendered error) once the redirect target is trusted.
//
// The `iss` parameter is emitted on error redirects too (RFC 9207 §2
// / RFC 9700 §2.1.4): a strict client gates its mix-up defense on
// `iss` being present on EVERY authorization response, not just
// success — omitting it on the error path defeats the defense exactly
// when an attacker would want to inject a forged error from a
// different AS. On a parse failure we fall back to a proxy-hosted error
// response, negotiated like any other — the registered URI went through
// exact-match validation upstream, so a parse error here is an invariant
// violation rather than attacker-controlled input.
func redirectAuthzError(w http.ResponseWriter, r *http.Request, redirectURI, state, errCode, errDesc, audience string) {
	target, err := authzErrorURL(redirectURI, state, errCode, errDesc, audience)
	if err != nil {
		writeOAuthError(w, r, http.StatusBadRequest, errCode, errDesc, codeRedirectURIMalformed)
		return
	}
	noStore(w.Header())
	http.Redirect(w, r, target, http.StatusFound) //nolint:gosec // G710: redirectURI passed exact-match validation against the registered URI upstream
}

// authzErrorURL builds the RFC 6749 §4.1.2.1 error envelope on the
// client's redirect_uri. Split out of redirectAuthzError so POST
// /consent responses can deliver the same envelope through the
// navigation interstitial instead of a 302 — see
// renderNavInterstitial for why a form POST must not answer with a
// cross-origin redirect.
func authzErrorURL(redirectURI, state, errCode, errDesc, audience string) (string, error) {
	params := url.Values{"error": {errCode}, "iss": {audience}}
	if errDesc != "" {
		params.Set("error_description", errDesc)
	}
	if state != "" {
		params.Set("state", state)
	}
	return authzResponseURL(redirectURI, params)
}

// authzResponseURL adds the authorization response parameters to a
// registered redirect_uri. The registered query is kept as written, minus
// the keys this response sets: RFC 6749 §3.1.2 requires it, and decoding
// it with url.ParseQuery drops pairs such as `a=1;b=2` or `a=%zz`.
func authzResponseURL(redirectURI string, params url.Values) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	query := params.Encode()
	if u.RawQuery != "" {
		pieces := slices.DeleteFunc(strings.Split(u.RawQuery, "&"), func(piece string) bool {
			key, _, _ := strings.Cut(piece, "=")
			name, err := url.QueryUnescape(key)
			return err == nil && params.Has(name)
		})
		query = strings.Join(append(pieces, query), "&")
	}
	u.RawQuery = escapeQueryBytes(query)
	// Registration refuses fragments; cleared again so a regression there
	// cannot move code or state into the fragment.
	u.Fragment = ""
	u.RawFragment = ""
	return u.String(), nil
}

// escapeQueryBytes percent-encodes the bytes RFC 3986 §3.4 does not allow
// in a query. Every "%" is left alone, valid escape or not.
func escapeQueryBytes(q string) string {
	var b strings.Builder
	for i := range len(q) {
		c := q[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~!$&'()*+,;=:@/?%", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// Sign-in rules an id_token can fail; the values are the
// mcp_auth_access_denied_total reason labels.
const (
	denyEmailUnverified = "email_unverified"
	denyGroupInvalid    = "group_invalid"
	denyGroup           = "group"
)

// checkIdentityPolicy applies the sign-in policy to a verified id_token
// and counts the denial; "" means admitted. The single copy for
// /callback and the forwarding-mode refresh: a rule added here binds
// both. Callers log and answer in their own status.
func checkIdentityPolicy(idToken *oidc.IDToken, emailVerified *bool, groupsClaim string, allowedGroups []string, logger *zap.Logger, subject string) (groups []string, hasGroupsClaim bool, denial string) {
	// Reject IdP-unverified emails: a user who self-signs up with someone
	// else's email at the IdP would have it forwarded as X-User-Email to
	// an upstream that may authorize by email. An absent claim is
	// accepted — some IdPs do not emit it. Before the groups are read, so
	// this denial logs and counts nothing about them.
	if emailVerified != nil && !*emailVerified {
		metrics.AccessDenied.WithLabelValues(denyEmailUnverified).Inc()
		return nil, false, denyEmailUnverified
	}
	groups, hasGroupsClaim = groupsFromIDToken(idToken, groupsClaim, logger, subject)
	switch {
	// M12: "," splits into two groups at the X-User-Groups parser;
	// "\r" "\n" "\x00" smuggle headers and log lines.
	case !validGroupNames(groups):
		denial = denyGroupInvalid
	case len(allowedGroups) > 0 && !hasOverlap(groups, allowedGroups):
		denial = denyGroup
	}
	if denial != "" {
		metrics.AccessDenied.WithLabelValues(denial).Inc()
	}
	return groups, hasGroupsClaim, denial
}

// groupsFromIDToken extracts groups from the configured flat claim and
// reports whether the claim is present. A non-[]string shape (e.g. IdP
// emits a space-separated string, or a nested object) is treated as "no
// groups" — ignoring the unmarshal error lets the group allowlist make
// the final call instead of failing the login on a shape mismatch we
// can't reason about.
//
// When the shape is wrong AND ALLOWED_GROUPS is enforced, every login
// will be denied — an IdP-format change (a new scope layout, a schema
// migration) would silently mass-lockout users with only a single
// `group` denial counter to go on. We emit at Warn with a dedicated
// reason so the denial is visible without enabling id_token debug
// logging, and increment a dedicated counter so operators can alert on
// the transition instead of having to spot a spike in `group` denials.
func groupsFromIDToken(idToken *oidc.IDToken, claimName string, logger *zap.Logger, subject string) ([]string, bool) {
	if claimName == "" {
		return nil, false
	}
	var raw map[string]json.RawMessage
	if err := idToken.Claims(&raw); err != nil {
		return nil, false
	}
	v, ok := raw[claimName]
	if !ok {
		return nil, false
	}
	var groups []string
	if err := json.Unmarshal(v, &groups); err != nil {
		// Distinct counter: the user is admitted with empty groups —
		// this is NOT a denial. Sharing the AccessDenied counter would
		// conflate IdP shape drift with real auth-policy denials and
		// double-count when the empty-groups admit later trips an
		// AllowedGroups mismatch.
		metrics.GroupsClaimShapeMismatch.Inc()
		logger.Warn("groups_claim_shape_mismatch",
			zap.String("claim", claimName),
			zap.String("subject", subject),
			zap.Error(err),
		)
	}
	// On a shape mismatch json.Unmarshal may have filled part of the
	// slice; returned as-is, exactly as /callback always behaved.
	return groups, true
}

// validGroupNames reports whether every group name is free of the
// X-User-Groups delimiter "," and of "\r", "\n", "\x00" (M12).
func validGroupNames(groups []string) bool {
	for _, g := range groups {
		if strings.ContainsAny(g, ",\r\n\x00") {
			return false
		}
	}
	return true
}
