package handlers

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/babs/mcp-auth-proxy/config"
	"github.com/babs/mcp-auth-proxy/metrics"
	"github.com/babs/mcp-auth-proxy/replay"
	"github.com/babs/mcp-auth-proxy/token"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/time/rate"
)

const accessTokenTTL = 1 * time.Hour

// refreshFamilyMarkerTTL is fixed at the REFRESH_TOKEN_TTL cap so a
// family revocation outlives every token of the lineage, including
// those minted under a longer TTL than the current one.
const refreshFamilyMarkerTTL = config.MaxRefreshTokenTTL

// Token handles POST /token (authorization_code and refresh_token grants).
// TokenConfig holds optional dependencies and tunables for the
// /token handler. Replaces the old positional signature so future
// knobs (refresh-rate-grace, etc.) don't keep breaking the call
// site.
type TokenConfig struct {
	// RefreshRaceGrace, when > 0, treats a refresh-claim collision
	// inside this window as a benign concurrent submit (parallel
	// tab refresh, slow-network double-submit) and returns 429
	// `refresh_concurrent_submit` without revoking the family.
	// Outside the window the prior strict "every collision revokes"
	// behavior applies. Set to 0 to disable.
	RefreshRaceGrace time.Duration

	// ForwardIdPToken (UPSTREAM_FORWARD_IDP_TOKEN) mints access tokens
	// that carry the user's IdP access token, obtained by redeeming the
	// IdP refresh token sealed in the code or refresh token. Requires
	// IdPRefresher.
	ForwardIdPToken bool
	// IdPRefresher redeems IdP refresh tokens in forwarding mode.
	IdPRefresher *IdPRefresher
	// IdPExchangeLimiter throttles the IdP refresh calls; the same
	// bucket as /callback, so IDP_EXCHANGE_* bounds every proxy → IdP
	// token-endpoint call. nil = unthrottled.
	IdPExchangeLimiter *rate.Limiter
	// VerifyIDToken verifies the id_token the IdP returns on a refresh
	// in forwarding mode (same verifier as /callback). Required when
	// ForwardIdPToken is set.
	VerifyIDToken verifyIDTokenFunc
	// GroupsClaim and AllowedGroups mirror CallbackConfig: a verified
	// refresh id_token re-applies the same identity policy as sign-in.
	GroupsClaim   string
	AllowedGroups []string
	// RedirectURIsExtra (REDIRECT_URIS_EXTRA) and RedirectURIsAllowlist
	// (REDIRECT_URIS_ALLOWLIST) are re-checked on both grants, so
	// narrowing either ends, within one access-token lifetime, the
	// sessions whose redirect URI it no longer admits.
	RedirectURIsExtra     config.RedirectAllowlist
	RedirectURIsAllowlist config.WebRedirectAllowlist
	// CIMDEnabled admits https URL client_ids (Client ID Metadata
	// Documents). A bool, not the resolver: /token never fetches, the
	// sealed code or refresh already pins the URL.
	CIMDEnabled bool
	// CIMDAllowedHosts (CIMD_ALLOWED_HOSTS) is re-checked on both grants,
	// like the redirect lists: narrowing it ends the sessions of clients
	// published outside it.
	CIMDAllowedHosts config.CIMDHostAllowlist
	// RefreshTokenTTL (REFRESH_TOKEN_TTL) is the sliding refresh-token
	// lifetime, re-armed at every rotation. ≤ 0 means
	// config.DefaultRefreshTokenTTL, so a zero TokenConfig never mints
	// already-expired tokens.
	RefreshTokenTTL time.Duration
	// RefreshFamilyMaxAge (REFRESH_FAMILY_MAX_AGE) caps a lineage's age
	// from FamilyIssuedAt; ≤ 0 disables.
	RefreshFamilyMaxAge time.Duration
}

// idpClaimReleaseTimeout bounds the release of a single-use claim after
// a transient IdP failure. Detached from the request context: a client
// that hung up mid-refresh still deserves a retry that is not read as
// a replay.
const idpClaimReleaseTimeout = 2 * time.Second

// audience binds issued tokens to a specific proxy deployment; revokeBefore
// is the bulk-revocation cutoff applied to refresh tokens (the access-token
// path is enforced separately by middleware/auth.go). replayStore, when
// non-nil, enforces single-use authorization codes AND refresh token
// rotation with reuse detection across replicas; when nil, the handler
// retains stateless behavior (codes/refresh tokens unique, audience-bound
// and expiry-checked but not single-use).
func Token(tm *token.Manager, logger *zap.Logger, audience string, revokeBefore time.Time, replayStore replay.Store, cfg TokenConfig, resourceURIs ...string) http.HandlerFunc {
	if cfg.ForwardIdPToken && (cfg.IdPRefresher == nil || cfg.VerifyIDToken == nil) {
		// Wiring bug, not a runtime condition: fail at startup instead
		// of answering every grant with a nil dereference.
		panic("handlers.Token: ForwardIdPToken requires an IdPRefresher and a VerifyIDToken")
	}
	if cfg.RefreshTokenTTL <= 0 {
		cfg.RefreshTokenTTL = config.DefaultRefreshTokenTTL
	}
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)

		// RFC 6749 §3.2 requires token-endpoint parameters to be sent
		// in the request body (application/x-www-form-urlencoded). A
		// query string on /token is either a spec violation or a
		// credential-leak risk: codes and refresh tokens would appear
		// in access logs, browser history, Referer headers, and any
		// intermediary cache. Reject the request outright rather than
		// silently accepting via r.ParseForm merging both sources
		// into r.Form.
		if r.URL.RawQuery != "" {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "token endpoint parameters must be in the request body, not the URL query")
			return
		}

		// RFC 6749 §5.2 / §3.2.1: this AS publishes
		// token_endpoint_auth_methods_supported=["none"] and DCR
		// only accepts "none" — there is no client-secret credential
		// the bearer middleware would accept here. Silently ignoring
		// an Authorization attempt would let a confused client
		// believe its Basic / Bearer secret was honoured. Reject
		// explicitly with `invalid_client` and a 401 challenge, in
		// the scheme the client used (§5.2), so the client can
		// correct its wiring before relying on a non-authenticated
		// path.
		if r.Header.Get("Authorization") != "" {
			w.Header().Set("WWW-Authenticate", authScheme(r.Header.Get("Authorization"))+` realm="token", error="invalid_client", error_description="this token endpoint does not authenticate clients (token_endpoint_auth_method=none); remove the Authorization header"`)
			writeOAuthError(w, r, http.StatusUnauthorized, "invalid_client", "this token endpoint does not authenticate clients (token_endpoint_auth_method=none); remove the Authorization header")
			return
		}

		if err := r.ParseForm(); err != nil {
			// Distinguish a body that exceeded MaxBodySize (1 MB
			// cap) from a structurally-malformed body, so a client
			// log observer can tell "I posted too much" from "I
			// posted garbage". RFC 6749 §5.2 has no dedicated code
			// for either; "invalid_request" is correct in both
			// cases — we just sharpen the description.
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeOAuthError(w, r, http.StatusRequestEntityTooLarge, "invalid_request", "request body exceeds the 1 MB cap")
				return
			}
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "malformed form body")
			return
		}
		dropEmptyParams(r.Form)
		if rejectRepeatedParams(w, r, r.Form,
			"grant_type",
			"code",
			"redirect_uri",
			"client_id",
			"code_verifier",
			"refresh_token",
		) {
			return
		}

		// CIMD draft -03 §5: a client offering both none and private_key_jwt
		// must not mistake an ignored assertion for successful authentication.
		if cfg.CIMDEnabled && isCIMDClientID(r.Form.Get("client_id")) && (r.Form.Has("client_assertion") ||
			r.Form.Has("client_assertion_type") || r.Form.Has("client_secret")) {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_client", "CIMD clients must omit client authentication parameters")
			return
		}

		// RFC 8707 §2.2: `resource` MAY appear on a /token request; if
		// present it MUST be validated. We are both AS and RS, so the
		// only valid value is our own baseURL. Checked once here before
		// grant-type dispatch so both authorization_code and
		// refresh_token paths enforce it uniformly.
		if resources, ok := r.Form["resource"]; ok {
			for _, res := range resources {
				if !matchAnyResource(res, append([]string{audience}, resourceURIs...)) {
					writeOAuthError(w, r, http.StatusBadRequest, "invalid_target", "resource does not identify this authorization server")
					return
				}
			}
		}

		grantType := r.FormValue("grant_type")

		switch grantType {
		case "authorization_code":
			handleAuthorizationCode(w, r, tm, logger, audience, revokeBefore, replayStore, cfg)
		case "refresh_token":
			handleRefreshToken(w, r, tm, logger, audience, revokeBefore, replayStore, cfg)
		default:
			writeOAuthError(w, r, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
		}
	}
}

func handleAuthorizationCode(w http.ResponseWriter, r *http.Request, tm *token.Manager, logger *zap.Logger, audience string, revokeBefore time.Time, replayStore replay.Store, cfg TokenConfig) {
	codeStr := r.FormValue("code")
	redirectURI := r.FormValue("redirect_uri")
	clientIDStr := r.FormValue("client_id")
	codeVerifier := r.FormValue("code_verifier")

	if codeStr == "" || clientIDStr == "" {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "missing required parameters")
		return
	}

	// RFC 7636 §4.1: code_verifier = 43*128unreserved.
	if codeVerifier != "" && !validPKCEValue(codeVerifier) {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "code_verifier must be 43-128 unreserved characters")
		return
	}

	var code sealedCode
	if err := tm.OpenJSON(codeStr, &code, token.PurposeCode); err != nil {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
		return
	}

	if code.Typ != token.PurposeCode {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
		return
	}

	if code.Audience != audience {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "authorization code bound to a different audience")
		return
	}

	if time.Now().After(code.ExpiresAt) {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "authorization code expired")
		return
	}

	if !revokeBefore.IsZero() {
		issuedAt := code.IssuedAt
		if issuedAt.IsZero() {
			issuedAt = code.ExpiresAt.Add(-codeTTL)
		}
		if issuedAt.Before(revokeBefore) {
			logger.Debug("authorization_code_revoked_iat_cutoff",
				zap.Time("issued_at", issuedAt),
				zap.Time("revoke_before", revokeBefore),
			)
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "authorization code expired")
			return
		}
	}

	client := openAndValidateClient(w, r, tm, logger, clientIDStr, audience, cfg)
	if client == nil {
		return
	}

	if client.ID != code.ClientID {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}

	// OAuth 2.1 §10.2: an OAuth 2.1 client no longer sends redirect_uri
	// here. Only its own PKCE proof can replace the RFC 6749 §4.1.3 check.
	if redirectURI == "" && (code.CodeChallenge == "" || code.ServerPKCE) {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "missing required parameters")
		return
	}
	if redirectURI != "" && code.RedirectURI != redirectURI {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}

	// Before the single-use claim below, so a refused code burns nothing.
	if cause := registeredRedirectCheck(code.RedirectURI, cfg.RedirectURIsExtra, cfg.RedirectURIsAllowlist); cause != nil {
		denyGrantNotAllowlisted(w, r, logger, client, "authorization_code", code.RedirectURI, cause)
		return
	}

	// Every code must carry a TokenID (single-use key for the replay store)
	// AND a FamilyID (seed for the refresh-rotation lineage, used to
	// revoke the whole family on code reuse per RFC 6749 §4.1.2).
	// Mirrors the refresh-side invariant (C2): reject upfront so the
	// replay / revocation guards below cannot silently no-op if a future
	// code path forgets to populate either field at seal time.
	if code.TokenID == "" || code.FamilyID == "" {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "authorization code missing token id or family id")
		return
	}

	// RFC 9700 §4.8.2, PKCE downgrade: a client that sent no
	// code_challenge (none sealed, or the server-side pair below) must not
	// present a code_verifier. invalid_request per OAuth 2.1 §3.2.4.
	if codeVerifier != "" && (code.ServerPKCE || code.CodeChallenge == "") {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "code_verifier supplied but code was issued without a code_challenge")
		return
	}

	// PKCE verification: required if code_challenge was set during /authorize.
	//
	// H6: when the proxy minted the downstream PKCE pair itself
	// (code.ServerPKCE) because PKCE_REQUIRED=false and the client omitted
	// code_challenge, the client sends no code_verifier either (checked
	// above). In that case we substitute the server-side verifier stored on
	// the code — the check is a plumbing invariant, not a client-anchored
	// proof, but pairing it with single-use code enforcement (replay store,
	// C3) still blocks an intercepted code from being redeemed twice.
	if code.CodeChallenge != "" {
		effectiveVerifier := codeVerifier
		if code.ServerPKCE {
			effectiveVerifier = code.SvrVerifier
		}
		if effectiveVerifier == "" {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "code_verifier is required")
			return
		}
		if !VerifyPKCE(effectiveVerifier, code.CodeChallenge) {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}
	}

	// A code minted before forwarding was switched on carries no IdP
	// refresh token: nothing to forward, the user signs in again.
	// Checked before the single-use claim, so it burns nothing.
	if cfg.ForwardIdPToken && code.IdPRefreshToken == "" {
		metrics.AccessDenied.WithLabelValues("idp_token_missing").Inc()
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "authorization code carries no identity provider token", codeIdPTokenMissing)
		return
	}

	// Enforce single-use (RFC 6749 §4.1.2). The claim happens AFTER all other
	// validations so that a malformed retry by the legitimate client does not
	// burn the code. Claim TTL matches the remaining code lifetime so the
	// record expires naturally once replay is no longer possible. TokenID is
	// guaranteed non-empty by the upfront check above.
	claimKey := replay.NamespacedKey("authz_code", code.TokenID)
	if replayStore != nil {
		remaining := max(time.Until(code.ExpiresAt), time.Second)
		if err := replayStore.ClaimOnce(r.Context(), claimKey, remaining); err != nil {
			if errors.Is(err, replay.ErrAlreadyClaimed) {
				// RFC 6749 §4.1.2: "If an authorization code is used
				// more than once, the authorization server MUST deny
				// the request and SHOULD revoke (when possible) all
				// tokens previously issued based on that authorization
				// code." Revoke the refresh family seeded by this code
				// so whoever redeemed it first cannot keep rotating.
				familyKey := replay.NamespacedKey("refresh_family_revoked", code.FamilyID)
				if mErr := replayStore.Mark(r.Context(), familyKey, refreshFamilyMarkerTTL); mErr != nil {
					// Log and continue — failing the code-replay
					// rejection is strictly worse than proceeding
					// without the family revocation.
					logger.Error("refresh_family_revoke_failed",
						zap.String("family_id", code.FamilyID),
						zap.Error(mErr),
					)
				}
				metrics.ReplayDetected.WithLabelValues("code").Inc()
				logger.Warn("authorization_code_replay",
					zap.String("token_id", code.TokenID),
					zap.String("family_id", code.FamilyID),
					zap.String("subject", code.Subject),
					zap.String("client_id", client.ID),
				)
				writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "authorization code already used", codeCodeReplay)
				return
			}
			// Fail closed on backend errors — do not issue tokens against an
			// uncertain replay-state result. Surfaces the
			// `replay_store_unavailable` reason on the same denial counter
			// the runbook tells operators to alert on (a Redis outage hits
			// both the code and refresh paths under load).
			logger.Error("replay_store_error", zap.String("op", "claim_authz_code"), zap.Error(err))
			metrics.AccessDenied.WithLabelValues("replay_store_unavailable").Inc()
			retryAfterReplayStore(w.Header())
			writeOAuthError(w, r, http.StatusServiceUnavailable, "server_error", "replay store unavailable", codeReplayStoreUnavailable)
			return
		}
	}

	tokens, ok := redeemIdPRefresh(w, r, cfg, logger, replayStore, claimKey, code.IdPRefreshToken, code.Subject, client.ID)
	if !ok {
		return
	}
	idp, idpRefreshToken := tokens.forSealing(code.IdPRefreshToken)

	accessToken, claims, err := issueAccessToken(tm, cfg.ForwardIdPToken, audience, code.Subject, code.Email, client.ID, code.Groups, code.Resource, idp)
	if err != nil {
		logger.Error("token_issue_failed", zap.Error(err))
		writeIssueFailure(w, r, cfg.ForwardIdPToken)
		return
	}

	now := time.Now()
	refresh := sealedRefresh{
		TokenID: uuid.New().String(),
		// Inherit the code's FamilyID so a later code-reuse detection
		// can revoke every refresh descended from this redemption
		// (RFC 6749 §4.1.2). A fresh UUID here would orphan the
		// lineage from the code that spawned it.
		FamilyID: code.FamilyID,
		Subject:  code.Subject,
		Email:    code.Email,
		Groups:   code.Groups,
		ClientID: client.ID,
		Typ:      token.PurposeRefresh,
		Audience: audience,
		// Resource carries the RFC 8707 binding from the code to
		// every descendant access + refresh in the lineage. Once
		// minted at /authorize the binding is invariant for the
		// life of the family.
		Resource:         code.Resource,
		RedirectURIIndex: slices.IndexFunc(client.RedirectURIs, func(uri string) bool { return redirectURIMatches(code.RedirectURI, uri) }) + 1,
		RedirectURI:      cimdRefreshRedirectURI(client.ID, code.RedirectURI),
		IssuedAt:         now,
		// FamilyIssuedAt is set ONCE here at code redemption and
		// inherited unchanged by every rotation. REVOKE_BEFORE is
		// compared against this stamp so a steadily rotating
		// attacker cannot outlive a bulk revocation by pushing
		// IssuedAt forward on every refresh.
		FamilyIssuedAt:  now,
		ExpiresAt:       now.Add(cfg.RefreshTokenTTL),
		IdPRefreshToken: idpRefreshToken,
	}
	refreshToken, err := sealRefreshToken(tm, cfg.ForwardIdPToken, refresh)
	if err != nil {
		logger.Error("refresh_token_seal_failed", zap.Error(err))
		writeRefreshSealFailure(w, r, cfg.ForwardIdPToken)
		return
	}

	metrics.TokensIssued.WithLabelValues("authorization_code").Inc()
	logger.Info("token_issued", zap.String("subject", code.Subject), zap.String("client_id", client.ID))

	// RFC 6749 §5.1: token responses must not be cached. Pragma is HTTP/1.0
	// legacy but still explicitly required by the spec.
	noStore(w.Header())
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    expiresIn(claims, cfg.ForwardIdPToken),
		"refresh_token": refreshToken,
	})
}

func handleRefreshToken(w http.ResponseWriter, r *http.Request, tm *token.Manager, logger *zap.Logger, audience string, revokeBefore time.Time, replayStore replay.Store, cfg TokenConfig) {
	refreshTokenStr := r.FormValue("refresh_token")
	clientIDStr := r.FormValue("client_id")

	if refreshTokenStr == "" || clientIDStr == "" {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "missing required parameters")
		return
	}

	var refresh sealedRefresh
	if err := tm.OpenJSON(refreshTokenStr, &refresh, token.PurposeRefresh); err != nil {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "invalid or expired refresh token")
		return
	}

	if refresh.Typ != token.PurposeRefresh {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "invalid or expired refresh token")
		return
	}

	// C2: every refresh must carry both a FamilyID (lineage for reuse
	// detection) and a TokenID (single-use key within the lineage). Empty
	// either side makes the replay guard at line below a silent no-op, so
	// we reject upfront — belt-and-braces against any future code path
	// that forgets to populate both fields at seal time.
	if refresh.FamilyID == "" || refresh.TokenID == "" {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refresh token missing family or id")
		return
	}

	if refresh.Audience != audience {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refresh token bound to a different audience")
		return
	}

	// Bulk revocation: reject refresh tokens whose family was first
	// issued before the cutoff. Comparing against FamilyIssuedAt
	// (not IssuedAt) closes a quiet-rotation bypass: every rotation
	// pushes IssuedAt forward, so a comparison against IssuedAt let
	// an attacker who keeps rotating a stolen refresh outlive
	// REVOKE_BEFORE indefinitely. FamilyIssuedAt is minted once at
	// code redemption and inherited unchanged across the lineage,
	// so the cutoff catches the whole family.
	//
	// Legacy refresh tokens sealed before FamilyIssuedAt existed
	// carry a zero value; fall back to IssuedAt for them so a
	// rolling deploy doesn't immediately invalidate active sessions
	// — the next rotation populates FamilyIssuedAt.
	cutoffStamp := refresh.FamilyIssuedAt
	if cutoffStamp.IsZero() {
		cutoffStamp = refresh.IssuedAt
	}
	if !revokeBefore.IsZero() && cutoffStamp.Before(revokeBefore) {
		logger.Debug("refresh_token_revoked_iat_cutoff",
			zap.Time("family_issued_at", cutoffStamp),
			zap.Time("revoke_before", revokeBefore),
		)
		// Distinct description AND code from the family-revocation
		// rejection below: same words for both would leave an operator
		// unable to tell a bulk cutoff from reuse detection.
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refresh token revoked by the configured cutoff", codeRefreshRevokedCutoff)
		return
	}

	if time.Now().After(refresh.ExpiresAt) {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refresh token expired")
		return
	}

	// Before the claim, so a lineage ended by policy neither burns its
	// claim nor revokes its family; same stamp as the cutoff above.
	if cfg.RefreshFamilyMaxAge > 0 && time.Since(cutoffStamp) > cfg.RefreshFamilyMaxAge {
		logger.Info("refresh_token_family_max_age",
			zap.String("subject", refresh.Subject),
			zap.String("family_id", refresh.FamilyID),
			zap.Time("family_issued_at", cutoffStamp),
			zap.String("max_age", cfg.RefreshFamilyMaxAge.String()),
		)
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refresh token family exceeded its maximum age", codeRefreshFamilyMaxAge)
		return
	}

	client := openAndValidateClient(w, r, tm, logger, clientIDStr, audience, cfg)
	if client == nil {
		return
	}

	if client.ID != refresh.ClientID {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}

	// Before the family claim, so a refused refresh burns nothing.
	if refused, cause := refreshRedirectCheck(&refresh, client, cfg); cause != nil {
		denyGrantNotAllowlisted(w, r, logger, client, "refresh_token", refused, cause)
		return
	}

	// A refresh token minted before forwarding was switched on carries
	// no IdP refresh token: nothing to renew, the user signs in again.
	// Checked before the single-use claim, so it burns nothing.
	if cfg.ForwardIdPToken && refresh.IdPRefreshToken == "" {
		metrics.AccessDenied.WithLabelValues("idp_token_missing").Inc()
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refresh token carries no identity provider token", codeIdPTokenMissing)
		return
	}

	// Refresh rotation with reuse detection (RFC 6749 §10.4 / OAuth 2.1 §4.3.1).
	// Only active when a replay store is wired — the stateless fallback keeps
	// the original behavior (rotation without reuse detection).
	//
	// Invariants enforced atomically by ClaimOrCheckFamily (M4 — collapsing
	// the prior Exists+ClaimOnce pair into one round trip closes a TOCTOU
	// window where a Redis read routed to a lagging replica allowed one extra
	// rotation against a freshly-revoked family):
	//   1. Family revoked → every sibling of a reused refresh is rejected.
	//   2. TokenID single-use → a refresh already rotated once (legitimately)
	//      cannot be rotated again. A second claim on the same TokenID is the
	//      signal that the token was leaked.
	claimKey := replay.NamespacedKey("refresh", refresh.TokenID)
	if replayStore != nil {
		familyKey := replay.NamespacedKey("refresh_family_revoked", refresh.FamilyID)
		claimTTL := max(time.Until(refresh.ExpiresAt), time.Second)
		// ClaimOrCheckFamily runs check + claim + on-reuse-revocation
		// as a single linearizable operation. When alreadyClaimed is
		// true the family is ALREADY revoked atomically inside the
		// store; the handler does not need (and must not attempt) a
		// separate Mark — doing so would reintroduce the fail-open
		// path a client cancel could cut short.
		revoked, racing, alreadyClaimed, err := replayStore.ClaimOrCheckFamily(r.Context(), familyKey, claimKey, claimTTL, refreshFamilyMarkerTTL, cfg.RefreshRaceGrace)
		if err != nil {
			logger.Error("replay_store_error", zap.String("op", "claim_refresh_family"), zap.Error(err))
			metrics.AccessDenied.WithLabelValues("replay_store_unavailable").Inc()
			retryAfterReplayStore(w.Header())
			writeOAuthError(w, r, http.StatusServiceUnavailable, "server_error", "replay store unavailable", codeReplayStoreUnavailable)
			return
		}
		if revoked {
			metrics.AccessDenied.WithLabelValues("refresh_family_revoked").Inc()
			logger.Warn("refresh_token_family_revoked",
				zap.String("family_id", refresh.FamilyID),
				zap.String("subject", refresh.Subject),
				zap.String("client_id", client.ID),
			)
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refresh token revoked", codeRefreshFamilyRevoked)
			return
		}
		if racing {
			// Benign concurrent submit within the grace window —
			// parallel-tab refresh, double-submit on slow network.
			// Family is NOT revoked. 429 with a dedicated error_code
			// lets a client distinguish a race (retry-friendly) from
			// real reuse (don't retry, re-auth) without learning
			// anything an attacker doesn't already know.
			metrics.AccessDenied.WithLabelValues("refresh_concurrent_submit").Inc()
			logger.Info("refresh_token_concurrent_submit",
				zap.String("token_id", refresh.TokenID),
				zap.String("family_id", refresh.FamilyID),
				zap.String("subject", refresh.Subject),
				zap.String("client_id", client.ID),
			)
			// Retry-After matches the default grace window so a
			// well-behaved client retries roughly when the legit
			// peer's new refresh has had time to land in shared
			// storage. The exact value is conservative; clients
			// MAY retry sooner if they observe the new refresh.
			//
			// Fixed, unlike the jittered replay-store and IdP-exchange
			// helpers: this rejection is scoped to one token family's
			// two racing peers, not to a population every replica is
			// rejecting at once, so there is no herd to desynchronise —
			// and spreading it past the grace window would only delay
			// the retry that is meant to land just after it.
			w.Header().Set("Retry-After", "2")
			writeOAuthError(w, r, http.StatusTooManyRequests, "invalid_grant", "refresh token concurrent submit; the legitimate peer is rotating, retry after the new refresh lands", codeRefreshConcurrent)
			return
		}
		if alreadyClaimed {
			metrics.ReplayDetected.WithLabelValues("refresh").Inc()
			logger.Warn("refresh_token_reuse_detected",
				zap.String("token_id", refresh.TokenID),
				zap.String("family_id", refresh.FamilyID),
				zap.String("subject", refresh.Subject),
				zap.String("client_id", client.ID),
			)
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refresh token reuse detected — family revoked", codeRefreshReuse)
			return
		}
	}

	// Forwarding mode renews the IdP tokens on every rotation. It runs
	// after the cutoff, family and reuse checks above, so a revoked or
	// replayed refresh token never reaches the IdP.
	email, groups := refresh.Email, refresh.Groups
	tokens, ok := redeemIdPRefresh(w, r, cfg, logger, replayStore, claimKey, refresh.IdPRefreshToken, refresh.Subject, client.ID)
	if !ok {
		return
	}
	if tokens != nil {
		if email, groups, ok = refreshIdentity(w, r, cfg, logger, tokens.IDToken, &refresh); !ok {
			return
		}
	}
	idp, idpRefreshToken := tokens.forSealing(refresh.IdPRefreshToken)

	accessToken, claims, err := issueAccessToken(tm, cfg.ForwardIdPToken, audience, refresh.Subject, email, client.ID, groups, refresh.Resource, idp)
	if err != nil {
		logger.Error("token_refresh_issue_failed", zap.Error(err))
		writeIssueFailure(w, r, cfg.ForwardIdPToken)
		return
	}

	// The rotated refresh inherits the FamilyID so reuse detection spans the
	// entire lineage; a fresh TokenID makes it single-use on its own. Empty
	// FamilyID was rejected upfront (C2), so the field is always set here.
	// Resource and FamilyIssuedAt are also inherited verbatim — once bound
	// at /authorize the RFC 8707 resource and the family-origin stamp are
	// invariant for the life of the family. Legacy refreshes sealed without
	// FamilyIssuedAt seed it from IssuedAt on the first rotation so the
	// REVOKE_BEFORE invariant tightens forward as sessions rotate.
	now := time.Now()
	familyIssuedAt := refresh.FamilyIssuedAt
	if familyIssuedAt.IsZero() {
		familyIssuedAt = refresh.IssuedAt
	}
	newRefresh := sealedRefresh{
		TokenID:          uuid.New().String(),
		FamilyID:         refresh.FamilyID,
		Subject:          refresh.Subject,
		Email:            email,
		Groups:           groups,
		ClientID:         client.ID,
		Typ:              token.PurposeRefresh,
		Audience:         audience,
		Resource:         refresh.Resource,
		RedirectURIIndex: refresh.RedirectURIIndex,
		RedirectURI:      refresh.RedirectURI,
		IssuedAt:         now,
		FamilyIssuedAt:   familyIssuedAt,
		ExpiresAt:        now.Add(cfg.RefreshTokenTTL),
		IdPRefreshToken:  idpRefreshToken,
	}
	newRefreshToken, err := sealRefreshToken(tm, cfg.ForwardIdPToken, newRefresh)
	if err != nil {
		logger.Error("refresh_token_reseal_failed", zap.Error(err))
		writeRefreshSealFailure(w, r, cfg.ForwardIdPToken)
		return
	}

	metrics.TokensIssued.WithLabelValues("refresh_token").Inc()
	logger.Info("token_refreshed", zap.String("subject", refresh.Subject), zap.String("client_id", client.ID),
		zap.Strings("redirect_uris", logRedirectURIs(refreshRedirectURIs(&refresh, client))))

	// RFC 6749 §5.1: token responses must not be cached. Pragma is HTTP/1.0
	// legacy but still explicitly required by the spec.
	noStore(w.Header())
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    expiresIn(claims, cfg.ForwardIdPToken),
		"refresh_token": newRefreshToken,
	})
}

// VerifyPKCE checks that SHA256(verifier) base64url-encoded matches the challenge.
// Uses constant-time comparison to prevent timing side-channel attacks.
func VerifyPKCE(verifier, challenge string) bool {
	h := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(h[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// ComputePKCEChallenge computes the S256 challenge from a verifier.
func ComputePKCEChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// authScheme returns the scheme of an Authorization value, for the
// matching challenge RFC 6749 §5.2 requires. Basic when there is none: a
// value without a space may be a bare credential, which must not be echoed.
func authScheme(authorization string) string {
	scheme, _, ok := strings.Cut(authorization, " ")
	if !ok || scheme == "" || strings.ContainsFunc(scheme, func(c rune) bool {
		// RFC 9110 §5.6.2 tchar.
		return (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && !strings.ContainsRune("!#$%&'*+-.^_`|~", c)
	}) {
		return "Basic"
	}
	return scheme
}

func validPKCEValue(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z',
			c >= 'a' && c <= 'z',
			c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~':
			continue
		default:
			return false
		}
	}
	return true
}

// issueAccessToken mints the access token for either mode. Forwarding
// mode seals the IdP access token in and may shorten the lifetime to
// the IdP token's own.
func issueAccessToken(tm *token.Manager, forward bool, audience, subject, email, clientID string, groups []string, resource string, idp token.IdPToken) (string, *token.Claims, error) {
	if forward {
		return tm.IssueWithIdPToken(audience, subject, email, clientID, groups, accessTokenTTL, resource, idp)
	}
	return tm.Issue(audience, subject, email, clientID, groups, accessTokenTTL, resource)
}

// writeIssueFailure answers a failure to mint tokens. In forwarding mode
// the IdP refresh token is already redeemed, so the client's token is
// dead: 400 invalid_grant, because a 5xx would invite a retry that reads
// as a replay.
func writeIssueFailure(w http.ResponseWriter, r *http.Request, forward bool) {
	if forward {
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "failed to issue token; sign in again", codeTokenIssueFailed)
		return
	}
	writeOAuthError(w, r, http.StatusInternalServerError, "server_error", "failed to issue token", codeTokenIssueFailed)
}

// sealRefreshToken seals a refresh token. In forwarding mode it refuses one
// that would not pass its own open() cap: it could never be redeemed.
func sealRefreshToken(tm *token.Manager, forward bool, sr sealedRefresh) (string, error) {
	sealed, err := tm.SealJSON(sr, token.PurposeRefresh)
	if err == nil && forward && !tm.FitsOpenCap(sealed, token.PurposeRefresh) {
		err = token.ErrSealedTooLarge
	}
	return sealed, err
}

// errCIMDRefreshNoRedirect is the cause when a Client ID Metadata
// Document session's refresh token carries no redirect URI.
var errCIMDRefreshNoRedirect = errors.New("refresh token carries no redirect URI")

// refreshRedirectURIs returns the redirect URI the session's code was
// issued for, or every registered URI when the token records none.
func refreshRedirectURIs(refresh *sealedRefresh, client *sealedClient) []string {
	if refresh.RedirectURI != "" {
		return []string{refresh.RedirectURI}
	}
	if isCIMDClientID(client.ID) {
		return nil
	}
	if i := refresh.RedirectURIIndex; i >= 1 && i <= len(client.RedirectURIs) {
		return client.RedirectURIs[i-1 : i]
	}
	return client.RedirectURIs
}

// refreshRedirectCheck returns the first of refreshRedirectURIs the lists
// no longer admit, and why: a listed sibling must not keep alive a session
// obtained through an unlisted URI.
func refreshRedirectCheck(refresh *sealedRefresh, client *sealedClient, cfg TokenConfig) (string, error) {
	// A CIMD client has no registered list at /token, so an empty set
	// would pass vacuously: the URI is sealed at redemption, and its
	// absence is a defect to refuse, not a legacy token to admit.
	if refresh.RedirectURI == "" && isCIMDClientID(client.ID) {
		return "", errCIMDRefreshNoRedirect
	}
	for _, uri := range refreshRedirectURIs(refresh, client) {
		if err := registeredRedirectCheck(uri, cfg.RedirectURIsExtra, cfg.RedirectURIsAllowlist); err != nil {
			return uri, err
		}
	}
	return "", nil
}

// cimdRefreshRedirectURI is the redirect URI a refresh token must carry:
// only for a Client ID Metadata Document client, whose registered list
// is not at hand at /token; DCR clients keep the smaller index.
func cimdRefreshRedirectURI(clientID, redirectURI string) string {
	if isCIMDClientID(clientID) {
		return redirectURI
	}
	return ""
}

// denyGrantNotAllowlisted refuses a grant the operator's redirect lists
// no longer admit; same reason and error_code as the /authorize re-check.
func denyGrantNotAllowlisted(w http.ResponseWriter, r *http.Request, logger *zap.Logger, client *sealedClient, grantType, refused string, cause error) {
	recordClientDenial(logger, "redirect_uri_not_allowlisted",
		zap.String("internal_id", client.ID), zap.Error(cause), zap.String("grant_type", grantType),
		zap.String("redirect_uri", logRedirectURI(refused)))
	writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "client redirect_uri is no longer allowlisted by the operator", codeRedirectURIMismatch)
}

// writeRefreshSealFailure answers a refresh token that could not be
// sealed. Default mode keeps its 500 without an error_code.
func writeRefreshSealFailure(w http.ResponseWriter, r *http.Request, forward bool) {
	if forward {
		writeIssueFailure(w, r, true)
		return
	}
	writeOAuthError(w, r, http.StatusInternalServerError, "server_error", "internal error")
}

// expiresIn is the token response's expires_in. Forwarding mode reports
// the real remaining lifetime, rounded down.
func expiresIn(claims *token.Claims, forward bool) int {
	if !forward {
		return int(accessTokenTTL.Seconds())
	}
	return max(int(time.Until(claims.ExpiresAt).Seconds()), 0)
}

// idpRetryAfterMax caps a Retry-After taken from the IdP.
const idpRetryAfterMax = 120 * time.Second

// redeemIdPRefresh redeems an IdP refresh token and, on failure, writes
// the response itself. With forwarding off it does nothing: (nil, true). It must run AFTER the single-use claim named by
// claimKey, so a replayed token never reaches the IdP or its bucket.
//
// Throttled and unavailable release the claim (503 + Retry-After, the
// client retries the same token; 400 if the release fails). Rejected and
// failed keep it spent (400 invalid_grant).
func redeemIdPRefresh(w http.ResponseWriter, r *http.Request, cfg TokenConfig, logger *zap.Logger, store replay.Store, claimKey, idpRefreshToken, subject, clientID string) (*idpTokens, bool) {
	if !cfg.ForwardIdPToken {
		return nil, true
	}
	if cfg.IdPExchangeLimiter != nil && !cfg.IdPExchangeLimiter.Allow() {
		metrics.IdPExchangeThrottled.Inc()
		metrics.IdPRefresh.WithLabelValues("throttled").Inc()
		logger.Warn("idp_refresh_throttled", zap.String("client_id", clientID))
		if releaseForRetry(r, store, claimKey, logger, "idp_refresh_throttled") {
			retryAfterIdPExchange(w.Header())
			writeOAuthError(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "upstream IdP exchange throttled; retry shortly", codeIdPExchangeThrottled)
		} else {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "upstream IdP exchange throttled; sign in again", codeIdPExchangeThrottled)
		}
		return nil, false
	}

	tokens, err := cfg.IdPRefresher.Refresh(r.Context(), idpRefreshToken)
	if err == nil {
		metrics.IdPRefresh.WithLabelValues("ok").Inc()
		return tokens, true
	}
	var re *idpRefreshError
	if !errors.As(err, &re) {
		re = &idpRefreshError{Kind: idpRefreshUnavailable, Err: err}
	}
	metrics.IdPRefresh.WithLabelValues(re.Kind.String()).Inc()
	fields := []zap.Field{zap.String("subject", subject), zap.String("client_id", clientID), zap.Error(err)}

	switch re.Kind {
	case idpRefreshRejected:
		logger.Warn("idp_refresh_rejected", fields...)
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "identity provider rejected the refresh token", codeIdPRefreshRejected)
	case idpRefreshFailed:
		logger.Error("idp_refresh_failed", fields...)
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "identity provider returned an unusable token response", codeIdPRefreshFailed)
	default:
		logger.Error("idp_refresh_unavailable", fields...)
		if releaseForRetry(r, store, claimKey, logger, "idp_refresh_unavailable") {
			retryAfterIdPExchange(w.Header())
			// Only ever lengthens the jittered 2-4 s default.
			if d := min(re.RetryAfter, idpRetryAfterMax); d > 4*time.Second {
				w.Header().Set("Retry-After", strconv.Itoa(int(d.Seconds())))
			}
			writeOAuthError(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "identity provider unavailable; retry shortly", codeIdPRefreshUnavailable)
		} else {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "identity provider unavailable; sign in again", codeIdPRefreshUnavailable)
		}
	}
	return nil, false
}

// releaseForRetry gives the single-use claim back after a transient
// failure, before anything was issued, and reports whether the client
// may retry with the same token. Detached from the request context: a
// client that hung up still needs its retry not to read as a replay.
func releaseForRetry(r *http.Request, store replay.Store, claimKey string, logger *zap.Logger, op string) bool {
	if store == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), idpClaimReleaseTimeout)
	defer cancel()
	if err := store.Release(ctx, claimKey); err != nil {
		logger.Error("replay_claim_release_failed", zap.String("op", op), zap.Error(err))
		return false
	}
	return true
}

// refreshIdentity re-applies the sign-in policy to the id_token the IdP
// returned on a forwarding-mode refresh and returns the email and groups
// the new tokens carry. On a refusal it writes the response and ok is
// false.
//
// Only an ABSENT id_token keeps the previous email and groups. One that
// is present but unverifiable is refused: keeping the old groups there
// would let a removed user ride out an IdP key or clock problem.
func refreshIdentity(w http.ResponseWriter, r *http.Request, cfg TokenConfig, logger *zap.Logger, rawIDToken string, prev *sealedRefresh) (email string, groups []string, ok bool) {
	if rawIDToken == "" {
		logger.Warn("idp_refresh_id_token_missing",
			zap.String("subject", prev.Subject),
			zap.String("hint", "identity not re-checked on this refresh; previous email and groups kept"),
		)
		return prev.Email, prev.Groups, true
	}
	// Detached and bounded: the IdP has already rotated its refresh
	// token, and a JWKS fetch must not hang on the client's patience.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), oidcExchangeTTL)
	defer cancel()
	var claims struct {
		Email         string `json:"email"`
		EmailVerified *bool  `json:"email_verified"`
	}
	idToken, err := cfg.VerifyIDToken(ctx, rawIDToken)
	if err == nil {
		err = idToken.Claims(&claims)
	}
	if err != nil {
		metrics.AccessDenied.WithLabelValues("id_token_verification_failed").Inc()
		logger.Warn("idp_refresh_id_token_unverified", zap.String("subject", prev.Subject), zap.Error(err))
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refreshed id_token failed verification", codeIDTokenVerificationFailed)
		return "", nil, false
	}
	if idToken.Subject != prev.Subject {
		metrics.AccessDenied.WithLabelValues("id_token_verification_failed").Inc()
		logger.Warn("idp_refresh_subject_mismatch",
			zap.String("subject", prev.Subject),
			zap.String("id_token_subject", idToken.Subject),
		)
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "refreshed id_token names a different subject", codeIDTokenVerificationFailed)
		return "", nil, false
	}
	groups, hasGroupsClaim, denial := checkIdentityPolicy(idToken, claims.EmailVerified, cfg.GroupsClaim, cfg.AllowedGroups, logger, prev.Subject)
	if cfg.GroupsClaim != "" && !hasGroupsClaim && denial != denyEmailUnverified {
		// Read as "no groups", as at /callback. Logged apart so an IdP
		// that trims claims on refresh is told from a real group removal.
		logger.Warn("idp_refresh_groups_claim_missing",
			zap.String("subject", prev.Subject),
			zap.String("claim", cfg.GroupsClaim),
		)
	}
	switch denial {
	case denyEmailUnverified:
		logger.Warn("access_denied_email_unverified", zap.String("subject", prev.Subject))
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "email address is not verified", codeEmailNotVerified)
		return "", nil, false
	case denyGroupInvalid:
		logger.Warn("access_denied_group_invalid", zap.String("subject", prev.Subject))
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "group name contains invalid characters", codeGroupInvalid)
		return "", nil, false
	case denyGroup:
		logger.Warn("access_denied_group",
			zap.String("subject", prev.Subject),
			zap.Strings("user_groups", groups),
			zap.Strings("allowed_groups", cfg.AllowedGroups),
		)
		writeOAuthError(w, r, http.StatusBadRequest, "invalid_grant", "user not in any allowed group", codeGroupNotAllowed)
		return "", nil, false
	}
	// An IdP that trims claims on refresh must not blank X-User-Email.
	return cmp.Or(claims.Email, prev.Email), groups, true
}
