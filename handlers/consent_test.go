package handlers

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/metrics"
	"github.com/babs/mcp-auth-proxy/v2/replay"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// extractNavTarget pulls the navigation target out of an
// interstitial response (the meta-refresh URL — see
// renderNavInterstitial). Fails the test when the body is not an
// interstitial. html/template escapes the URL into the attribute, so
// the &amp; entities are decoded back before parsing.
func extractNavTarget(t *testing.T, rr *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	if rr.Code != http.StatusOK {
		t.Fatalf("interstitial: want 200, got %d: %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	const marker = `content="0;url=`
	_, rest, found := strings.Cut(body, marker)
	if !found {
		t.Fatalf("meta refresh not found in body:\n%s", body)
	}
	raw, _, found := strings.Cut(rest, `"`)
	if !found {
		t.Fatalf("meta refresh close-quote not found")
	}
	u, err := url.Parse(html.UnescapeString(raw))
	if err != nil {
		t.Fatalf("parse nav target %q: %v", raw, err)
	}
	return u
}

// authorizeConsentEnabled mirrors the production wiring of /authorize
// with RenderConsentPage=true. Used to drive the GET /authorize →
// HTML consent page path in handler-level tests.
func authorizeConsentEnabled(tm *token.Manager) http.HandlerFunc {
	return Authorize(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), AuthorizeConfig{
		PKCERequired:      true,
		ResourceURIs:      []string{testBaseURL + "/mcp"},
		CanonicalResource: testBaseURL + "/mcp",
		RenderConsentPage: true,
		ResourceName:      "ACME MCP",
	})
}

// TestAuthorize_RenderConsentPage_HTMLOnApproval pins the GET-side
// of the consent flow: with RenderConsentPage=true, /authorize stops
// after parameter validation and returns a 200 HTML page that
// embeds the sealed consent token. No upstream IdP redirect happens
// at this stage.
func TestAuthorize_RenderConsentPage_HTMLOnApproval(t *testing.T) {
	tm := newTestTokenManager(t)
	encClientID, _ := registerClientNamed(t, tm, []string{"https://app.example.com/callback"}, "Friendly App")

	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := pkceChallenge(codeVerifier)

	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {encClientID},
		"redirect_uri":          {"https://app.example.com/callback"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"client-state"},
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+q.Encode(), nil)
	rr := httptest.NewRecorder()
	authorizeConsentEnabled(tm)(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("want 200 HTML, got %d: %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html...", ct)
	}
	if cc := rr.Result().Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	if pragma := rr.Result().Header.Get("Pragma"); pragma != "no-cache" {
		t.Errorf("Pragma = %q, want no-cache", pragma)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "Friendly App") {
		t.Errorf("client_name not rendered in HTML: %q", body)
	}
	if !strings.Contains(body, "ACME MCP") {
		t.Errorf("resource_name not rendered in HTML")
	}
	if !strings.Contains(body, "app.example.com") {
		t.Errorf("redirect host not rendered")
	}
	if !strings.Contains(body, `name="consent_token"`) {
		t.Errorf("consent_token form field missing")
	}
	if !strings.Contains(body, `value="approve"`) || !strings.Contains(body, `value="deny"`) {
		t.Errorf("approve/deny buttons missing")
	}
}

// TestAuthorize_RenderConsentPage_EscapesAttackerClientName pins the
// XSS defense: a malicious client_name registered via DCR cannot
// inject script tags or attribute breakouts into the consent page.
// html/template's contextual escaping is the primary defense; DCR's
// control-byte filter on client_name is a separate layer.
func TestAuthorize_RenderConsentPage_EscapesAttackerClientName(t *testing.T) {
	tm := newTestTokenManager(t)
	const xssAttempt = `<script>alert(1)</script><img src=x onerror=alert(2)>`
	encClientID, _ := registerClientNamed(t, tm, []string{"https://app.example.com/callback"}, xssAttempt)

	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := pkceChallenge(codeVerifier)
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {encClientID},
		"redirect_uri":          {"https://app.example.com/callback"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"s"},
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+q.Encode(), nil)
	rr := httptest.NewRecorder()
	authorizeConsentEnabled(tm)(rr, req)

	body := rr.Body.String()
	// Real XSS check: the attacker's brackets must come through
	// HTML-escaped so the browser parses them as text, not as
	// tags. The literal substring "onerror=" can still appear in
	// the rendered text — that's just escaped content, no script
	// execution.
	if strings.Contains(body, "<script>") {
		t.Errorf("unescaped <script> tag reached HTML output")
	}
	if strings.Contains(body, "<img ") {
		t.Errorf("unescaped <img tag reached HTML output")
	}
	// Escaped form must be present.
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Errorf("expected HTML-escaped form of <script>, got: %q", body)
	}
	if !strings.Contains(body, "&lt;img") {
		t.Errorf("expected HTML-escaped form of <img, got: %q", body)
	}
}

// TestConsent_DenyRedirectsAccessDenied pins the deny path: POST
// /consent with action=deny and a valid sealed token MUST 302 to
// the registered redirect_uri with error=access_denied per
// RFC 6749 §4.1.2.1, carrying back the original state, with a
// proxy-owned (NOT attacker-controlled) error_description.
func TestConsent_DenyRedirectsAccessDenied(t *testing.T) {
	tm := newTestTokenManager(t)
	consentToken := mintConsentToken(t, tm, "https://app.example.com/cb", "client-state")

	form := url.Values{
		"consent_token": {consentToken},
		"action":        {"deny"},
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	attachTestConsentCookie(req)
	rr := httptest.NewRecorder()
	Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)

	// Deny answers with the 200 interstitial carrying the error
	// envelope on the client redirect_uri — not a 302 (form-action).
	loc := extractNavTarget(t, rr)
	if loc.Query().Get("error") != "access_denied" {
		t.Errorf("error = %q, want access_denied", loc.Query().Get("error"))
	}
	if loc.Query().Get("state") != "client-state" {
		t.Errorf("state lost on deny redirect: %q", loc.Query().Get("state"))
	}
	if loc.Host != "app.example.com" {
		t.Errorf("redirect host changed: %q", loc.Host)
	}
	// Pin the proxy-owned, fixed error_description. Mirrors the c6
	// posture on /callback's IdP-error path — a regression that
	// started forwarding caller-supplied text would otherwise slip.
	if got := loc.Query().Get("error_description"); got != "user declined to authorize this client" {
		t.Errorf("error_description = %q, want fixed proxy-owned text", got)
	}
}

// TestConsent_ApproveRedirectsToIdP pins the approve path: POST
// /consent with action=approve and a valid token replays Phase-3 of
// /authorize and answers with the navigation interstitial targeting
// the upstream IdP authorize endpoint, NOT the client's
// redirect_uri. Also asserts the sealed session
// inherits the consent blob's resource binding (RFC 8707) so a
// regression that loses the binding through the consent fork is
// caught here rather than far downstream at the bearer middleware.
func TestConsent_ApproveRedirectsToIdP(t *testing.T) {
	tm := newTestTokenManager(t)
	consentToken := mintConsentToken(t, tm, "https://app.example.com/cb", "s")

	form := url.Values{
		"consent_token": {consentToken},
		"action":        {"approve"},
		"confirm":       {"yes"},
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	attachTestConsentCookie(req)
	rr := httptest.NewRecorder()
	Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)

	loc := extractNavTarget(t, rr)
	// Upstream IdP host comes from testOAuth2Config().Endpoint.AuthURL.
	// Anything other than the IdP origin (or the client's redirect)
	// is a bug; check it's the IdP, not the client redirect.
	if loc.Host == "app.example.com" {
		t.Errorf("approve targeted client redirect_uri, want IdP host")
	}
	// The interstitial must keep form-action useless to an injected
	// form and stay JS-free — pin the locked-down CSP.
	if csp := rr.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'none'") {
		t.Errorf("interstitial CSP missing form-action 'none': %q", csp)
	}
	// state on the IdP redirect is the proxy's sealed session blob,
	// NOT the client's state. The client's state is preserved
	// inside the sealed session for /callback to forward.
	idpState := loc.Query().Get("state")
	if idpState == "s" {
		t.Errorf("client state leaked into IdP redirect; expected sealed session blob")
	}

	// Open the sealed session and pin the resource pass-through.
	// mintConsentToken sets Resource=testBaseURL+"/mcp"; the session
	// MUST inherit it so the eventual access / refresh tokens carry
	// the same RFC 8707 binding the client requested at /authorize.
	var sess sealedSession
	if err := tm.OpenJSON(idpState, &sess, token.PurposeSession); err != nil {
		t.Fatalf("OpenJSON sealed session from IdP redirect: %v", err)
	}
	// An empty one would put every approved sign-in under one claim key.
	if sess.SessionID == "" {
		t.Error("sealedSession.SessionID is empty")
	}

	if sess.Resource != testBaseURL+"/mcp" {
		t.Errorf("sealedSession.Resource = %q, want %q (consent fork dropped the RFC 8707 binding)", sess.Resource, testBaseURL+"/mcp")
	}
	if sess.OriginalState != "s" {
		t.Errorf("sealedSession.OriginalState = %q, want %q", sess.OriginalState, "s")
	}
}

// TestConsent_ApproveSvrPKCE_H6 pins the H6 path through /consent:
// when the consent blob recorded that /authorize was operating in
// PKCE-relaxed mode without a client-supplied code_challenge
// (SvrChallengeRequested=true), the approve handler regenerates a
// server-side PKCE pair, seals SvrVerifier into the session, and
// uses SvrChallenge as the session.CodeChallenge. /token then
// validates the verifier internally on code redemption — same H6
// invariant the silent /authorize path enforces.
func TestConsent_ApproveSvrPKCE_H6(t *testing.T) {
	tm := newTestTokenManager(t)
	// Mint a consent blob with SvrChallengeRequested=true and an
	// empty CodeChallenge — the production shape /authorize seals
	// when PKCE_REQUIRED=false AND client omitted code_challenge.
	consent := sealedConsent{
		BrowserNonce:          hashConsentNonce(testConsentNonce),
		ClientID:              uuid.New().String(),
		ClientName:            "Relaxed Client",
		RedirectURI:           "https://app.example.com/cb",
		OriginalState:         "s",
		CodeChallenge:         "", // client did NOT supply one
		SvrChallengeRequested: true,
		Resource:              testBaseURL + "/mcp",
		Typ:                   token.PurposeConsent,
		Audience:              testBaseURL,
		ExpiresAt:             time.Now().Add(consentTTL),
	}
	consentToken, err := tm.SealJSON(consent, token.PurposeConsent)
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}

	form := url.Values{
		"consent_token": {consentToken},
		"action":        {"approve"},
		"confirm":       {"yes"},
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	attachTestConsentCookie(req)
	rr := httptest.NewRecorder()
	Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)

	loc := extractNavTarget(t, rr)
	idpState := loc.Query().Get("state")

	var sess sealedSession
	if err := tm.OpenJSON(idpState, &sess, token.PurposeSession); err != nil {
		t.Fatalf("OpenJSON sealed session: %v", err)
	}
	if sess.SvrVerifier == "" {
		t.Errorf("sealedSession.SvrVerifier empty — H6 server-side PKCE was supposed to be regenerated")
	}
	if sess.SvrChallenge == "" {
		t.Errorf("sealedSession.SvrChallenge empty — H6 server-side PKCE pair incomplete")
	}
	// The challenge MUST be SHA256(verifier) base64-url. Same shape
	// /token verifies on code redemption.
	if got := ComputePKCEChallenge(sess.SvrVerifier); got != sess.SvrChallenge {
		t.Errorf("SvrChallenge != SHA256(SvrVerifier): got %q, want %q", sess.SvrChallenge, got)
	}
	// And the session.CodeChallenge MUST equal SvrChallenge so /token
	// uses the server-minted pair as the PKCE anchor when the client
	// itself has none.
	if sess.CodeChallenge != sess.SvrChallenge {
		t.Errorf("CodeChallenge (%q) should mirror SvrChallenge (%q) on the H6 path", sess.CodeChallenge, sess.SvrChallenge)
	}
}

// TestConsent_RelaxedCSP pins the consent-page CSP override: the
// shared securityHeaders middleware emits `default-src 'none'`
// which blocks the inline <style> block on the consent page; the
// handler overrides CSP for this response only, naming the sha256 of
// that block's own content. Pin both arms — widened on consent, strict
// everywhere else — so a future renderConsent change that drops the
// override (page renders unstyled) or loosens it to a blanket
// inline-styles allowance is caught.
func TestConsent_RelaxedCSP(t *testing.T) {
	tm := newTestTokenManager(t)
	encClientID, _ := registerClientNamed(t, tm, []string{"https://app.example.com/callback"}, "App")
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := pkceChallenge(codeVerifier)
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {encClientID},
		"redirect_uri":          {"https://app.example.com/callback"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"s"},
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+q.Encode(), nil)
	rr := httptest.NewRecorder()
	authorizeConsentEnabled(tm)(rr, req)

	csp := rr.Header().Get("Content-Security-Policy")
	// The inline <style> is allowed by its own sha256, not by
	// 'unsafe-inline': injected markup must not be able to carry styles
	// that hide the Deny button or overlay the client name. The hash
	// matching the rendered bytes is pinned by
	// TestPageCSPHashMatchesRenderedStyle.
	if !strings.Contains(csp, "style-src 'sha256-") {
		t.Errorf("consent CSP does not allow its own inline <style> by hash: got %q", csp)
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Errorf("consent CSP still allows unsafe-inline: got %q", csp)
	}
	if strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Errorf("consent CSP must NOT relax script-src; the page is JS-free: got %q", csp)
	}
	// Other directives that lock down the page must still be present.
	// form-action is 'self'-only: the consent POST is answered by the
	// same-origin interstitial, so no IdP or client origin belongs in
	// the source list anymore (see consentPageCSP). A regression that
	// reintroduces origin enumeration would widen the attack surface
	// an HTML injection could exfiltrate the form to.
	for _, want := range []string{
		"default-src 'none'",
		"frame-ancestors 'none'",
		"form-action 'self';",
		"base-uri 'none'",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("consent CSP missing %q: got %q", want, csp)
		}
	}
}

// TestConsent_DecisionCounters pins the funnel-counter contract:
// every Approve increments mcp_auth_consent_decisions_total{decision=
// "approved"}, every Deny increments {decision="denied"}, and Deny
// MUST NOT bleed into mcp_auth_access_denied_total — that family is
// reserved for actual policy rejections, runbooks alert on it.
func TestConsent_DecisionCounters(t *testing.T) {
	tm := newTestTokenManager(t)
	post := func(t *testing.T, action string) {
		t.Helper()
		consentToken := mintConsentToken(t, tm, "https://app.example.com/cb", "s")
		form := url.Values{
			"consent_token": {consentToken},
			"action":        {action},
		}
		if action == "approve" {
			form.Set("confirm", "yes")
		}
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		attachTestConsentCookie(req)
		rr := httptest.NewRecorder()
		Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: want 200 interstitial, got %d: %s", action, rr.Code, rr.Body.String())
		}
	}

	approvedBefore := testutil.ToFloat64(metrics.ConsentDecisions.WithLabelValues("approved"))
	deniedBefore := testutil.ToFloat64(metrics.ConsentDecisions.WithLabelValues("denied"))
	accessDeniedBefore := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("consent_denied"))

	post(t, "approve")
	post(t, "deny")

	if delta := testutil.ToFloat64(metrics.ConsentDecisions.WithLabelValues("approved")) - approvedBefore; delta != 1 {
		t.Errorf("ConsentDecisions{approved} delta = %v, want 1", delta)
	}
	if delta := testutil.ToFloat64(metrics.ConsentDecisions.WithLabelValues("denied")) - deniedBefore; delta != 1 {
		t.Errorf("ConsentDecisions{denied} delta = %v, want 1", delta)
	}
	if delta := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("consent_denied")) - accessDeniedBefore; delta != 0 {
		t.Errorf("AccessDenied{consent_denied} must NOT increment on user-driven deny: delta = %v", delta)
	}
}

// TestConsent_RejectsURLQueryParams pins the same defense /token
// applies: the sealed consent_token must never be carried in the
// URL query — it would land in access logs, browser history, and
// Referer headers.
func TestConsent_RejectsURLQueryParams(t *testing.T) {
	tm := newTestTokenManager(t)
	consentToken := mintConsentToken(t, tm, "https://app.example.com/cb", "s")

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"/consent?consent_token="+url.QueryEscape(consentToken)+"&action=approve",
		strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("want 400 for URL-query consent_token, got %d: %s", rr.Code, rr.Body.String())
	}
	var e OAuthError
	_ = json.Unmarshal(rr.Body.Bytes(), &e)
	if e.Error != "invalid_request" {
		t.Errorf("error = %q, want invalid_request", e.Error)
	}
}

// TestConsent_RejectsBadInputs covers the negative space: missing
// token, foreign-purpose token, expired token, audience mismatch,
// unknown action, Authorization header set, no consent_token field.
func TestConsent_RejectsBadInputs(t *testing.T) {
	tm := newTestTokenManager(t)
	cases := []struct {
		name        string
		consent     string
		action      string
		extraHeader [2]string // {name, value}; "" name to skip
		wantStatus  int
		wantError   string
	}{
		{name: "no_consent_token", consent: "", action: "approve",
			wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "garbage_consent_token", consent: "not-a-real-blob", action: "approve",
			wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "unknown_action", consent: mintConsentToken(t, tm, "https://app.example.com/cb", "s"), action: "shrug",
			wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "authorization_header_present",
			consent: mintConsentToken(t, tm, "https://app.example.com/cb", "s"), action: "approve",
			extraHeader: [2]string{"Authorization", "Basic dXNlcjpwYXNz"},
			// 400, not 401: a challenge-less 401 would violate RFC 7235
			// §3.1, and this endpoint rejects credentials by design.
			wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "foreign_purpose_token",
			consent: foreignPurposeToken(t, tm), action: "approve",
			wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "expired_token",
			consent: expiredConsentToken(t, tm), action: "approve",
			wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "audience_mismatch_token",
			consent: foreignAudienceConsentToken(t, tm), action: "approve",
			wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{
				"action": {tc.action},
			}
			if tc.consent != "" {
				form.Set("consent_token", tc.consent)
			}
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			attachTestConsentCookie(req)
			if tc.extraHeader[0] != "" {
				req.Header.Set(tc.extraHeader[0], tc.extraHeader[1])
			}
			rr := httptest.NewRecorder()
			Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)

			if rr.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rr.Code, tc.wantStatus, rr.Body.String())
			}
			var e OAuthError
			_ = json.Unmarshal(rr.Body.Bytes(), &e)
			if e.Error != tc.wantError {
				t.Errorf("error = %q, want %q", e.Error, tc.wantError)
			}
		})
	}
}

// --- helpers ---

func registerClientNamed(t *testing.T, tm *token.Manager, redirectURIs []string, name string) (encClientID, internalUUID string) {
	t.Helper()
	internalUUID = uuid.New().String()
	sc := sealedClient{
		ID:           internalUUID,
		RedirectURIs: redirectURIs,
		ClientName:   name,
		Typ:          token.PurposeClient,
		Audience:     testBaseURL,
		ExpiresAt:    time.Now().Add(24 * time.Hour),
	}
	enc, err := tm.SealJSON(sc, token.PurposeClient)
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}
	return enc, internalUUID
}

// TestConsent_NavErrorParseFailureFallback pins consentNavError's
// fallback: when the sealed redirect_uri does not url.Parse (an
// invariant breach — DCR validates the shape — but the branch must
// stay fail-safe), the error envelope is served as proxy-hosted
// JSON 400 instead of an interstitial targeting a garbage URL.
func TestConsent_NavErrorParseFailureFallback(t *testing.T) {
	tm := newTestTokenManager(t)
	// Space in host fails url.Parse.
	consentToken := mintConsentToken(t, tm, "https://bad host.example.com/cb", "s")

	form := url.Values{
		"consent_token": {consentToken},
		"action":        {"deny"},
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	attachTestConsentCookie(req)
	rr := httptest.NewRecorder()
	Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("want 400 JSON fallback, got %d: %s", rr.Code, rr.Body.String())
	}
	var oauthErr OAuthError
	if err := json.NewDecoder(rr.Body).Decode(&oauthErr); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if oauthErr.Error != "access_denied" {
		t.Errorf("error = %q, want access_denied", oauthErr.Error)
	}
}

// TestConsent_InterstitialEscapesTargetURL pins the escaping
// round-trip the extraction helpers rely on: the target URL is
// HTML-attribute-escaped in the raw body (& → &amp;) in BOTH the
// meta-refresh content attribute and the anchor-href fallback, and
// unescaping restores a parseable multi-param URL. A regression to
// template.HTML (raw &) or a divergence between the two attributes
// fails here.
func TestConsent_InterstitialEscapesTargetURL(t *testing.T) {
	tm := newTestTokenManager(t)
	consentToken := mintConsentToken(t, tm, "https://app.example.com/cb", "s")

	form := url.Values{
		"consent_token": {consentToken},
		"action":        {"approve"},
		"confirm":       {"yes"},
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	attachTestConsentCookie(req)
	rr := httptest.NewRecorder()
	Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)

	body := rr.Body.String()
	const marker = `content="0;url=`
	_, rest, found := strings.Cut(body, marker)
	if !found {
		t.Fatalf("meta refresh not found:\n%s", body)
	}
	rawAttr, _, found := strings.Cut(rest, `"`)
	if !found {
		t.Fatalf("meta refresh close-quote not found")
	}
	// The IdP authorize URL always carries multiple query params, so
	// the escaped form MUST contain &amp; and the raw form must not
	// leak a bare & into the attribute.
	if !strings.Contains(rawAttr, "&amp;") {
		t.Errorf("meta refresh attribute not HTML-escaped (no &amp;): %q", rawAttr)
	}
	if strings.Contains(html.UnescapeString(rawAttr), "&amp;") {
		t.Errorf("double-escaped meta refresh attribute: %q", rawAttr)
	}
	u, err := url.Parse(html.UnescapeString(rawAttr))
	if err != nil {
		t.Fatalf("unescaped target does not parse: %v", err)
	}
	if len(u.Query()) < 2 {
		t.Errorf("expected multi-param IdP URL, got %q", u.String())
	}
	// The anchor fallback must carry the same URL. Compared after HTML
	// decoding: the two attributes escape "+" differently.
	_, rest, _ = strings.Cut(body, `<a href="`)
	href, _, _ := strings.Cut(rest, `"`)
	if html.UnescapeString(href) != html.UnescapeString(rawAttr) {
		t.Errorf("anchor href %q does not match the meta refresh target %q", href, rawAttr)
	}
}

const testConsentNonce = "0123456789abcdef0123456789abcdef"

func attachTestFlowCookie(req *http.Request) {
	name, _ := flowCookieConfig(testBaseURL)
	req.AddCookie(&http.Cookie{Name: name, Value: testConsentNonce})
}

func attachTestConsentCookie(req *http.Request) {
	name, _ := consentCookieConfig(testBaseURL)
	req.AddCookie(&http.Cookie{Name: name, Value: testConsentNonce})
}

func mintConsentToken(t *testing.T, tm *token.Manager, redirectURI, state string) string {
	t.Helper()
	consent := sealedConsent{
		BrowserNonce:  hashConsentNonce(testConsentNonce),
		ClientID:      uuid.New().String(),
		ClientName:    "Friendly App",
		RedirectURI:   redirectURI,
		OriginalState: state,
		CodeChallenge: pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
		Resource:      testBaseURL + "/mcp",
		Typ:           token.PurposeConsent,
		Audience:      testBaseURL,
		ExpiresAt:     time.Now().Add(consentTTL),
	}
	tok, err := tm.SealJSON(consent, token.PurposeConsent)
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}
	return tok
}

func foreignPurposeToken(t *testing.T, tm *token.Manager) string {
	t.Helper()
	// A sealedSession blob (different AAD purpose) MUST NOT open as
	// a consent token.
	tok, err := tm.SealJSON(sealedSession{
		Typ:       token.PurposeSession,
		Audience:  testBaseURL,
		ExpiresAt: time.Now().Add(time.Minute),
	}, token.PurposeSession)
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}
	return tok
}

// foreignAudienceConsentToken seals a consent blob whose Audience
// names a different proxy origin. Pins the per-Audience binding on
// PurposeConsent — a token minted by a sibling deployment that
// happens to share the signing secret MUST NOT open here.
func foreignAudienceConsentToken(t *testing.T, tm *token.Manager) string {
	t.Helper()
	consent := sealedConsent{
		ClientID:    uuid.New().String(),
		RedirectURI: "https://app.example.com/cb",
		Resource:    "https://other-proxy.example.com/mcp",
		Typ:         token.PurposeConsent,
		Audience:    "https://other-proxy.example.com",
		ExpiresAt:   time.Now().Add(consentTTL),
	}
	tok, err := tm.SealJSON(consent, token.PurposeConsent)
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}
	return tok
}

func expiredConsentToken(t *testing.T, tm *token.Manager) string {
	t.Helper()
	consent := sealedConsent{
		BrowserNonce: hashConsentNonce(testConsentNonce),
		ClientID:     uuid.New().String(),
		RedirectURI:  "https://app.example.com/cb",
		Resource:     testBaseURL + "/mcp",
		Typ:          token.PurposeConsent,
		Audience:     testBaseURL,
		ExpiresAt:    time.Now().Add(-1 * time.Minute),
	}
	tok, err := tm.SealJSON(consent, token.PurposeConsent)
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}
	return tok
}

// TestAuthorize_RenderConsent_SetsBrowserBindingCookie pins the
// browser-binding cookie emitted by GET /authorize on the consent fork:
// __Host-mcp_consent (Secure) on HTTPS, mcp_consent (non-Secure) on
// HTTP loopback dev, HttpOnly + SameSite=Strict + Path=/, sealed as a
// SHA-256 digest in sealedConsent.BrowserNonce, and reused across
// parallel tabs in the same browser.
func TestAuthorize_RenderConsent_SetsBrowserBindingCookie(t *testing.T) {
	tm := newTestTokenManager(t)
	encClientID, _ := registerClientNamed(t, tm, []string{"https://app.example.com/callback"}, "App")
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {encClientID},
		"redirect_uri":          {"https://app.example.com/callback"},
		"code_challenge":        {pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")},
		"code_challenge_method": {"S256"},
		"state":                 {"s"},
	}

	t.Run("https_sets_host_prefixed_secure_cookie", func(t *testing.T) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+q.Encode(), nil)
		rr := httptest.NewRecorder()
		authorizeConsentEnabled(tm)(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rr.Code)
		}
		if got := rr.Header().Get("Referrer-Policy"); got != "same-origin" {
			t.Errorf("Referrer-Policy = %q, want %q", got, "same-origin")
		}
		if !strings.Contains(rr.Body.String(), `<meta name="referrer" content="same-origin">`) {
			t.Errorf("consent HTML missing <meta name=\"referrer\" content=\"same-origin\">")
		}
		cookies := rr.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("got %d Set-Cookie headers, want 1", len(cookies))
		}
		c := cookies[0]
		if c.Name != ConsentCookieNameHTTPS {
			t.Errorf("cookie Name = %q, want %q", c.Name, ConsentCookieNameHTTPS)
		}
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
			t.Errorf("cookie attrs = Secure:%v HttpOnly:%v SameSite:%v Path:%q Domain:%q", c.Secure, c.HttpOnly, c.SameSite, c.Path, c.Domain)
		}
		if c.MaxAge != int(consentTTL.Seconds()) {
			t.Errorf("cookie MaxAge = %d, want %d", c.MaxAge, int(consentTTL.Seconds()))
		}
		if !validConsentNonce(c.Value) {
			t.Errorf("cookie Value %q is not a 32-char lowercase hex nonce", c.Value)
		}

		tok := extractConsentToken(t, rr.Body.String())
		var sc sealedConsent
		if err := tm.OpenJSON(tok, &sc, token.PurposeConsent); err != nil {
			t.Fatalf("OpenJSON: %v", err)
		}
		if sc.BrowserNonce == "" || sc.BrowserNonce == c.Value {
			t.Errorf("BrowserNonce = %q, want non-empty hash distinct from raw cookie", sc.BrowserNonce)
		}
		if sc.BrowserNonce != hashConsentNonce(c.Value) {
			t.Errorf("BrowserNonce mismatch with hashConsentNonce(cookie)")
		}

		// Parallel-tab reuse: a second GET /authorize carrying the same
		// valid cookie keeps the nonce so tab 1 stays submittable.
		req2 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+q.Encode(), nil)
		req2.AddCookie(c)
		rr2 := httptest.NewRecorder()
		authorizeConsentEnabled(tm)(rr2, req2)
		cookies2 := rr2.Result().Cookies()
		if len(cookies2) != 1 || cookies2[0].Value != c.Value {
			t.Errorf("parallel tab rotated cookie: got %v, want %q", cookies2, c.Value)
		}

		// Malformed existing cookie must be replaced, not reused.
		req3 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+q.Encode(), nil)
		req3.AddCookie(&http.Cookie{Name: ConsentCookieNameHTTPS, Value: "not-a-valid-hex-nonce"})
		rr3 := httptest.NewRecorder()
		authorizeConsentEnabled(tm)(rr3, req3)
		cookies3 := rr3.Result().Cookies()
		if len(cookies3) != 1 || !validConsentNonce(cookies3[0].Value) {
			t.Errorf("malformed cookie not replaced: got %v", cookies3)
		}
	})

	t.Run("http_dev_uses_unprefixed_non_secure_cookie", func(t *testing.T) {
		const httpBase = "http://localhost:8080"
		sc := sealedClient{
			ID:           uuid.NewString(),
			RedirectURIs: []string{"https://app.example.com/callback"},
			ClientName:   "Dev App",
			Typ:          token.PurposeClient,
			Audience:     httpBase,
			ExpiresAt:    time.Now().Add(time.Hour),
		}
		cid, err := tm.SealJSON(sc, token.PurposeClient)
		if err != nil {
			t.Fatalf("SealJSON: %v", err)
		}
		devQ := url.Values{
			"response_type":         {"code"},
			"client_id":             {cid},
			"redirect_uri":          {"https://app.example.com/callback"},
			"code_challenge":        {pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")},
			"code_challenge_method": {"S256"},
			"state":                 {"s"},
		}
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+devQ.Encode(), nil)
		rr := httptest.NewRecorder()
		Authorize(tm, zap.NewNop(), httpBase, testOAuth2Config(), AuthorizeConfig{
			PKCERequired:      true,
			RenderConsentPage: true,
		})(rr, req)
		cookies := rr.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("got %d cookies, want 1", len(cookies))
		}
		if cookies[0].Name != ConsentCookieNameHTTP || cookies[0].Secure {
			t.Errorf("HTTP dev cookie = %q Secure=%v, want %q Secure=false", cookies[0].Name, cookies[0].Secure, ConsentCookieNameHTTP)
		}
	})
}

// TestConsent_CSRF_RejectsCrossSiteAndUnboundSubmits pins the CSRF
// defenses on POST /consent across multiple attack shapes: pre-fetched
// consent_token with no cookie or another browser's cookie, unbound
// legacy token, cross-site/same-site/none/repeated Sec-Fetch-Site,
// mismatched/null/scheme-downgraded/repeated Origin. Verified rejections
// MUST NOT consume the token's JTI in the replay store.
func TestConsent_CSRF_RejectsCrossSiteAndUnboundSubmits(t *testing.T) {
	tm := newTestTokenManager(t)
	store := replay.NewMemoryStore()
	defer store.Close()

	// Mint a real consent token via GET /authorize so we test the exact
	// pre-fetch attack shape.
	encClientID, _ := registerClientNamed(t, tm, []string{"https://app.example.com/callback"}, "Attacker App")
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {encClientID},
		"redirect_uri":          {"https://app.example.com/callback"},
		"code_challenge":        {pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")},
		"code_challenge_method": {"S256"},
		"state":                 {"attacker-state"},
	}
	getReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+q.Encode(), nil)
	getRR := httptest.NewRecorder()
	authorizeConsentEnabled(tm)(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("GET /authorize = %d", getRR.Code)
	}
	attackerToken := extractConsentToken(t, getRR.Body.String())
	attackerCookie := getRR.Result().Cookies()[0]

	// Second fresh token bound to the same browser cookie so a second
	// legitimate-submit case does not collide on the single-use JTI.
	getReq2 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+q.Encode(), nil)
	getReq2.AddCookie(attackerCookie)
	getRR2 := httptest.NewRecorder()
	authorizeConsentEnabled(tm)(getRR2, getReq2)
	if getRR2.Code != http.StatusOK {
		t.Fatalf("second GET /authorize = %d", getRR2.Code)
	}
	nullOriginToken := extractConsentToken(t, getRR2.Body.String())

	unboundToken, err := tm.SealJSON(sealedConsent{
		JTI:           uuid.NewString(),
		ClientID:      uuid.NewString(),
		RedirectURI:   "https://app.example.com/callback",
		OriginalState: "s",
		Typ:           token.PurposeConsent,
		Audience:      testBaseURL,
		ExpiresAt:     time.Now().Add(consentTTL),
	}, token.PurposeConsent)
	if err != nil {
		t.Fatalf("SealJSON unbound: %v", err)
	}

	cases := []struct {
		name      string
		token     string
		cookies   []*http.Cookie
		headers   map[string][]string
		wantCode  string
		wantAllow bool
	}{
		{
			name:     "prefetched_token_without_cookie",
			token:    attackerToken,
			wantCode: codeConsentCookieInvalid,
		},
		{
			name:     "prefetched_token_with_victim_cookie",
			token:    attackerToken,
			cookies:  []*http.Cookie{{Name: ConsentCookieNameHTTPS, Value: "fedcba9876543210fedcba9876543210"}},
			wantCode: codeConsentCookieInvalid,
		},
		{
			name:     "prefetched_token_with_malformed_cookie",
			token:    attackerToken,
			cookies:  []*http.Cookie{{Name: ConsentCookieNameHTTPS, Value: "short"}},
			wantCode: codeConsentCookieInvalid,
		},
		{
			name:     "unbound_legacy_token_fails_closed",
			token:    unboundToken,
			cookies:  []*http.Cookie{attackerCookie},
			wantCode: codeConsentCookieInvalid,
		},
		{
			name:     "sec_fetch_site_cross_site",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Sec-Fetch-Site": {"cross-site"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "sec_fetch_site_same_site_subdomain",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Sec-Fetch-Site": {"same-site"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "sec_fetch_site_none",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Sec-Fetch-Site": {"none"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "sec_fetch_site_repeated",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Sec-Fetch-Site": {"same-origin", "cross-site"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_cross_origin",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Origin": {"https://evil.example.com"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_null_without_sec_fetch_site",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Origin": {"null"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_null_with_sec_fetch_site_cross_site",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Sec-Fetch-Site": {"cross-site"}, "Origin": {"null"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_null_with_sec_fetch_site_none",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Sec-Fetch-Site": {"none"}, "Origin": {"null"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_null_repeated_with_sec_fetch_site_same_origin",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "Origin": {"null", "null"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_uppercase_null_with_sec_fetch_site_same_origin",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "Origin": {"NULL"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_cross_origin_with_sec_fetch_site_same_origin",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "Origin": {"https://evil.example.com"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_null_with_sec_fetch_site_same_origin_missing_cookie",
			token:    attackerToken,
			headers:  map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "Origin": {"null"}},
			wantCode: codeConsentCookieInvalid,
		},
		{
			name:     "origin_http_scheme_downgrade",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Origin": {strings.Replace(testBaseURL, "https://", "http://", 1)}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_with_path",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Origin": {testBaseURL + "/authorize"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:     "origin_repeated",
			token:    attackerToken,
			cookies:  []*http.Cookie{attackerCookie},
			headers:  map[string][]string{"Origin": {testBaseURL, "https://evil.example.com"}},
			wantCode: codeConsentOriginMismatch,
		},
		{
			name:      "same_origin_with_default_port_and_matching_cookie",
			token:     attackerToken,
			cookies:   []*http.Cookie{{Name: ConsentCookieNameHTTPS, Value: "not-valid"}, attackerCookie},
			headers:   map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "Origin": {testBaseURL + ":443"}},
			wantAllow: true,
		},
		{
			name:      "origin_null_with_sec_fetch_site_same_origin_and_matching_cookie",
			token:     nullOriginToken,
			cookies:   []*http.Cookie{attackerCookie},
			headers:   map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "Origin": {"null"}},
			wantAllow: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("consent_csrf"))
			form := url.Values{"consent_token": {tc.token}, "action": {"approve"}, "confirm": {"yes"}}
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, c := range tc.cookies {
				req.AddCookie(c)
			}
			for k, vals := range tc.headers {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			rr := httptest.NewRecorder()
			Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{ReplayStore: store})(rr, req)

			if tc.wantAllow {
				if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `http-equiv="refresh"`) {
					t.Fatalf("legit submit: want 200 interstitial, got %d: %s", rr.Code, rr.Body.String())
				}
				return
			}
			if rr.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", rr.Code, rr.Body.String())
			}
			var oe OAuthError
			if err := json.NewDecoder(rr.Body).Decode(&oe); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if oe.Error != "invalid_request" || oe.ErrorCode != tc.wantCode {
				t.Errorf("got error=%q code=%q, want invalid_request / %q", oe.Error, oe.ErrorCode, tc.wantCode)
			}
			if got := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("consent_csrf")) - before; got != 1 {
				t.Errorf("AccessDenied{consent_csrf} delta = %v, want 1", got)
			}
		})
	}
}

func TestConsent_CSRF_LogsSanitizedOriginHeaders(t *testing.T) {
	tm := newTestTokenManager(t)
	core, logs := observer.New(zapcore.WarnLevel)
	logger := zap.New(core)

	form := url.Values{"consent_token": {"unused"}, "action": {"approve"}}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site\r\n"+strings.Repeat("b", 300))
	req.Header.Set("Origin", "https://evil.example\r\n"+strings.Repeat("a", 300))

	rr := httptest.NewRecorder()
	Consent(tm, logger, testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rr.Code)
	}
	entries := logs.FilterMessage("consent_csrf_rejected").All()
	if len(entries) != 1 {
		t.Fatalf("got %d consent_csrf_rejected logs, want 1", len(entries))
	}
	fields := entries[0].ContextMap()
	if fields["reason"] != "sec_fetch_site" {
		t.Errorf("reason = %v, want sec_fetch_site", fields["reason"])
	}
	loggedSFS, _ := fields["sec_fetch_site"].(string)
	if strings.ContainsAny(loggedSFS, "\r\n") || len(loggedSFS) > 200 || !strings.HasPrefix(loggedSFS, "cross-site") {
		t.Errorf("logged sec_fetch_site not sanitized/clamped: %q (len=%d)", loggedSFS, len(loggedSFS))
	}
	loggedOrigin, _ := fields["origin"].(string)
	if strings.ContainsAny(loggedOrigin, "\r\n") || len(loggedOrigin) > 200 || !strings.HasPrefix(loggedOrigin, "https://evil.example") {
		t.Errorf("logged origin not sanitized/clamped: %q (len=%d)", loggedOrigin, len(loggedOrigin))
	}
}

// TestConsent_ApproveRequiresConfirmation verifies that POST /consent
// refuses an unconfirmed approve (missing or wrong confirm value) by
// re-rendering the consent page with a notice, a fresh JTI, and a
// consent_unconfirmed warning log without issuing a flow cookie or IdP
// redirect, while Deny still succeeds without confirm.
func TestConsent_ApproveRequiresConfirmation(t *testing.T) {
	tm := newTestTokenManager(t)
	core, logs := observer.New(zapcore.WarnLevel)
	h := Consent(tm, zap.New(core), testBaseURL, testOAuth2Config(), ConsentConfig{})

	for _, tc := range []struct {
		name string
		form string
	}{
		{"missing_confirm", "action=approve"},
		{"wrong_confirm", "action=approve&confirm=no"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.TakeAll()
			tok := mintConsentToken(t, tm, "https://app.example.com/cb", "s")
			body := "consent_token=" + url.QueryEscape(tok) + "&" + tc.form
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			attachTestConsentCookie(req)
			rr := httptest.NewRecorder()
			h(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 re-rendered consent page", rr.Code)
			}
			got := rr.Body.String()
			if strings.Contains(got, `http-equiv="refresh"`) {
				t.Fatalf("unconfirmed approve must not render navigation interstitial:\n%s", got)
			}
			if !strings.Contains(got, "Please tick the confirmation box before approving.") {
				t.Errorf("re-rendered consent page missing confirmation notice:\n%s", got)
			}
			if !strings.Contains(got, `<input type="checkbox" name="confirm" value="yes" required>`) {
				t.Errorf("consent form missing required confirmation checkbox:\n%s", got)
			}
			if !strings.Contains(got, `name="action" value="deny" formnovalidate`) {
				t.Errorf("consent form Deny button missing formnovalidate:\n%s", got)
			}
			for _, c := range rr.Result().Cookies() {
				if strings.Contains(c.Name, "mcp_flow") {
					t.Errorf("unconfirmed approve must not set flow cookie %q", c.Name)
				}
			}
			warns := logs.FilterMessage("consent_unconfirmed").All()
			if len(warns) != 1 {
				t.Fatalf("got %d consent_unconfirmed warnings, want 1", len(warns))
			}
			if cid, _ := warns[0].ContextMap()["client_id"].(string); cid == "" {
				t.Errorf("consent_unconfirmed log missing client_id: %v", warns[0].ContextMap())
			}
		})
	}

	t.Run("unconfirmed_rerender_mints_fresh_jti_usable_with_replay_store", func(t *testing.T) {
		store := replay.NewMemoryStore()
		t.Cleanup(func() { _ = store.Close() })
		hReplay := Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{ReplayStore: store})

		origJTI := uuid.NewString()
		tok := mintConsentTokenWithJTI(t, tm, origJTI)
		var orig sealedConsent
		if err := tm.OpenJSON(tok, &orig, token.PurposeConsent); err != nil {
			t.Fatalf("open original consent token: %v", err)
		}

		req1 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader("consent_token="+url.QueryEscape(tok)+"&action=approve"))
		req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		attachTestConsentCookie(req1)
		rr1 := httptest.NewRecorder()
		hReplay(rr1, req1)
		if rr1.Code != http.StatusOK || strings.Contains(rr1.Body.String(), `http-equiv="refresh"`) {
			t.Fatalf("first unconfirmed submit: status=%d body=%s", rr1.Code, rr1.Body.String())
		}

		freshTok := extractConsentToken(t, rr1.Body.String())
		var fresh sealedConsent
		if err := tm.OpenJSON(freshTok, &fresh, token.PurposeConsent); err != nil {
			t.Fatalf("open re-rendered consent token: %v", err)
		}
		if fresh.JTI == "" || fresh.JTI == origJTI {
			t.Fatalf("re-rendered consent token JTI = %q, want fresh non-empty JTI != %q", fresh.JTI, origJTI)
		}
		if !fresh.ExpiresAt.Equal(orig.ExpiresAt) {
			t.Errorf("re-rendered ExpiresAt = %v, want original %v (must not extend TTL)", fresh.ExpiresAt, orig.ExpiresAt)
		}

		// Re-submitting the fresh token with confirm=yes must succeed even with
		// origJTI already claimed by the first POST.
		req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader("consent_token="+url.QueryEscape(freshTok)+"&action=approve&confirm=yes"))
		req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		attachTestConsentCookie(req2)
		rr2 := httptest.NewRecorder()
		hReplay(rr2, req2)
		if rr2.Code != http.StatusOK || !strings.Contains(rr2.Body.String(), `http-equiv="refresh"`) {
			t.Fatalf("confirmed submit with fresh JTI failed: status=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var sawFlowCookie bool
		for _, c := range rr2.Result().Cookies() {
			if strings.Contains(c.Name, "mcp_flow") {
				sawFlowCookie = true
			}
		}
		if !sawFlowCookie {
			t.Error("confirmed submit did not set mcp_flow cookie")
		}
	})

	t.Run("repeated_confirm_rejected", func(t *testing.T) {
		tok := mintConsentToken(t, tm, "https://app.example.com/cb", "s")
		body := "consent_token=" + url.QueryEscape(tok) + "&action=approve&confirm=yes&confirm=yes"
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		attachTestConsentCookie(req)
		rr := httptest.NewRecorder()
		h(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("repeated confirm status = %d, want 400", rr.Code)
		}
	})

	t.Run("deny_succeeds_without_confirm", func(t *testing.T) {
		tok := mintConsentToken(t, tm, "https://app.example.com/cb", "s")
		body := "consent_token=" + url.QueryEscape(tok) + "&action=deny"
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		attachTestConsentCookie(req)
		rr := httptest.NewRecorder()
		h(rr, req)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `http-equiv="refresh"`) {
			t.Fatalf("deny without confirm failed: status=%d body=%s", rr.Code, rr.Body.String())
		}
	})
}
