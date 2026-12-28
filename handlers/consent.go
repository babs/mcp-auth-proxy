package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/config"
	"github.com/babs/mcp-auth-proxy/v2/metrics"
	"github.com/babs/mcp-auth-proxy/v2/replay"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/net/idna"
	"golang.org/x/oauth2"
)

// consentTTL bounds how long a sealedConsent stays usable.
//
// 5 minutes is enough for a real human to read the page, glance at
// the redirect host, and click — and short enough that a stolen
// blob (which can only redirect to the registered redirect_uri the
// user just saw, not an attacker-chosen one) has minimal residual
// value.
const consentTTL = 5 * time.Minute

// Consent cookie names bound to sealedConsent.BrowserNonce. HTTPS uses
// the __Host- prefix (RFC 6265bis §4.1.3.2: Secure, Path=/, no Domain)
// so no sibling subdomain can fixate it; plain HTTP loopback dev drops
// the prefix because browsers reject __Host- without Secure.
const (
	ConsentCookieNameHTTPS = "__Host-mcp_consent"
	ConsentCookieNameHTTP  = "mcp_consent"
)

// Flow cookie names bound to sealedSession.BrowserNonce. Separate from
// the consent cookie because this one has to be SameSite=Lax: a Strict
// cookie is withheld on the cross-site return from the IdP.
const (
	FlowCookieNameHTTPS = "__Host-mcp_flow"
	FlowCookieNameHTTP  = "mcp_flow"
)

const consentNonceHexLen = 32 // 16 random bytes hex-encoded

func consentCookieConfig(baseURL string) (name string, secure bool) {
	if strings.HasPrefix(strings.ToLower(baseURL), "https://") {
		return ConsentCookieNameHTTPS, true
	}
	return ConsentCookieNameHTTP, false
}

func validConsentNonce(s string) bool {
	if len(s) != consentNonceHexLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func hashConsentNonce(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// resolveConsentNonce reuses an existing valid consent cookie from the
// same browser so parallel auth tabs do not invalidate each other, or
// mints a fresh 128-bit nonce when absent or malformed.
func resolveConsentNonce(r *http.Request, cookieName string) (string, error) {
	if r != nil {
		for _, c := range r.CookiesNamed(cookieName) {
			if validConsentNonce(c.Value) {
				return c.Value, nil
			}
		}
	}
	b := make([]byte, consentNonceHexLen/2)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func consentCookieMatches(r *http.Request, cookieName, expectedHash string) (bool, string) {
	if expectedHash == "" {
		return false, "token_unbound"
	}
	cookies := r.CookiesNamed(cookieName)
	if len(cookies) == 0 {
		return false, "cookie_missing"
	}
	for _, c := range cookies {
		if !validConsentNonce(c.Value) {
			continue
		}
		got := hashConsentNonce(c.Value)
		if subtle.ConstantTimeCompare([]byte(got), []byte(expectedHash)) == 1 {
			return true, ""
		}
	}
	return false, "cookie_mismatch"
}

func flowCookieConfig(baseURL string) (name string, secure bool) {
	if _, secure = consentCookieConfig(baseURL); secure {
		return FlowCookieNameHTTPS, true
	}
	return FlowCookieNameHTTP, false
}

// bindFlowToBrowser sets the flow cookie and returns the digest to seal
// in the session. Call it only once the flow is approved: the cookie is
// what lets this browser, and no other, complete it at /callback.
func bindFlowToBrowser(w http.ResponseWriter, r *http.Request, baseURL string) (string, error) {
	name, secure := flowCookieConfig(baseURL)
	nonce, err := resolveConsentNonce(r, name)
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is false only on http:// loopback dev
		Name:     name,
		Value:    nonce,
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	return hashConsentNonce(nonce), nil
}

// consentOriginAllowed rejects cross-origin browser submissions via Fetch
// Metadata and Origin; Origin: null is allowed only with Sec-Fetch-Site:
// same-origin (covers effective no-referrer from extensions or HTML rewrites).
func consentOriginAllowed(r *http.Request, baseURL string) (bool, string) {
	sfs := r.Header.Values("Sec-Fetch-Site")
	if len(sfs) > 1 {
		return false, "sec_fetch_site_repeated"
	}
	if len(sfs) == 1 && sfs[0] != "same-origin" {
		return false, "sec_fetch_site"
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false, "origin_repeated"
	}
	if len(origins) == 1 {
		if origins[0] == "null" {
			if len(sfs) == 1 && sfs[0] == "same-origin" {
				return true, ""
			}
			return false, "origin_mismatch"
		}
		if !equalOrigin(origins[0], baseURL) {
			return false, "origin_mismatch"
		}
	}
	return true, ""
}

func equalOrigin(origin, baseURL string) bool {
	if origin == "" || origin == "null" || strings.Contains(origin, "#") {
		return false
	}
	ou, err := url.Parse(origin)
	if err != nil || ou.Scheme == "" || ou.Host == "" || ou.Opaque != "" || ou.User != nil ||
		ou.Path != "" || ou.RawQuery != "" || ou.ForceQuery || ou.Fragment != "" || ou.RawFragment != "" {
		return false
	}
	bu, err := url.Parse(baseURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(ou.Scheme, bu.Scheme) && equalHostPort(ou, bu)
}

// consentPageData is the model passed to the embedded HTML template.
// All fields go through html/template's contextual escaping so an
// attacker-supplied client_name (filtered by clientNameForbidden at
// /register and in CIMD documents, otherwise arbitrary printable text)
// cannot inject markup or scripts.
type consentPageData struct {
	ClientName      string
	ClientHost      string
	ResourceName    string
	RedirectDisplay string
	ResourceURI     string
	ConsentToken    string
	ApproveURL      string
	HasClientName   bool
	HasClientHost   bool
	HasResourceURI  bool
	// LoopbackRedirect adds the "runs on this computer" notice: the
	// requested redirect_uri is loopback, so any local program could be
	// the requester.
	LoopbackRedirect bool
	// ReplayNotice is set when this render replaces a rejected
	// replayed submit — the user sees why they are being asked again.
	ReplayNotice bool
	// ConfirmNotice is set when POST /consent received action=approve
	// without the confirmation checkbox (e.g. a double-clickjacking click
	// or a browser that ignored HTML5 required validation).
	ConfirmNotice bool
}

// consentTmpl is the proxy-rendered consent page. Plain HTML, no
// JavaScript, CSP-tight (consentPageCSP, set self-contained by
// renderConsent — it overrides the security-headers middleware
// baseline) — the only interactivity is the two submit buttons on
// the embedded form. Keeping the page free of remote subresources
// also keeps the operator from having to relax CSP just to render
// consent.
var consentTmpl = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="same-origin">
  <title>Authorize MCP client</title>
  <style>` + consentPageStyle + `</style>
</head>
<body>
<main>
  <h1>Authorize this MCP client?</h1>
  {{if .ReplayNotice}}
  <p class="notice">Your previous response was already processed. If you
  want to authorize this client again, please confirm below.</p>
  {{end}}
  {{if .ConfirmNotice}}
  <p class="notice">Please tick the confirmation box before approving.</p>
  {{end}}
  {{if .HasClientName}}
  <p><strong><bdi>{{.ClientName}}</bdi></strong>{{if .HasClientHost}} (<code>{{.ClientHost}}</code>){{end}} is requesting access to {{if .ResourceName}}<strong>{{.ResourceName}}</strong>{{else}}this MCP service{{end}}.</p>
  {{else if .HasClientHost}}
  <p>An MCP client published at <code>{{.ClientHost}}</code> is requesting access to {{if .ResourceName}}<strong>{{.ResourceName}}</strong>{{else}}this MCP service{{end}}. The client did not provide a name.</p>
  {{else}}
  <p>An MCP client is requesting access to {{if .ResourceName}}<strong>{{.ResourceName}}</strong>{{else}}this MCP service{{end}}. The client did not provide a registered name.</p>
  {{end}}
  {{if .LoopbackRedirect}}
  <p class="notice">This client runs on this computer. Any program running
  here could present this screen; approve only if you started the request.</p>
  {{end}}

  <dl>
    <dt>Will redirect to</dt>
    <dd>{{.RedirectDisplay}}</dd>
    {{if .HasResourceURI}}
    <dt>Resource</dt>
    <dd>{{.ResourceURI}}</dd>
    {{end}}
  </dl>

  <p class="hint">
    Approving redirects you to your identity provider to sign in. If
    you did not initiate this request, deny.
  </p>

  <form method="POST" action="{{.ApproveURL}}">
    <input type="hidden" name="consent_token" value="{{.ConsentToken}}">
    <label class="confirm">
      <input type="checkbox" name="confirm" value="yes" required>
      <span>I initiated this sign-in request</span>
    </label>
    {{/* Deny button first by deliberate choice: pressing Enter inside
         the form submits via the first button, so an accidental Enter
         denies rather than grants. formnovalidate lets Deny succeed
         without ticking the confirmation box. Don't reorder for visual
         prominence without thinking through the safe-default consequence. */}}
    <div class="actions">
      <button class="deny"    type="submit" name="action" value="deny" formnovalidate>Deny</button>
      <button class="approve" type="submit" name="action" value="approve">Approve &amp; sign in</button>
    </div>
  </form>
</main>
</body>
</html>
`))

// navInterstitialTmpl carries the user from a /consent form POST to
// the next location: the IdP authorize URL on approve, the client
// redirect_uri error envelope on deny / server error.
//
// WHY a 200 page instead of a 302: Chromium enforces the consent
// page's form-action directive against EVERY hop of the redirect
// chain a form submit initiates (CSP §6.5 "form submission" check,
// "navigate" algorithm; Firefox and Safari check only the immediate
// action= URL). With a live IdP session the chain runs POST /consent
// → IdP authorize → /callback → client redirect_uri → any further
// redirects the CLIENT performs (e.g. Power Platform's
// global.consent.azure-apim.net hops onward to a regional UI
// origin). Those client-side hops are unknowable in advance, so no
// form-action source list can ever be complete — enumerating origins
// (#33 IdP extras, #35 redirect_uri) was whack-a-mole. Terminating
// the form navigation at this same-origin 200 ends form-action
// enforcement; the meta refresh then starts a regular navigation
// that form-action does not govern. Meta refresh needs no
// JavaScript, so script-src stays 'none'.
//
// {{.URL}} in the content attribute is HTML-escaped (quotes, <, &). A
// registered redirect_uri may put a raw `;` in it, which is safe: the
// meta-refresh parse algorithm takes everything after an unquoted
// "url=" as the URL. {{.Href}} is a whole attribute because
// html/template normalizes a URL it places in href ("%zz" becomes
// "%25zz"), and the link must navigate to the same bytes.
var navInterstitialTmpl = template.Must(template.New("nav").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <meta http-equiv="refresh" content="0;url={{.URL}}">
  <title>Continuing&hellip;</title>
  <style>` + navInterstitialStyle + `</style>
</head>
<body>
<p>Continuing&hellip; If you are not redirected automatically,
<a {{.Href}}>click here</a>.</p>
</body>
</html>
`))

// navPageData is the model of navInterstitialTmpl; build it with
// newNavPageData so both fields name the same target.
type navPageData struct {
	URL  template.URL
	Href template.HTMLAttr
}

func newNavPageData(targetURL string) navPageData {
	return navPageData{
		URL:  template.URL(targetURL),                                          //nolint:gosec // G203: navTargetRefusal ran on it
		Href: template.HTMLAttr(`href="` + html.EscapeString(targetURL) + `"`), //nolint:gosec // G203: escaped here, quoted attribute
	}
}

// renderNavInterstitial answers a /consent form POST with the
// same-origin chain-breaking page described on navInterstitialTmpl.
func renderNavInterstitial(w http.ResponseWriter, r *http.Request, logger *zap.Logger, targetURL string) {
	// The target URL embeds a single-use sealed session (approve) or
	// the client's error envelope — renderHTMLPage marks it no-store.
	if reason, u := navTargetRefusal(targetURL); reason != "" {
		metrics.PageRenderFailed.WithLabelValues("interstitial").Inc()
		// No parse error: it quotes the full target, code and state included.
		fields := []zap.Field{zap.String("reason", reason)}
		if u != nil {
			fields = append(fields, zap.String("scheme", u.Scheme))
		}
		logger.Warn("nav_interstitial_refused", fields...)
		writeOAuthError(w, r, http.StatusInternalServerError, "server_error", "internal error", codeInterstitialFailed)
		return
	}
	// html/template rewrites non-http(s) URLs to #ZgotmplZ; scheme denylist checked above.
	if err := renderHTMLPage(w, "interstitial", http.StatusOK, navInterstitialCSP, navInterstitialTmpl, newNavPageData(targetURL)); err != nil {
		logger.Warn("nav_interstitial_execute_failed", zap.Error(err))
		writeOAuthError(w, r, http.StatusInternalServerError, "server_error", "internal error", codeInterstitialFailed)
	}
}

// navTargetRefusal returns why the interstitial must not navigate to
// target ("" = allowed): unparsable, relative (no scheme), or a denied scheme.
func navTargetRefusal(target string) (reason string, u *url.URL) {
	u, err := url.Parse(target)
	switch {
	case err != nil:
		return "parse", nil
	case u.Scheme == "":
		return "empty_scheme", u
	case config.IsDeniedRedirectScheme(u.Scheme):
		return "denied", u
	}
	return "", u
}

// consentNavError delivers redirectAuthzError's RFC 6749 §4.1.2.1
// error envelope through the interstitial. Responses to the consent
// form POST must not 302 cross-origin — Chromium would block the
// redirect against the consent page's form-action 'self'. Same
// parse-failure fallback as redirectAuthzError: a proxy-hosted error
// response, negotiated (JSON, or the page on a browser-facing route).
func consentNavError(w http.ResponseWriter, r *http.Request, logger *zap.Logger, consent sealedConsent, errCode, errDesc, audience string) {
	target, err := authzErrorURL(consent.RedirectURI, consent.OriginalState, errCode, errDesc, audience)
	if err != nil {
		writeOAuthError(w, r, http.StatusBadRequest, errCode, errDesc, codeRedirectURIMalformed)
		return
	}
	renderNavInterstitial(w, r, logger, target)
}

// renderConsent seals the validated /authorize parameters into a
// sealedConsent token and writes the consent HTML page. The token
// is the only thing carried across the user click — POST /consent
// reopens it, runs the original Phase-3 logic (mint nonce + upstream
// PKCE verifier + sealedSession), and redirects to the IdP.
//
// On a seal failure we deliver the error envelope to the registered
// redirect_uri (server_error, RFC 6749 §4.1.2.1) via the
// interstitial rather than rendering a partial page — the client is
// already trusted at this point in the flow. The interstitial (not
// a 302) because this renderer also answers the POST /consent
// replay path, where a cross-origin redirect would trip form-action.
//
// replayNotice=true adds the "previous response already processed"
// banner — set only by the POST /consent replay re-render; the
// GET /authorize first render passes false.
func renderConsent(w http.ResponseWriter, r *http.Request, tm *token.Manager, logger *zap.Logger, baseURL, resourceName string, consent sealedConsent, replayNotice bool) {
	renderConsentWithNotice(w, r, tm, logger, baseURL, resourceName, consent, replayNotice, false)
}

func renderConsentWithNotice(w http.ResponseWriter, r *http.Request, tm *token.Manager, logger *zap.Logger, baseURL, resourceName string, consent sealedConsent, replayNotice, confirmNotice bool) {
	cookieName, secure := consentCookieConfig(baseURL)
	nonce, err := resolveConsentNonce(r, cookieName)
	if err != nil {
		logger.Error("consent_nonce_failed", zap.Error(err))
		consentNavError(w, r, logger, consent, "server_error", "internal error", baseURL)
		return
	}
	consent.BrowserNonce = hashConsentNonce(nonce)

	consentToken, err := tm.SealJSON(consent, token.PurposeConsent)
	if err != nil {
		logger.Error("consent_seal_failed", zap.Error(err))
		consentNavError(w, r, logger, consent, "server_error", "internal error", baseURL)
		return
	}

	data := consentPageData{
		ClientName:       consent.ClientName,
		HasClientName:    consent.ClientName != "",
		ClientHost:       displayHost(consent.ClientHost),
		HasClientHost:    consent.ClientHost != "",
		LoopbackRedirect: consent.LoopbackRedirect,
		ResourceName:     resourceName,
		ResourceURI:      consent.Resource,
		HasResourceURI:   consent.Resource != "" && resourceName == "",
		RedirectDisplay:  redirectDisplay(consent.RedirectURI),
		ConsentToken:     consentToken,
		ApproveURL:       baseURL + "/consent",
		ReplayNotice:     replayNotice,
		ConfirmNotice:    confirmNotice,
	}

	// Bind the rendered page to this browser before headers are flushed.
	// SameSite=Strict prevents cross-site form POSTs from carrying it;
	// __Host- on HTTPS prevents sibling subdomains from fixating it.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is true for every https:// baseURL (__Host- prefix) and false only on http:// loopback dev
		Name:     cookieName,
		Value:    nonce,
		Path:     "/",
		MaxAge:   int(consentTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})

	// Consent page must not be cached: a back-button replay after a
	// completed flow would re-show the form against a stale (and
	// possibly already-redeemed) consent token — renderHTMLPage marks
	// it no-store.
	//
	// The shared securityHeaders middleware sets `default-src 'none'`
	// which is right for every other public response (JSON / 302 /
	// 4xx) but blocks the consent page's inline <style> block. Relax
	// style-src for this response only; script-src stays default
	// (none) so the page remains JavaScript-free, and frame-ancestors
	// stays none so the consent UI cannot be framed by an attacker
	// origin. form-action is 'self'-only — the POST is answered by
	// the same-origin interstitial, see consentPageCSP.
	// Match the template's same-origin referrer meta so Chrome/Safari send a
	// real Origin on POST /consent; the POST interstitial restores no-referrer.
	w.Header().Set("Referrer-Policy", "same-origin")
	if err := renderHTMLPage(w, "consent", http.StatusOK, consentPageCSP, consentTmpl, data); err != nil {
		w.Header().Del("Set-Cookie")
		w.Header().Set("Referrer-Policy", "no-referrer")
		logger.Error("consent_template_execute_failed", zap.Error(err))
		consentNavError(w, r, logger, consent, "server_error", "internal error", baseURL)
	}
}

// redirectDisplay is the consent page's "Will redirect to" text:
// host[:port] for http(s) (see displayHost), the registered URI without
// its query for a custom scheme (raw on parse failure).
func redirectDisplay(redirectURI string) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return redirectURI
	}
	if !config.IsWebScheme(u.Scheme) { // raw keeps percent-escapes, so no bidi/space spoofing
		uri, _, _ := strings.Cut(redirectURI, "?")
		return uri
	}
	if u.Host == "" {
		return redirectURI
	}
	return displayHost(u.Host)
}

// displayHost renders a URL host[:port] in printable ASCII, so that no
// Unicode lookalike, invisible character or capital I posing as an l
// reaches the reader. As a browser does before it connects, letters are
// lower-cased and a non-ASCII host takes the ASCII form idna maps it to;
// it is percent-escaped when idna refuses it or leaves nothing.
// ASCII hosts skip idna, which refuses names in use (my_host).
func displayHost(host string) string {
	// Byte by byte: strings.ToLower would replace invalid UTF-8.
	b := []byte(host)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	host = string(b)
	if !strings.ContainsFunc(host, func(c rune) bool { return c <= 0x20 || c >= 0x7f }) {
		return host
	}
	u := url.URL{Host: host}
	ascii, err := idna.Lookup.ToASCII(u.Hostname())
	if err != nil || ascii == "" {
		return strings.TrimPrefix(u.String(), "//")
	}
	if port := u.Port(); port != "" {
		return net.JoinHostPort(ascii, port)
	}
	return ascii
}

// ConsentConfig holds optional dependencies for the consent
// approval handler. Mirrors the shape of CallbackConfig.
type ConsentConfig struct {
	// ReplayStore, when non-nil, enforces single-use semantics on the
	// consent token's JTI: a captured consent_token can be POSTed at
	// most once. nil = stateless fallback (configured opt-out — the
	// token is still audience- and TTL-bound).
	ReplayStore replay.Store
	// ResourceName mirrors the AuthorizeConfig field of the same
	// name. Needed because a detected replay re-renders the consent
	// page (fresh JTI) instead of returning a dead-end 400.
	ResourceName string
}

// Consent handles POST /consent (consent-page approval submit).
//
// Replays /authorize Phase 3 on approval: opens the sealedConsent,
// mints the upstream OIDC nonce and PKCE verifier, seals a
// sealedSession, and answers with the navigation interstitial
// targeting the IdP (see renderNavInterstitial for why not a 302).
// The original sealedClient is NOT reopened here — the consent blob
// carries only the inner client_id UUID, not the sealed
// registration handle, so a re-validation would have nothing to
// re-validate against. The audience + TTL + AAD-purpose triple
// binding on the consent blob is the integrity check.
//
// On deny: answers with the interstitial targeting the user's
// registered redirect_uri carrying `error=access_denied` per
// RFC 6749 §4.1.2.1.
//
// CSRF: two independent controls guard POST /consent:
//  1. Cross-origin rejection via Sec-Fetch-Site and Origin against
//     baseURL (rejects cross-site form submits before touching the
//     token or replay store).
//  2. Browser-binding cookie: renderConsent sets an HttpOnly,
//     SameSite=Strict cookie (__Host-mcp_consent on HTTPS) and seals
//     its SHA-256 digest into sealedConsent.BrowserNonce. POST /consent
//     verifies the match in constant time before claiming JTI, so a
//     consent_token pre-fetched server-side from GET /authorize cannot
//     be auto-submitted in a victim's browser.
//
// Replay defense: when ConsentConfig.ReplayStore is wired, the
// consent token's JTI is claimed single-use before either branch
// runs. Each GET /authorize render mints a fresh JTI so the
// back-button case still works (a re-render gets a new claim
// slot); a stolen consent_token can be POSTed at most once. Empty
// JTI (token sealed by an older binary still in flight during
// rollout) falls through to the prior stateless behavior.
//
// A detected replay re-renders the consent page with a fresh JTI
// instead of returning a dead-end 400. This loses nothing: the
// protected action is the approval *decision* (the replayed blob
// never auto-approves — a new explicit click is required), and
// /authorize is unauthenticated, so anyone holding the client's
// authorize URL can obtain a fresh consent page anyway. It fixes
// the back-button / double-submit UX where the user's second
// Approve used to land on a JSON error.
func Consent(tm *token.Manager, logger *zap.Logger, baseURL string, oauth2Cfg *oauth2.Config, cfg ConsentConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)

		// Mirrors the /token guard: a sealed consent_token sent via
		// the URL query would end up in access logs, browser history,
		// Referer headers, and any intermediary cache. Reject the
		// request rather than silently accepting via r.ParseForm
		// merging URL and body into r.Form.
		if r.URL.RawQuery != "" {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "consent endpoint parameters must be in the request body, not the URL query", codeConsentQueryParamsForbidden)
			return
		}

		// Discovery advertises no client-auth scheme; an Authorization
		// header on /consent is meaningless and lets a confused
		// client believe the credential was honoured. Mirrors the
		// /token guard.
		// 400, not 401: RFC 7235 §3.1 makes WWW-Authenticate mandatory
		// on every 401, and a challenge here would pop a browser
		// credential dialog on an endpoint that rejects credentials by
		// design. invalid_request fits — the request carries a header
		// it must not.
		if r.Header.Get("Authorization") != "" {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "this consent endpoint does not authenticate clients; retry without the Authorization header", codeConsentAuthHeaderPresent)
			return
		}

		// Defense in depth: reject cross-origin form POSTs before parsing
		// the token or touching the replay store.
		if ok, reason := consentOriginAllowed(r, baseURL); !ok {
			metrics.AccessDenied.WithLabelValues("consent_csrf").Inc()
			logger.Warn("consent_csrf_rejected",
				zap.String("reason", reason),
				zap.String("sec_fetch_site", sanitizeErrorDescription(strings.Join(r.Header.Values("Sec-Fetch-Site"), ", "))),
				zap.String("origin", sanitizeErrorDescription(strings.Join(r.Header.Values("Origin"), ", "))),
			)
			writeOAuthError(w, r, http.StatusForbidden, "invalid_request", "cross-origin consent submission is not allowed", codeConsentOriginMismatch)
			return
		}

		if err := r.ParseForm(); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeOAuthError(w, r, http.StatusRequestEntityTooLarge, "invalid_request", "request body exceeds the 1 MB cap", codeConsentBodyTooLarge)
				return
			}
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "malformed form body", codeConsentFormMalformed)
			return
		}
		if rejectRepeatedParams(w, r, r.Form, "consent_token", "action", "confirm") {
			return
		}

		consentTokenStr := r.FormValue("consent_token")
		action := r.FormValue("action")
		if consentTokenStr == "" {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "consent token is required", codeConsentTokenMissing)
			return
		}

		var consent sealedConsent
		if err := tm.OpenJSON(consentTokenStr, &consent, token.PurposeConsent); err != nil {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "consent token invalid or expired", codeConsentTokenInvalid)
			return
		}
		if consent.Typ != token.PurposeConsent {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "consent token invalid or expired", codeConsentTokenInvalid)
			return
		}
		if consent.Audience != baseURL {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "consent token bound to a different audience", codeConsentTokenAudienceMismatch)
			return
		}
		if time.Now().After(consent.ExpiresAt) {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "consent token expired", codeConsentTokenExpired)
			return
		}

		// Verify the token was minted for this browser before claiming JTI,
		// so a cross-site submit cannot burn a victim's slot or reach the IdP.
		cookieName, _ := consentCookieConfig(baseURL)
		if ok, reason := consentCookieMatches(r, cookieName, consent.BrowserNonce); !ok {
			metrics.AccessDenied.WithLabelValues("consent_csrf").Inc()
			logger.Warn("consent_csrf_rejected",
				zap.String("reason", reason),
				zap.String("client_id", consent.ClientID),
			)
			writeOAuthError(w, r, http.StatusForbidden, "invalid_request", "consent session cookie is missing or does not match", codeConsentCookieInvalid)
			return
		}

		// Single-use claim on the consent JTI — applies BEFORE the
		// approve/deny branch so a captured token cannot be replayed
		// for either decision. Mirrors the /token authorization-code
		// claim policy: nil store = stateless fallback (configured
		// opt-out); ErrAlreadyClaimed = 400 + replay metric; other
		// backend errors = fail-closed 503 so we never proceed
		// against an uncertain replay-state result. Empty JTI is the
		// in-flight-rollout fallback (older binary sealed the token
		// before this field existed).
		if cfg.ReplayStore != nil && consent.JTI != "" {
			remaining := max(time.Until(consent.ExpiresAt), time.Second)
			key := replay.NamespacedKey("consent", consent.JTI)
			if err := cfg.ReplayStore.ClaimOnce(r.Context(), key, remaining); err != nil {
				if errors.Is(err, replay.ErrAlreadyClaimed) {
					metrics.ReplayDetected.WithLabelValues("consent").Inc()
					logger.Warn("consent_token_replay",
						zap.String("jti", consent.JTI),
						zap.String("client_id", consent.ClientID),
					)
					// Re-render with a fresh single-use slot rather
					// than a dead-end 400 — the blob is authentic,
					// unexpired and audience-bound (all checked
					// above), only its JTI is spent. The fresh token
					// still requires a new explicit click, so the
					// single-use guarantee on the *decision* holds.
					// ExpiresAt is deliberately NOT refreshed: the
					// consentTTL window counts from the original
					// /authorize render, otherwise replay→re-render
					// cycles would keep a captured blob alive
					// indefinitely.
					consent.JTI = uuid.New().String()
					renderConsent(w, r, tm, logger, baseURL, cfg.ResourceName, consent, true)
					return
				}
				// Reuse the same access_denied{replay_store_unavailable}
				// counter as /token rather than a per-site counter — a
				// Redis outage hits every claim site at once and a single
				// alerting rule on this counter covers all of them.
				logger.Error("replay_store_error", zap.String("op", "claim_consent"), zap.Error(err))
				metrics.AccessDenied.WithLabelValues("replay_store_unavailable").Inc()
				retryAfterReplayStore(w.Header())
				writeOAuthError(w, r, http.StatusServiceUnavailable, "server_error", "replay store unavailable", codeReplayStoreUnavailable)
				return
			}
		}

		if action == "deny" {
			// Counted on a dedicated funnel counter rather than
			// AccessDenied: clicking Deny is a normal expected user
			// action, not a policy rejection — mixing it into the
			// denial taxonomy would noise up alerts wired against
			// actual policy violations.
			metrics.ConsentDecisions.WithLabelValues("denied").Inc()
			logger.Info("consent_denied",
				zap.String("client_id", consent.ClientID),
				zap.String("client_name", consent.ClientName),
			)
			consentNavError(w, r, logger, consent, "access_denied", "user declined to authorize this client", baseURL)
			return
		}
		if action != "approve" {
			writeOAuthError(w, r, http.StatusBadRequest, "invalid_request", "action must be approve or deny", codeConsentActionInvalid)
			return
		}
		// Require the confirmation checkbox on approve so a single misplaced
		// click (double-clickjacking) cannot submit an approval to the IdP.
		// Re-render with a fresh JTI (keeping the original ExpiresAt) instead
		// of a dead-end 400 so a real user can still tick the box and continue.
		if r.FormValue("confirm") != "yes" {
			logger.Warn("consent_unconfirmed",
				zap.String("client_id", consent.ClientID),
			)
			consent.JTI = uuid.New().String()
			renderConsentWithNotice(w, r, tm, logger, baseURL, cfg.ResourceName, consent, false, true)
			return
		}

		// Phase-3 replay. Same shape as the inline /authorize path
		// when RenderConsentPage is false.
		//
		// Upstream OIDC nonce (H3): random 32 hex, bound to this
		// session, verified against the id_token at /callback.
		// Same shape as /authorize so IdP logs see one nonce
		// format for every flow regardless of which path the
		// proxy used.
		nonceBytes := make([]byte, 16)
		if _, err := rand.Read(nonceBytes); err != nil {
			consentNavError(w, r, logger, consent, "server_error", "internal error", baseURL)
			return
		}
		nonce := hex.EncodeToString(nonceBytes)
		// Upstream PKCE verifier — independent of the client's
		// downstream challenge.
		upstreamVerifier := oauth2.GenerateVerifier()

		// H6: regenerate the server-side PKCE pair when the consent
		// blob recorded that /authorize was operating in PKCE-relaxed
		// mode without a client-supplied challenge.
		var svrVerifier, svrChallenge, sessionChallenge string
		sessionChallenge = consent.CodeChallenge
		if consent.SvrChallengeRequested {
			svrVerifier = oauth2.GenerateVerifier()
			svrChallenge = ComputePKCEChallenge(svrVerifier)
			sessionChallenge = svrChallenge
		}

		browserNonce, err := bindFlowToBrowser(w, r, baseURL)
		if err != nil {
			logger.Error("flow_nonce_generation_failed", zap.Error(err))
			consentNavError(w, r, logger, consent, "server_error", "internal error", baseURL)
			return
		}

		session := sealedSession{
			BrowserNonce:  browserNonce,
			ClientID:      consent.ClientID,
			RedirectURI:   consent.RedirectURI,
			CodeChallenge: sessionChallenge,
			OriginalState: consent.OriginalState,
			Nonce:         nonce,
			PKCEVerifier:  upstreamVerifier,
			SvrVerifier:   svrVerifier,
			SvrChallenge:  svrChallenge,
			SessionID:     uuid.New().String(),
			Typ:           token.PurposeSession,
			Audience:      baseURL,
			Resource:      consent.Resource,
			ExpiresAt:     time.Now().Add(sessionTTL),
		}

		internalState, err := tm.SealJSON(session, token.PurposeSession)
		if err != nil {
			logger.Error("session_seal_failed", zap.Error(err))
			consentNavError(w, r, logger, consent, "server_error", "internal error", baseURL)
			return
		}

		authURL := oauth2Cfg.AuthCodeURL(internalState,
			oauth2.SetAuthURLParam("response_mode", "query"),
			oauth2.SetAuthURLParam("nonce", nonce),
			oauth2.S256ChallengeOption(upstreamVerifier),
		)

		// The approval is counted even if the interstitial then fails
		// (template error or denied/unparsable target answers a 500).
		//
		// 200 interstitial, NOT a 302: see navInterstitialTmpl — a
		// redirect here would re-enter Chromium's form-action chain
		// enforcement that the interstitial exists to terminate.
		logger.Info("consent_approved",
			zap.String("client_id", consent.ClientID),
			zap.String("client_name", consent.ClientName),
		)
		metrics.ConsentDecisions.WithLabelValues("approved").Inc()
		renderNavInterstitial(w, r, logger, authURL)
	}
}
