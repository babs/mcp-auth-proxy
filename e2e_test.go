package main

import (
	"compress/gzip"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/babs/mcp-auth-proxy/v2/config"
	"github.com/babs/mcp-auth-proxy/v2/handlers"
	"github.com/babs/mcp-auth-proxy/v2/middleware"
	"github.com/babs/mcp-auth-proxy/v2/proxy"
	"github.com/babs/mcp-auth-proxy/v2/replay"
	"github.com/babs/mcp-auth-proxy/v2/token"
)

// mockOIDCProvider spins up a fake OIDC provider with discovery, JWKS, and token endpoint.
type mockOIDCProvider struct {
	Server        *httptest.Server
	PrivateKey    *rsa.PrivateKey
	ClientID      string
	EmailVerified *bool // when non-nil, included in issued id_tokens
	// Nonce is echoed into the id_token's "nonce" claim at /token, mimicking a
	// real OIDC provider that received a nonce on the authorization request.
	// Tests set this from the upstream Location header before driving /callback.
	Nonce string
	// TokenHandler, when set, answers /token instead of the default
	// authorization_code response (forwarding tests need refresh grants).
	TokenHandler http.HandlerFunc
}

func newMockOIDCProvider(t *testing.T) *mockOIDCProvider {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	m := &mockOIDCProvider{
		PrivateKey: privateKey,
		ClientID:   "test-oidc-client",
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		baseURL := m.Server.URL
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                baseURL,
			"authorization_endpoint":                baseURL + "/authorize",
			"token_endpoint":                        baseURL + "/token",
			"jwks_uri":                              baseURL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		jwk := jose.JSONWebKey{
			Key:       &privateKey.PublicKey,
			KeyID:     "test-key-1",
			Algorithm: "RS256",
			Use:       "sig",
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if m.TokenHandler != nil {
			m.TokenHandler(w, r)
			return
		}
		idToken := m.signIDToken(t, "test-subject-123", "user@example.com", "Test User", []string{"mcp-users", "dev"}, m.EmailVerified, m.Nonce)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token": "upstream-access-token-xyz",
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     idToken,
		})
	})

	m.Server = httptest.NewServer(mux)
	return m
}

func (m *mockOIDCProvider) signIDToken(t *testing.T, sub, email, name string, groups []string, emailVerified *bool, nonce string) string {
	t.Helper()

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: m.PrivateKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "test-key-1"),
	)
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}

	now := time.Now()
	claims := map[string]any{
		"iss":   m.Server.URL,
		"sub":   sub,
		"aud":   m.ClientID,
		"email": email,
		"name":  name,
		"iat":   now.Unix(),
		"exp":   now.Add(10 * time.Minute).Unix(),
	}
	if len(groups) > 0 {
		claims["groups"] = groups
	}
	if emailVerified != nil {
		claims["email_verified"] = *emailVerified
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}

	raw, err := josejwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatalf("sign id_token: %v", err)
	}
	return raw
}

func (m *mockOIDCProvider) Close() {
	m.Server.Close()
}

// mockMCPServer records incoming requests for assertions.
type mockMCPServer struct {
	Server            *httptest.Server
	LastRequestSub    string
	LastRequestEmail  string
	LastRequestGroups string
	LastAuthHeader    string
	LastRequestPath   string
	RequestCount      int
}

func newMockMCPServer(t *testing.T) *mockMCPServer {
	t.Helper()
	m := &mockMCPServer{}

	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.LastRequestSub = r.Header.Get("X-User-Sub")
		m.LastRequestEmail = r.Header.Get("X-User-Email")
		m.LastRequestGroups = r.Header.Get("X-User-Groups")
		m.LastAuthHeader = r.Header.Get("Authorization")
		m.LastRequestPath = r.URL.Path
		m.RequestCount++

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	}))

	return m
}

func (m *mockMCPServer) Close() {
	m.Server.Close()
}

// buildTestProxy wires up the full proxy router using real components
// but pointing at mock OIDC and mock MCP.
// testProxyOptions switches optional features on in buildTestProxy.
type testProxyOptions struct {
	// forwardIdPToken wires UPSTREAM_FORWARD_IDP_TOKEN end to end, with
	// extraScopes appended to the IdP scopes and an in-memory replay
	// store so single-use claims and their release are exercised.
	forwardIdPToken bool
	extraScopes     []string
	// redirectURIsExtra wires REDIRECT_URIS_EXTRA into /register and
	// /authorize.
	redirectURIsExtra config.RedirectAllowlist
	// redirectURIsAllowlist wires REDIRECT_URIS_ALLOWLIST into /register,
	// /authorize and /token.
	redirectURIsAllowlist config.WebRedirectAllowlist
	// cimd wires a Client ID Metadata Document resolver into /authorize,
	// /token and the AS metadata; nil = CIMD_ENABLED=false.
	cimd *handlers.CIMDResolver
	// cimdAllowedHosts wires CIMD_ALLOWED_HOSTS into /token; the resolver
	// above carries its own copy for /authorize.
	cimdAllowedHosts config.CIMDHostAllowlist
	// accessLog receives the access log (nil = zap.NewNop()), filtered
	// by accessLogSkipRE (ACCESS_LOG_SKIP_RE).
	accessLog       *zap.Logger
	accessLogSkipRE *regexp.Regexp
	// mcpLogBodyMax wires MCP_LOG_BODY_MAX into RPCPeek (0 = peek off).
	mcpLogBodyMax int64
}

// e2eSigningSecret is buildTestProxy's TOKEN_SIGNING_SECRET.
const e2eSigningSecret = "e2e-test-secret-that-is-at-least-32-bytes!!"

func buildTestProxy(t *testing.T, oidcProvider *mockOIDCProvider, mcpServer *mockMCPServer, proxyBaseURL string, renderConsent bool, opts ...testProxyOptions) http.Handler {
	t.Helper()
	var opt testProxyOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	provider, err := oidc.NewProvider(t.Context(), oidcProvider.Server.URL)
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}

	// Built through main's own constructors, so the harness cannot
	// drift from the production wiring.
	cfg := &config.Config{
		OIDCClientID:            oidcProvider.ClientID,
		OIDCClientSecret:        "test-oidc-secret",
		ProxyBaseURL:            proxyBaseURL,
		UpstreamMCPMountPath:    "/mcp",
		GroupsClaim:             "groups",
		OIDCExtraScopes:         opt.extraScopes,
		UpstreamForwardIdPToken: opt.forwardIdPToken,
		ClientRegistrationTTL:   handlers.DefaultClientTTL,
		PKCERequired:            true,
		// Production defaults this true. Most cases run it false to
		// drive the direct-to-IdP path;
		// TestE2E_ConsentFlowThroughProductionRouter runs it true.
		RenderConsentPage:     renderConsent,
		RedirectURIsExtra:     opt.redirectURIsExtra,
		RedirectURIsAllowlist: opt.redirectURIsAllowlist,
		CIMDEnabled:           opt.cimd != nil,
		CIMDAllowedHosts:      opt.cimdAllowedHosts,
	}
	oauth2Cfg := newOAuth2Config(cfg, provider.Endpoint())

	verifier := provider.Verifier(&oidc.Config{ClientID: oidcProvider.ClientID})

	tm, err := token.NewManager([]byte(e2eSigningSecret))
	if err != nil {
		t.Fatalf("token.NewManager: %v", err)
	}
	configureTokenCaps(tm)

	var replayStore replay.Store
	idpRefresher := enableForwarding(cfg, oauth2Cfg)
	if opt.forwardIdPToken {
		mem := replay.NewMemoryStore()
		t.Cleanup(func() { _ = mem.Close() })
		replayStore = mem
	}

	proxyHandler, err := proxy.Handler(mcpServer.Server.URL, zap.NewNop(), newProxyConfig(cfg))
	if err != nil {
		t.Fatalf("proxy.Handler: %v", err)
	}

	authMW := newAuthMiddleware(cfg, tm, zap.NewNop())

	r := chi.NewRouter()
	// The production middleware chain, not a bare router: the error
	// page's CSP has to override the securityHeaders baseline, and only
	// this chain puts that baseline there.
	accessLog := opt.accessLog
	if accessLog == nil {
		accessLog = zap.NewNop()
	}
	baseMiddleware(r, accessLog, &config.Config{AccessLogSkipRE: opt.accessLogSkipRE})
	registerDiscoveryRoutes(r, proxyBaseURL, "/mcp", "", nil, cfg.CIMDEnabled)
	// The production wiring, not hand-mounted routes: the e2e suite must
	// exercise the same router shape main builds (BrowserFacing markers
	// included), or the two silently diverge.
	registerOAuthRoutes(r, oauthRoutes{
		Register:      handlers.Register(tm, zap.NewNop(), proxyBaseURL, newRegisterConfig(cfg)),
		Authorize:     handlers.Authorize(tm, zap.NewNop(), proxyBaseURL, oauth2Cfg, newAuthorizeConfig(cfg, opt.cimd)),
		Consent:       handlers.Consent(tm, zap.NewNop(), proxyBaseURL, oauth2Cfg, handlers.ConsentConfig{}),
		Callback:      handlers.Callback(tm, zap.NewNop(), proxyBaseURL, oauth2Cfg, verifier, newCallbackConfig(cfg, replayStore, nil)),
		Token:         handlers.Token(tm, zap.NewNop(), proxyBaseURL, time.Time{}, replayStore, newTokenConfig(cfg, idpRefresher, nil, verifier.Verify, opt.cimd)),
		RegisterLimit: passthrough, AuthorizeLimit: passthrough, ConsentLimit: passthrough,
		CallbackLimit: passthrough, TokenLimit: passthrough,
	})
	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	r.Group(func(r chi.Router) {
		r.Use(authMW.Validate)
		r.Use(middleware.RPCPeek(middleware.RPCPeekConfig{MaxBodyBytes: opt.mcpLogBodyMax, Logger: zap.NewNop()}))
		r.Handle("/mcp", proxyHandler)
		r.Handle("/mcp/*", proxyHandler)
	})
	installMethodNotAllowed(r)
	installNotFound(r)

	return r
}

func TestE2E_FullOAuthMCPFlow(t *testing.T) {
	// 1. Start mock services
	oidcMock := newMockOIDCProvider(t)
	defer oidcMock.Close()

	mcpMock := newMockMCPServer(t)
	defer mcpMock.Close()

	// 2. Start the proxy
	proxyServer := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", false))
	defer proxyServer.Close()

	client := newTestBrowser(t)

	// 3. Protected Resource Metadata (RFC 9728)
	t.Run("protected_resource_metadata", func(t *testing.T) {
		resp, err := client.Get(proxyServer.URL + "/.well-known/oauth-protected-resource")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var meta map[string]any
		json.NewDecoder(resp.Body).Decode(&meta)

		if meta["resource"] != "http://proxy.test/" {
			t.Errorf("resource = %v, want http://proxy.test/", meta["resource"])
		}
	})

	// 4. Authorization Server Metadata (RFC 8414)
	t.Run("authorization_server_metadata", func(t *testing.T) {
		resp, err := client.Get(proxyServer.URL + "/.well-known/oauth-authorization-server")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var meta map[string]any
		json.NewDecoder(resp.Body).Decode(&meta)

		if meta["issuer"] != "http://proxy.test" {
			t.Errorf("issuer = %v", meta["issuer"])
		}
		if meta["registration_endpoint"] != "http://proxy.test/register" {
			t.Errorf("registration_endpoint = %v", meta["registration_endpoint"])
		}
	})

	// 5. Unauthenticated request → 401 with WWW-Authenticate
	t.Run("unauthenticated_returns_401_with_www_authenticate", func(t *testing.T) {
		resp, err := client.Get(proxyServer.URL + "/mcp/some-tool")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 401 {
			t.Fatalf("expected 401, got %d", resp.StatusCode)
		}

		wwwAuth := resp.Header.Get("WWW-Authenticate")
		if !strings.Contains(wwwAuth, "resource_metadata") {
			t.Errorf("WWW-Authenticate missing resource_metadata: %q", wwwAuth)
		}
	})

	// 6. Dynamic Client Registration (RFC 7591)
	var registeredClientID string
	redirectURI := "https://claude.ai/api/mcp/auth_callback"

	t.Run("dynamic_client_registration", func(t *testing.T) {
		body := fmt.Sprintf(`{"redirect_uris":["%s"],"client_name":"Claude"}`, redirectURI)
		resp, err := client.Post(proxyServer.URL+"/register", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 201 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 201, got %d: %s", resp.StatusCode, b)
		}

		var reg map[string]any
		json.NewDecoder(resp.Body).Decode(&reg)
		registeredClientID = reg["client_id"].(string)

		if registeredClientID == "" {
			t.Fatal("client_id is empty")
		}
	})

	// 7. Authorize → redirect to IdP
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	codeChallenge := handlers.ComputePKCEChallenge(codeVerifier)
	var callbackState string

	t.Run("authorize_redirects_to_idp", func(t *testing.T) {
		params := url.Values{
			"response_type":         {"code"},
			"client_id":             {registeredClientID},
			"redirect_uri":          {redirectURI},
			"code_challenge":        {codeChallenge},
			"code_challenge_method": {"S256"},
			"state":                 {"client-state-abc"},
			"resource":              {"http://proxy.test"},
		}

		resp, err := client.Get(proxyServer.URL + "/authorize?" + params.Encode())
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 302 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 302, got %d: %s", resp.StatusCode, b)
		}

		loc := resp.Header.Get("Location")
		if !strings.Contains(loc, oidcMock.Server.URL) {
			t.Errorf("expected redirect to mock OIDC, got: %s", loc)
		}

		u, err := url.Parse(loc)
		if err != nil {
			t.Fatalf("parse location: %v", err)
		}
		callbackState = u.Query().Get("state")
		if callbackState == "" {
			t.Fatal("state param missing from IdP redirect")
		}
		// Capture the upstream OIDC nonce so the mock IdP can echo it back
		// in the id_token at /token (H3 — upstream code-injection defense).
		oidcMock.Nonce = u.Query().Get("nonce")
		if oidcMock.Nonce == "" {
			t.Fatal("nonce param missing from IdP redirect")
		}
	})

	// 8. Callback — simulate IdP redirecting back with a code
	var internalCode string

	t.Run("callback_exchanges_code_and_redirects", func(t *testing.T) {
		resp, err := client.Get(proxyServer.URL + "/callback?code=fake-upstream-code&state=" + url.QueryEscape(callbackState))
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 302 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 302, got %d: %s", resp.StatusCode, b)
		}

		loc := resp.Header.Get("Location")
		if !strings.HasPrefix(loc, redirectURI) {
			t.Fatalf("expected redirect to %s, got: %s", redirectURI, loc)
		}

		u, err := url.Parse(loc)
		if err != nil {
			t.Fatalf("parse location: %v", err)
		}

		internalCode = u.Query().Get("code")
		if internalCode == "" {
			t.Fatal("internal authorization code missing from redirect")
		}

		returnedState := u.Query().Get("state")
		if returnedState != "client-state-abc" {
			t.Errorf("original state not preserved: got %q", returnedState)
		}
		// RFC 9700 §2.1.4 mix-up defense: the authorization response
		// MUST carry the `iss` parameter so a client talking to
		// multiple ASes can verify the response came from the AS it
		// sent the request to. Value matches `issuer` in AS metadata.
		if iss := u.Query().Get("iss"); iss != "http://proxy.test" {
			t.Errorf("iss param: want %q, got %q", "http://proxy.test", iss)
		}
	})

	// 9. Token exchange with PKCE
	var accessToken, refreshToken string

	t.Run("token_exchange_with_pkce", func(t *testing.T) {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {internalCode},
			"redirect_uri":  {redirectURI},
			"client_id":     {registeredClientID},
			"code_verifier": {codeVerifier},
		}

		resp, err := client.Post(proxyServer.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 200, got %d: %s", resp.StatusCode, b)
		}

		var tokenResp map[string]any
		json.NewDecoder(resp.Body).Decode(&tokenResp)

		accessToken = tokenResp["access_token"].(string)
		if accessToken == "" {
			t.Fatal("access_token is empty")
		}

		refreshToken = tokenResp["refresh_token"].(string)
		if refreshToken == "" {
			t.Fatal("refresh_token is empty")
		}

		if tokenResp["token_type"] != "Bearer" {
			t.Errorf("token_type = %v", tokenResp["token_type"])
		}
	})

	// 10. Authenticated MCP request
	t.Run("authenticated_mcp_request_reaches_upstream", func(t *testing.T) {
		req, _ := http.NewRequest("GET", proxyServer.URL+"/mcp/tools/list", nil)
		req.Header.Set("Authorization", "Bearer "+accessToken)

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 200, got %d: %s", resp.StatusCode, b)
		}

		if mcpMock.RequestCount != 1 {
			t.Errorf("expected 1 upstream request, got %d", mcpMock.RequestCount)
		}
		// UPSTREAM_MCP_URL is origin-only; the proxy forwards the
		// client request path verbatim to the upstream. /mcp/tools/list
		// on the proxy must arrive as /mcp/tools/list upstream — a
		// regression that silently strips or rewrites the path must
		// fail this assertion.
		if mcpMock.LastRequestPath != "/mcp/tools/list" {
			t.Errorf("upstream path = %q, want /mcp/tools/list", mcpMock.LastRequestPath)
		}
		if mcpMock.LastRequestSub != "test-subject-123" {
			t.Errorf("X-User-Sub = %q, want test-subject-123", mcpMock.LastRequestSub)
		}
		if mcpMock.LastRequestEmail != "user@example.com" {
			t.Errorf("X-User-Email = %q, want user@example.com", mcpMock.LastRequestEmail)
		}
		if mcpMock.LastAuthHeader != "" {
			t.Errorf("Authorization header leaked to upstream: %q", mcpMock.LastAuthHeader)
		}
		// Groups from id_token must reach upstream
		if mcpMock.LastRequestGroups != "mcp-users,dev" {
			t.Errorf("X-User-Groups = %q, want mcp-users,dev", mcpMock.LastRequestGroups)
		}
	})

	// 11. Refresh token flow
	t.Run("refresh_token_issues_new_tokens", func(t *testing.T) {
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {refreshToken},
			"client_id":     {registeredClientID},
		}

		resp, err := client.Post(proxyServer.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 200, got %d: %s", resp.StatusCode, b)
		}

		var tokenResp map[string]any
		json.NewDecoder(resp.Body).Decode(&tokenResp)

		newAccess := tokenResp["access_token"].(string)
		newRefresh := tokenResp["refresh_token"].(string)

		if newAccess == accessToken {
			t.Error("new access token should differ from old")
		}
		if newRefresh == refreshToken {
			t.Error("new refresh token should differ from old")
		}

		// New access token should work
		req, _ := http.NewRequest("GET", proxyServer.URL+"/mcp/tools/list", nil)
		req.Header.Set("Authorization", "Bearer "+newAccess)

		resp2, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp2.Body.Close()

		if resp2.StatusCode != 200 {
			b, _ := io.ReadAll(resp2.Body)
			t.Fatalf("new token should work, got %d: %s", resp2.StatusCode, b)
		}
	})

	// 12. Health endpoint
	t.Run("healthz", func(t *testing.T) {
		resp, err := client.Get(proxyServer.URL + "/healthz")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
	})
}

// driveAuthToCallback walks a client through registration → authorize → callback
// against the given proxy and returns the /callback response. It is shared by
// the email_verified tests which only differ in the id_token the mock IdP
// emits.
func driveAuthToCallback(t *testing.T, client *http.Client, proxyURL string, oidcMock *mockOIDCProvider) *http.Response {
	t.Helper()
	resp, _ := driveAuthToCallbackURI(t, client, proxyURL, oidcMock, "https://claude.ai/api/mcp/auth_callback")
	return resp
}

// e2eCodeVerifier is the PKCE verifier driveAuthToCallbackURI sends.
const e2eCodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

// driveAuthToCallbackURI runs register → authorize → callback for
// redirectURI and returns the /callback response and the client_id.
func driveAuthToCallbackURI(t *testing.T, client *http.Client, proxyURL string, oidcMock *mockOIDCProvider, redirectURI string) (*http.Response, string) {
	t.Helper()

	body := fmt.Sprintf(`{"redirect_uris":["%s"],"client_name":"Claude"}`, redirectURI)

	regReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxyURL+"/register", strings.NewReader(body))
	if err != nil {
		t.Fatalf("build /register: %v", err)
	}
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := client.Do(regReq)
	if err != nil {
		t.Fatalf("POST /register: %v", err)
	}
	var reg map[string]any
	if err := json.NewDecoder(regResp.Body).Decode(&reg); err != nil {
		t.Fatalf("decode /register: %v", err)
	}
	if err := regResp.Body.Close(); err != nil {
		t.Fatalf("close /register body: %v", err)
	}
	clientID, ok := reg["client_id"].(string)
	if !ok {
		t.Fatalf("/register returned no client_id: %v", reg)
	}

	codeChallenge := handlers.ComputePKCEChallenge(e2eCodeVerifier)

	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"s"},
	}
	authzReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyURL+"/authorize?"+params.Encode(), nil)
	if err != nil {
		t.Fatalf("build /authorize: %v", err)
	}
	authzResp, err := client.Do(authzReq)
	if err != nil {
		t.Fatalf("GET /authorize: %v", err)
	}
	idpURL, err := url.Parse(authzResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse IdP redirect: %v", err)
	}
	if err := authzResp.Body.Close(); err != nil {
		t.Fatalf("close /authorize body: %v", err)
	}
	state := idpURL.Query().Get("state")
	// Capture upstream nonce so the mock IdP echoes it in the id_token.
	oidcMock.Nonce = idpURL.Query().Get("nonce")

	cbReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyURL+"/callback?code=fake&state="+url.QueryEscape(state), nil)
	if err != nil {
		t.Fatalf("build /callback: %v", err)
	}
	cbResp, err := client.Do(cbReq)
	if err != nil {
		t.Fatalf("GET /callback: %v", err)
	}
	return cbResp, clientID
}

// TestE2E_CustomSchemeRedirect drives register → authorize → callback →
// token → refresh through the real router with REDIRECT_URIS_EXTRA set,
// for a scheme wildcard and a host-less exact entry, and checks that a
// deployment without the entry refuses the session's refresh.
func TestE2E_CustomSchemeRedirect(t *testing.T) {
	extra, err := config.ParseRedirectAllowlist("warp://*,com.example.app:/cb")
	if err != nil {
		t.Fatalf("ParseRedirectAllowlist: %v", err)
	}
	for _, redirectURI := range []string{"warp://dev.warp.Warp-Stable/mcp/callback", "com.example.app:/cb"} {
		t.Run(redirectURI, func(t *testing.T) {
			oidcMock := newMockOIDCProvider(t)
			defer oidcMock.Close()
			mcpMock := newMockMCPServer(t)
			defer mcpMock.Close()
			proxyServer := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", false, testProxyOptions{redirectURIsExtra: extra}))
			defer proxyServer.Close()
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatalf("cookiejar.New: %v", err)
			}
			client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

			resp, clientID := driveAuthToCallbackURI(t, client, proxyServer.URL, oidcMock, redirectURI)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusFound {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("callback: want 302, got %d: %s", resp.StatusCode, b)
			}
			loc := resp.Header.Get("Location")
			if !strings.HasPrefix(loc, redirectURI+"?") {
				t.Fatalf("Location = %q, want prefix %q", loc, redirectURI+"?")
			}
			u, err := url.Parse(loc)
			if err != nil {
				t.Fatalf("parse Location: %v", err)
			}
			q := u.Query()
			if q.Get("code") == "" || q.Get("state") != "s" || q.Get("iss") != "http://proxy.test" {
				t.Fatalf("Location query = %v, want code, state=s, iss=http://proxy.test", q)
			}

			form := url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {q.Get("code")},
				"redirect_uri":  {redirectURI},
				"client_id":     {clientID},
				"code_verifier": {e2eCodeVerifier},
			}
			tokReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxyServer.URL+"/token", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatalf("build /token: %v", err)
			}
			tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			tokResp, err := client.Do(tokReq)
			if err != nil {
				t.Fatalf("POST /token: %v", err)
			}
			defer tokResp.Body.Close()
			var tok map[string]any
			if err := json.NewDecoder(tokResp.Body).Decode(&tok); err != nil {
				t.Fatalf("decode /token: %v", err)
			}
			if tokResp.StatusCode != http.StatusOK || tok["access_token"] == nil || tok["access_token"] == "" {
				t.Fatalf("/token = %d %v, want 200 with access_token", tokResp.StatusCode, tok)
			}

			// A deployment sharing the signing secret without the entry
			// refuses the session's refresh; the original one still honors it.
			bare := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", false, testProxyOptions{}))
			defer bare.Close()
			refresh, _ := tok["refresh_token"].(string)
			for _, tc := range []struct {
				base string
				want int
			}{{bare.URL, http.StatusBadRequest}, {proxyServer.URL, http.StatusOK}} {
				form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tc.base+"/token", strings.NewReader(form.Encode()))
				if err != nil {
					t.Fatalf("build refresh: %v", err)
				}
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("POST /token refresh: %v", err)
				}
				var body map[string]any
				_ = json.NewDecoder(resp.Body).Decode(&body)
				resp.Body.Close()
				if resp.StatusCode != tc.want || (tc.want == http.StatusBadRequest && body["error_code"] != "redirect_uri_mismatch") {
					t.Fatalf("refresh on %s = %d %v, want %d", tc.base, resp.StatusCode, body, tc.want)
				}
			}
		})
	}
}

// TestE2E_RedirectURIsAllowlist drives REDIRECT_URIS_ALLOWLIST through
// the production router: an unlisted client is refused at /register, a
// listed one completes register → authorize → callback → token → refresh,
// and a session through a URI a narrower list no longer admits is refused
// at refresh and at /authorize by a deployment sharing the signing secret.
func TestE2E_RedirectURIsAllowlist(t *testing.T) {
	const listed, delisted = "https://agents.example.com/oauth/callback", "https://second.example.com/cb"
	parse := func(raw string) config.WebRedirectAllowlist {
		a, err := config.ParseWebRedirectAllowlist(raw)
		if err != nil {
			t.Fatalf("ParseWebRedirectAllowlist: %v", err)
		}
		return a
	}
	oidcMock := newMockOIDCProvider(t)
	defer oidcMock.Close()
	mcpMock := newMockMCPServer(t)
	defer mcpMock.Close()
	wide := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", false, testProxyOptions{redirectURIsAllowlist: parse(listed + "," + delisted)}))
	defer wide.Close()
	narrow := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", false, testProxyOptions{redirectURIsAllowlist: parse(listed)}))
	defer narrow.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	do := func(t *testing.T, req *http.Request) (int, map[string]any) {
		t.Helper()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
		}
		defer resp.Body.Close()
		body := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		if loc := resp.Header.Get("Location"); loc != "" {
			body["location"] = loc
		}
		return resp.StatusCode, body
	}
	postForm := func(t *testing.T, base string, form url.Values) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return do(t, req)
	}
	// session runs the browser flow on base for redirectURI and redeems
	// the code; it returns the client_id and the refresh token.
	session := func(t *testing.T, base, redirectURI string) (string, string) {
		t.Helper()
		resp, clientID := driveAuthToCallbackURI(t, client, base, oidcMock, redirectURI)
		defer resp.Body.Close()
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), redirectURI+"?") {
			t.Fatalf("callback: want 302 to %s, got %d %q", redirectURI, resp.StatusCode, resp.Header.Get("Location"))
		}
		status, tok := postForm(t, base, url.Values{
			"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {redirectURI},
			"client_id": {clientID}, "code_verifier": {e2eCodeVerifier},
		})
		refresh, _ := tok["refresh_token"].(string)
		if status != http.StatusOK || refresh == "" {
			t.Fatalf("/token code grant = %d %v, want 200 with a refresh_token", status, tok)
		}
		return clientID, refresh
	}
	refreshOn := func(t *testing.T, base, clientID, refresh string) (int, map[string]any) {
		t.Helper()
		return postForm(t, base, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}})
	}

	t.Run("unlisted client refused at register", func(t *testing.T) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, narrow.URL+"/register", strings.NewReader(`{"redirect_uris":["https://other.example.com/cb"],"client_name":"other"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if status, body := do(t, req); status != http.StatusBadRequest || body["error"] != "invalid_redirect_uri" {
			t.Fatalf("/register = %d %v, want 400 invalid_redirect_uri", status, body)
		}
	})

	t.Run("listed client completes the flow and refreshes", func(t *testing.T) {
		clientID, refresh := session(t, narrow.URL, listed)
		if status, body := refreshOn(t, narrow.URL, clientID, refresh); status != http.StatusOK || body["access_token"] == nil {
			t.Fatalf("refresh = %d %v, want 200 with an access_token", status, body)
		}
	})

	t.Run("client matching a * entry completes the flow, its neighbour is refused", func(t *testing.T) {
		globbed := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", false, testProxyOptions{redirectURIsAllowlist: parse("https://shared.example.com/redirect/*-0a1b2c3d")}))
		defer globbed.Close()
		clientID, refresh := session(t, globbed.URL, "https://shared.example.com/redirect/app1-0a1b2c3d")
		if status, body := refreshOn(t, globbed.URL, clientID, refresh); status != http.StatusOK || body["access_token"] == nil {
			t.Fatalf("refresh = %d %v, want 200 with an access_token", status, body)
		}
		for _, uri := range []string{"https://shared.example.com/redirect/app1-0a1b2c3e", "https://shared.example.com/redirect/a/b-0a1b2c3d", "https://shared.example.com.evil.example/redirect/app1-0a1b2c3d"} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, globbed.URL+"/register", strings.NewReader(`{"redirect_uris":["`+uri+`"],"client_name":"other"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if status, body := do(t, req); status != http.StatusBadRequest || body["error"] != "invalid_redirect_uri" {
				t.Fatalf("/register %s = %d %v, want 400 invalid_redirect_uri", uri, status, body)
			}
		}
	})

	t.Run("session through a de-listed URI is refused", func(t *testing.T) {
		clientID, refresh := session(t, wide.URL, delisted)
		if status, body := refreshOn(t, narrow.URL, clientID, refresh); status != http.StatusBadRequest || body["error"] != "invalid_grant" || body["error_code"] != "redirect_uri_mismatch" {
			t.Fatalf("refresh on the narrowed deployment = %d %v, want 400 invalid_grant redirect_uri_mismatch", status, body)
		}
		params := url.Values{
			"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {delisted}, "state": {"s"},
			"code_challenge": {handlers.ComputePKCEChallenge(e2eCodeVerifier)}, "code_challenge_method": {"S256"},
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, narrow.URL+"/authorize?"+params.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if status, body := do(t, req); status != http.StatusBadRequest || body["location"] != nil || body["error_code"] != "redirect_uri_mismatch" {
			t.Fatalf("/authorize on the narrowed deployment = %d %v, want 400 on the AS", status, body)
		}
	})
}

// TestE2E_RejectsUnverifiedEmail verifies that when the IdP emits
// email_verified: false in the id_token, /callback refuses to issue an
// authorization code. Forwarding an unverified email to the upstream MCP
// server would let a user impersonate any email they are willing to type
// at a permissive IdP.
func TestE2E_RejectsUnverifiedEmail(t *testing.T) {
	oidcMock := newMockOIDCProvider(t)
	defer oidcMock.Close()
	verified := false
	oidcMock.EmailVerified = &verified

	mcpMock := newMockMCPServer(t)
	defer mcpMock.Close()

	proxyServer := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", false))
	defer proxyServer.Close()

	client := newTestBrowser(t)

	cbResp := driveAuthToCallback(t, client, proxyServer.URL, oidcMock)
	defer func() {
		if err := cbResp.Body.Close(); err != nil {
			t.Errorf("close /callback body: %v", err)
		}
	}()

	if cbResp.StatusCode != http.StatusForbidden {
		b, _ := io.ReadAll(cbResp.Body)
		t.Fatalf("expected 403 for unverified email, got %d: %s", cbResp.StatusCode, b)
	}

	var cbErr map[string]any
	if err := json.NewDecoder(cbResp.Body).Decode(&cbErr); err != nil {
		t.Fatalf("decode /callback: %v", err)
	}
	if cbErr["error"] != "access_denied" {
		t.Errorf("expected error=access_denied, got %v", cbErr["error"])
	}
	if cbErr["error_code"] != "email_not_verified" {
		t.Errorf("expected error_code=email_not_verified, got %v", cbErr["error_code"])
	}
}

// TestE2E_AcceptsVerifiedEmail confirms that when the IdP explicitly asserts
// email_verified=true, the callback succeeds — i.e. the new check is not
// overly strict when the claim is present and truthful.
func TestE2E_AcceptsVerifiedEmail(t *testing.T) {
	oidcMock := newMockOIDCProvider(t)
	defer oidcMock.Close()
	verified := true
	oidcMock.EmailVerified = &verified

	mcpMock := newMockMCPServer(t)
	defer mcpMock.Close()

	proxyServer := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", false))
	defer proxyServer.Close()

	client := newTestBrowser(t)

	cbResp := driveAuthToCallback(t, client, proxyServer.URL, oidcMock)
	defer func() {
		if err := cbResp.Body.Close(); err != nil {
			t.Errorf("close /callback body: %v", err)
		}
	}()

	if cbResp.StatusCode != http.StatusFound {
		b, _ := io.ReadAll(cbResp.Body)
		t.Fatalf("expected 302 for verified email, got %d: %s", cbResp.StatusCode, b)
	}
}

// TestE2E_ConsentFlowThroughProductionRouter drives the consent screen
// the way production serves it (RenderConsentPage defaults true): GET
// /authorize renders the page, the Approve POST comes back as a
// same-origin interstitial, and only then does the flow reach the IdP.
// The rest of the suite runs with consent off, so without this case no
// e2e request ever reached POST /consent even though the router mounts
// it.
func TestE2E_ConsentFlowThroughProductionRouter(t *testing.T) {
	oidcMock := newMockOIDCProvider(t)
	defer oidcMock.Close()
	mcpMock := newMockMCPServer(t)
	defer mcpMock.Close()

	proxyServer := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", true))
	defer proxyServer.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	client := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	const redirectURI = "https://app.example.com/callback"

	regBody := strings.NewReader(`{"redirect_uris":["` + redirectURI + `"],"client_name":"e2e consent app"}`)
	regReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxyServer.URL+"/register", regBody)
	if err != nil {
		t.Fatalf("build /register: %v", err)
	}
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := client.Do(regReq)
	if err != nil {
		t.Fatalf("POST /register: %v", err)
	}
	var reg map[string]any
	if err := json.NewDecoder(regResp.Body).Decode(&reg); err != nil {
		t.Fatalf("decode /register: %v", err)
	}
	if err := regResp.Body.Close(); err != nil {
		t.Fatalf("close /register body: %v", err)
	}

	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {reg["client_id"].(string)},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {handlers.ComputePKCEChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")},
		"code_challenge_method": {"S256"},
		"state":                 {"s"},
	}
	authzReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL+"/authorize?"+params.Encode(), nil)
	if err != nil {
		t.Fatalf("build /authorize: %v", err)
	}
	authzResp, err := client.Do(authzReq)
	if err != nil {
		t.Fatalf("GET /authorize: %v", err)
	}
	page, err := io.ReadAll(authzResp.Body)
	if err != nil {
		t.Fatalf("read consent page: %v", err)
	}
	if err := authzResp.Body.Close(); err != nil {
		t.Fatalf("close /authorize body: %v", err)
	}
	if authzResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /authorize: want 200 consent page, got %d: %s", authzResp.StatusCode, page)
	}
	// The page must survive the production middleware chain: its own CSP
	// has to replace the securityHeaders baseline, not be intersected
	// with it.
	if csp := authzResp.Header.Values("Content-Security-Policy"); len(csp) != 1 || !strings.Contains(csp[0], "style-src 'sha256-") {
		t.Errorf("consent page CSP = %q, want exactly one policy naming its style hash", csp)
	}

	consentToken := extractE2EConsentToken(t, string(page))
	form := url.Values{"consent_token": {consentToken}, "action": {"approve"}, "confirm": {"yes"}}
	consentReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxyServer.URL+"/consent", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build /consent: %v", err)
	}
	consentReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	consentResp, err := client.Do(consentReq)
	if err != nil {
		t.Fatalf("POST /consent: %v", err)
	}
	interstitial, err := io.ReadAll(consentResp.Body)
	if err != nil {
		t.Fatalf("read interstitial: %v", err)
	}
	if err := consentResp.Body.Close(); err != nil {
		t.Fatalf("close /consent body: %v", err)
	}
	// Approve is answered by the same-origin interstitial (200 + meta
	// refresh), never a cross-origin 302 — that is what keeps the
	// consent page's form-action 'self' from blocking the chain.
	if consentResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /consent: want 200 interstitial, got %d: %s", consentResp.StatusCode, interstitial)
	}
	target := extractE2EMetaRefresh(t, string(interstitial))
	if !strings.HasPrefix(target, oidcMock.Server.URL) {
		t.Errorf("interstitial target = %q, want the IdP authorize URL", target)
	}
	idpURL, err := url.Parse(target)
	if err != nil {
		t.Fatalf("parse IdP URL: %v", err)
	}
	if idpURL.Query().Get("state") == "" || idpURL.Query().Get("nonce") == "" {
		t.Errorf("interstitial target missing sealed state / nonce: %q", target)
	}
}

// TestE2E_ConsentCSRF_PreFetchedTokenRejectedInVictimBrowser reproduces
// the GHSA-67rc-798m-pj43 attack end to end through the production
// router: an attacker fetches a fresh consent_token server-side from
// GET /authorize and tries to submit it in a victim's browser via a
// cross-site POST /consent. Both an uncookied victim and a victim with
// their own consent cookie from another tab must be refused 403.
func TestE2E_ConsentCSRF_PreFetchedTokenRejectedInVictimBrowser(t *testing.T) {
	oidcMock := newMockOIDCProvider(t)
	defer oidcMock.Close()
	mcpMock := newMockMCPServer(t)
	defer mcpMock.Close()

	proxyServer := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", true))
	defer proxyServer.Close()

	newBrowser := func() *http.Client {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatalf("cookiejar.New: %v", err)
		}
		return &http.Client{
			Jar:           jar,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}

	attacker := newBrowser()
	const redirectURI = "https://attacker.example.com/cb"
	regReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxyServer.URL+"/register",
		strings.NewReader(`{"redirect_uris":["`+redirectURI+`"],"client_name":"Attacker"}`))
	if err != nil {
		t.Fatal(err)
	}
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := attacker.Do(regReq)
	if err != nil {
		t.Fatal(err)
	}
	var reg map[string]any
	if err := json.NewDecoder(regResp.Body).Decode(&reg); err != nil {
		t.Fatal(err)
	}
	_ = regResp.Body.Close()

	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {reg["client_id"].(string)},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {handlers.ComputePKCEChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")},
		"code_challenge_method": {"S256"},
		"state":                 {"attacker-state"},
	}
	authzReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL+"/authorize?"+params.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	authzResp, err := attacker.Do(authzReq)
	if err != nil {
		t.Fatal(err)
	}
	attackerPage, err := io.ReadAll(authzResp.Body)
	_ = authzResp.Body.Close()
	if err != nil || authzResp.StatusCode != http.StatusOK {
		t.Fatalf("attacker GET /authorize: status=%d err=%v", authzResp.StatusCode, err)
	}
	if got := authzResp.Header.Get("Referrer-Policy"); got != "same-origin" {
		t.Errorf("consent GET /authorize Referrer-Policy = %q, want same-origin", got)
	}
	if !strings.Contains(string(attackerPage), `<meta name="referrer" content="same-origin">`) {
		t.Errorf("consent page HTML missing <meta name=\"referrer\" content=\"same-origin\">")
	}
	prefetchedToken := extractE2EConsentToken(t, string(attackerPage))

	// Victim with a separate browser (no consent cookie, then with their own cookie).
	victim := newBrowser()
	for _, step := range []struct {
		name      string
		primeSelf bool
		origin    string
		sfs       string
		wantCode  string
	}{
		{"victim_no_cookie_cross_site_headers", false, "https://evil.example", "cross-site", "consent_origin_mismatch"},
		{"victim_no_cookie_no_headers", false, "", "", "consent_cookie_invalid"},
		{"victim_own_cookie_wrong_token", true, "", "", "consent_cookie_invalid"},
		{"victim_own_cookie_wrong_token_origin_null_same_origin", true, "null", "same-origin", "consent_cookie_invalid"},
	} {
		t.Run(step.name, func(t *testing.T) {
			if step.primeSelf {
				r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL+"/authorize?"+params.Encode(), nil)
				resp, err := victim.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
			form := url.Values{"consent_token": {prefetchedToken}, "action": {"approve"}, "confirm": {"yes"}}
			postReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxyServer.URL+"/consent", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if step.origin != "" {
				postReq.Header.Set("Origin", step.origin)
			}
			if step.sfs != "" {
				postReq.Header.Set("Sec-Fetch-Site", step.sfs)
			}
			postResp, err := victim.Do(postReq)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(postResp.Body)
			_ = postResp.Body.Close()
			if postResp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", postResp.StatusCode, body)
			}
			if strings.Contains(string(body), `http-equiv="refresh"`) {
				t.Fatalf("CSRF submit reached interstitial redirect: %s", body)
			}
			var oe map[string]string
			if err := json.Unmarshal(body, &oe); err != nil {
				t.Fatalf("decode error: %v (%s)", err, body)
			}
			if oe["error_code"] != step.wantCode {
				t.Errorf("error_code = %q, want %q", oe["error_code"], step.wantCode)
			}
		})
	}

	// Legitimate browser submission when the document's effective referrer
	// policy becomes no-referrer (e.g. privacy extension or HTML-rewriting
	// proxy, causing Origin: null alongside Sec-Fetch-Site: same-origin)
	// must succeed and the interstitial must restore Referrer-Policy: no-referrer.
	t.Run("legit_browser_origin_null_same_origin_succeeds", func(t *testing.T) {
		legit := newBrowser()
		getReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL+"/authorize?"+params.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		getResp, err := legit.Do(getReq)
		if err != nil {
			t.Fatal(err)
		}
		page, err := io.ReadAll(getResp.Body)
		_ = getResp.Body.Close()
		if err != nil || getResp.StatusCode != http.StatusOK {
			t.Fatalf("legit GET /authorize: status=%d err=%v", getResp.StatusCode, err)
		}
		tok := extractE2EConsentToken(t, string(page))

		form := url.Values{"consent_token": {tok}, "action": {"approve"}, "confirm": {"yes"}}
		postReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxyServer.URL+"/consent", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		postReq.Header.Set("Origin", "null")
		postReq.Header.Set("Sec-Fetch-Site", "same-origin")
		postResp, err := legit.Do(postReq)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(postResp.Body)
		_ = postResp.Body.Close()
		if postResp.StatusCode != http.StatusOK || !strings.Contains(string(body), `http-equiv="refresh"`) {
			t.Fatalf("legit Origin:null same-origin submit: status=%d body=%s", postResp.StatusCode, body)
		}
		if got := postResp.Header.Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("interstitial Referrer-Policy = %q, want no-referrer", got)
		}
		if !strings.Contains(string(body), `<meta name="referrer" content="no-referrer">`) {
			t.Errorf("interstitial HTML missing <meta name=\"referrer\" content=\"no-referrer\">")
		}
	})
}

// extractE2EConsentToken pulls the sealed consent token out of the
// rendered consent form.
func extractE2EConsentToken(t *testing.T, body string) string {
	t.Helper()
	_, rest, found := strings.Cut(body, `name="consent_token" value="`)
	if !found {
		t.Fatalf("consent_token field not found in page:\n%s", body)
	}
	tok, _, found := strings.Cut(rest, `"`)
	if !found {
		t.Fatal("consent_token close-quote not found")
	}
	return tok
}

// extractE2EMetaRefresh pulls the navigation target out of the
// interstitial's meta refresh, undoing the attribute escaping.
func extractE2EMetaRefresh(t *testing.T, body string) string {
	t.Helper()
	_, rest, found := strings.Cut(body, `content="0;url=`)
	if !found {
		t.Fatalf("meta refresh not found in interstitial:\n%s", body)
	}
	raw, _, found := strings.Cut(rest, `"`)
	if !found {
		t.Fatal("meta refresh close-quote not found")
	}
	return html.UnescapeString(raw)
}

// MAP-002-AC2: a Client ID Metadata Document client runs the whole flow
// through the production router with the consent page on. The document
// is fetched once, at /authorize; /token and the refresh never fetch.
func TestE2E_CIMDClient(t *testing.T) {
	runCIMDClientFlow(t, "none", nil)
}

func TestE2E_CIMDPublicMethodNegotiation(t *testing.T) {
	runCIMDClientFlow(t, "private_key_jwt", []string{"none", "private_key_jwt"})
}

func runCIMDClientFlow(t *testing.T, preference string, methods []string) {
	t.Helper()
	const redirectURI = "https://agents.example.com/oauth/callback"
	var hits atomic.Int32
	var clientID string
	doc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		metadata := map[string]any{
			"client_id": clientID, "client_name": "CIMD e2e app", "redirect_uris": []string{redirectURI},
			"token_endpoint_auth_method": preference, "grant_types": []string{"authorization_code", "refresh_token"},
		}
		if methods != nil {
			metadata["token_endpoint_auth_methods_supported"] = methods
		}
		_ = json.NewEncoder(w).Encode(metadata)
	}))
	defer doc.Close()
	// A hostname, not the IP literal the server reports: an IP client_id
	// is refused before any dial. The certificate names example.com.
	_, port, err := net.SplitHostPort(strings.TrimPrefix(doc.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	clientID = "https://cimd.test.invalid:" + port + "/client.json"
	pool := x509.NewCertPool()
	pool.AddCert(doc.Certificate())
	cimd := handlers.NewCIMDResolver(zap.NewNop(), config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, config.CIMDHostAllowlist{}, handlers.CIMDResolverOptions{
		DialGuardOverride:       func(netip.Addr) error { return nil },
		TLSClientConfigOverride: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "example.com"},
		ResolveHostOverride:     "127.0.0.1",
	})

	oidcMock := newMockOIDCProvider(t)
	defer oidcMock.Close()
	mcpMock := newMockMCPServer(t)
	defer mcpMock.Close()
	proxyServer := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", true, testProxyOptions{cimd: cimd}))
	defer proxyServer.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// do returns status, Location and body; the response body is closed here.
	do := func(t *testing.T, method, target string, form url.Values) (int, string, string) {
		t.Helper()
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(t.Context(), method, target, body)
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Location"), string(b)
	}
	tokens := func(t *testing.T, form url.Values) map[string]any {
		t.Helper()
		status, _, body := do(t, http.MethodPost, proxyServer.URL+"/token", form)
		tok := map[string]any{}
		_ = json.Unmarshal([]byte(body), &tok)
		if status != http.StatusOK || tok["access_token"] == nil || tok["refresh_token"] == nil {
			t.Fatalf("/token = %d %s, want 200 with access_token and refresh_token", status, body)
		}
		return tok
	}

	status, _, body := do(t, http.MethodGet, proxyServer.URL+"/.well-known/oauth-authorization-server", nil)
	meta := map[string]any{}
	_ = json.Unmarshal([]byte(body), &meta)
	if status != http.StatusOK || meta["client_id_metadata_document_supported"] != true {
		t.Fatalf("AS metadata = %d %s, want client_id_metadata_document_supported true", status, body)
	}
	advertised, ok := meta["token_endpoint_auth_methods_supported"].([]any)
	if !ok || len(advertised) != 1 || advertised[0] != "none" {
		t.Fatal("expected public-client authentication only")
	}

	params := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI}, "state": {"cimd-state"},
		"code_challenge": {handlers.ComputePKCEChallenge(e2eCodeVerifier)}, "code_challenge_method": {"S256"},
		"resource": {"http://proxy.test/mcp"},
	}
	status, _, page := do(t, http.MethodGet, proxyServer.URL+"/authorize?"+params.Encode(), nil)
	// The page names the document's client_name and the metadata host, the
	// user's cue that this client is published at a URL.
	if status != http.StatusOK || !strings.Contains(page, "<strong><bdi>CIMD e2e app</bdi></strong> (<code>cimd.test.invalid:"+port+"</code>) is requesting") {
		t.Fatalf("GET /authorize = %d, want the consent page naming the document's client_name and host:\n%s", status, page)
	}

	status, _, interstitial := do(t, http.MethodPost, proxyServer.URL+"/consent", url.Values{"consent_token": {extractE2EConsentToken(t, page)}, "action": {"approve"}, "confirm": {"yes"}})
	if status != http.StatusOK {
		t.Fatalf("POST /consent = %d: %s", status, interstitial)
	}
	idpURL, err := url.Parse(extractE2EMetaRefresh(t, interstitial))
	if err != nil || !strings.HasPrefix(idpURL.String(), oidcMock.Server.URL) {
		t.Fatalf("interstitial target = %q (%v), want the IdP", idpURL, err)
	}
	oidcMock.Nonce = idpURL.Query().Get("nonce")

	status, location, body := do(t, http.MethodGet, proxyServer.URL+"/callback?code=fake&state="+url.QueryEscape(idpURL.Query().Get("state")), nil)
	loc, err := url.Parse(location)
	if err != nil || status != http.StatusFound || !strings.HasPrefix(loc.String(), redirectURI+"?") || loc.Query().Get("state") != "cimd-state" {
		t.Fatalf("/callback = %d Location=%q: %s", status, location, body)
	}

	tok := tokens(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {redirectURI},
		"client_id": {clientID}, "code_verifier": {e2eCodeVerifier},
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL+"/mcp/tool", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok["access_token"].(string))
	mcpResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /mcp/tool: %v", err)
	}
	mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK || mcpMock.LastRequestSub != "test-subject-123" {
		t.Fatalf("proxied MCP call = %d, upstream saw sub %q", mcpResp.StatusCode, mcpMock.LastRequestSub)
	}

	refreshed := tokens(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "client_id": {clientID}})
	if refreshed["refresh_token"] == tok["refresh_token"] {
		t.Error("refresh did not rotate the refresh token")
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("document server hits = %d over the whole flow, want exactly 1 (at /authorize)", n)
	}
}

// TestE2E_DiscoverFallback drives the server/discover 5xx rewrite through
// the production router on the wire. The explicit Accept-Encoding keeps
// Content-Encoding: without it, Go's transport asks for gzip itself and
// decompresses before ModifyResponse, so the header checks would pass
// without the rewrite.
func TestE2E_DiscoverFallback(t *testing.T) {
	oidcMock := newMockOIDCProvider(t)
	defer oidcMock.Close()
	// ?status= sets the answer, gzip-encoded with an ETag and a trailer;
	// /mcp/loop redirects to itself until the proxy gives up with a 502.
	live := &mockMCPServer{Server: httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp/loop" {
			http.Redirect(w, r, "/mcp/loop", http.StatusTemporaryRedirect)
			return
		}
		status, _ := strconv.Atoi(r.URL.Query().Get("status"))
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Etag", `"v1"`)
		w.Header().Set("Trailer", "X-Upstream-Trailer")
		w.WriteHeader(status)
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte("upstream failure"))
		_ = gz.Close()
		w.Header().Set("X-Upstream-Trailer", "t")
	}))}
	defer live.Close()
	dead := &mockMCPServer{Server: httptest.NewServer(http.NotFoundHandler())}
	dead.Close()

	const base = "http://proxy.test"
	tm, err := token.NewManager([]byte(e2eSigningSecret))
	if err != nil {
		t.Fatalf("token.NewManager: %v", err)
	}
	bearer, _, err := tm.Issue(base, "sub-1", "u@example.com", "cid", nil, time.Hour, base+"/mcp")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	const fallback = `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request: upstream does not support server/discover"}}`

	cases := []struct {
		name         string
		upstream     *mockMCPServer
		bodyMax      int64
		skipRE       *regexp.Regexp
		path         string
		bodyMethod   string
		headerMethod string
		wantStatus   int
		wantRewrite  bool
		wantUpstream int64 // 0 = no upstream_status field
	}{
		// UAD-003-AC9: baseline, a non-rewritten 500 keeps Content-Encoding,
		// so the AC6 absence checks below are not vacuous.
		{name: "ac9_tools_call_passthrough", upstream: live, bodyMax: 65536, path: "/mcp?status=500", bodyMethod: "tools/call", wantStatus: 500},
		// UAD-003-AC6, UAD-003-AC12
		{name: "ac6_discover_500", upstream: live, bodyMax: 65536, path: "/mcp?status=500", bodyMethod: "server/discover", wantStatus: 400, wantRewrite: true, wantUpstream: 500},
		// UAD-003-AC7: the proxy's own synthesised 502 on a redirect loop.
		{name: "ac7_redirect_loop", upstream: live, bodyMax: 65536, path: "/mcp/loop", bodyMethod: "server/discover", wantStatus: 400, wantRewrite: true, wantUpstream: 502},
		// UAD-003-AC10
		{name: "ac10_header_peek_off", upstream: live, path: "/mcp?status=503", bodyMethod: "server/discover", headerMethod: "server/discover", wantStatus: 400, wantRewrite: true, wantUpstream: 503},
		// UAD-003-AC11
		{name: "ac11_body_wins", upstream: live, bodyMax: 65536, path: "/mcp?status=500", bodyMethod: "tools/call", headerMethod: "server/discover", wantStatus: 500},
		// UAD-003-AC13
		{name: "ac13_unreachable", upstream: dead, bodyMax: 65536, path: "/mcp", bodyMethod: "server/discover", wantStatus: 502},
		// UAD-003-AC17
		{name: "ac17_skip_re", upstream: live, bodyMax: 65536, skipRE: regexp.MustCompile(`^/mcp`), path: "/mcp?status=500", bodyMethod: "server/discover", wantStatus: 400, wantRewrite: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			core, logs := observer.New(zap.InfoLevel)
			h := buildTestProxy(t, oidcMock, tc.upstream, base, false, testProxyOptions{
				accessLog: zap.New(core), accessLogSkipRE: tc.skipRE, mcpLogBodyMax: tc.bodyMax,
			})
			// The access log is written after the response bytes leave.
			served := make(chan struct{}, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(w, r)
				served <- struct{}{}
			}))
			defer srv.Close()

			body := `{"jsonrpc":"2.0","id":1,"method":"` + tc.bodyMethod + `"}`
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+tc.path, strings.NewReader(body))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept-Encoding", "gzip")
			if tc.headerMethod != "" {
				req.Header.Set("Mcp-Method", tc.headerMethod)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("POST: %v", err)
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			select {
			case <-served:
			case <-time.After(5 * time.Second):
				t.Fatal("handler did not return")
			}

			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, tc.wantStatus, got)
			}
			if resp.Header.Get("Strict-Transport-Security") == "" || resp.Header.Get("Content-Security-Policy") == "" {
				t.Errorf("security headers missing: %v", resp.Header)
			}
			switch {
			case tc.wantRewrite:
				if string(got) != fallback {
					t.Errorf("body = %q, want %q", got, fallback)
				}
				if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
					t.Errorf("Content-Type = %q, want application/json", ct)
				}
				if cl := resp.Header.Get("Content-Length"); cl != strconv.Itoa(len(fallback)) {
					t.Errorf("Content-Length = %q, want %d", cl, len(fallback))
				}
				if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Etag") != "" || len(resp.Trailer) != 0 {
					t.Errorf("upstream headers leaked: header=%v trailer=%v", resp.Header, resp.Trailer)
				}
			case tc.upstream == live:
				if resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("Etag") == "" || resp.Trailer.Get("X-Upstream-Trailer") != "t" {
					t.Errorf("passthrough altered: header=%v trailer=%v", resp.Header, resp.Trailer)
				}
			}

			lines := logs.FilterMessage("request").All()
			if tc.skipRE != nil {
				if len(lines) != 0 {
					t.Errorf("access-log count = %d, want 0", len(lines))
				}
				return
			}
			if len(lines) != 1 {
				t.Fatalf("access-log count = %d, want 1", len(lines))
			}
			fields := lines[0].ContextMap()
			if fields["status"] != int64(tc.wantStatus) {
				t.Errorf("status field = %v, want %d", fields["status"], tc.wantStatus)
			}
			us, ok := fields["upstream_status"]
			if tc.wantUpstream == 0 && ok {
				t.Errorf("upstream_status = %v, want no field", us)
			}
			if tc.wantUpstream != 0 && us != tc.wantUpstream {
				t.Errorf("upstream_status = %v, want %d", us, tc.wantUpstream)
			}
		})
	}
}
