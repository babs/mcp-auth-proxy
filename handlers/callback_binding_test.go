package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/metrics"
	"github.com/babs/mcp-auth-proxy/v2/replay"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"
	"golang.org/x/time/rate"
)

func TestFlowCookie_Attributes(t *testing.T) {
	for _, tc := range []struct {
		baseURL, name string
		secure        bool
	}{
		{"https://proxy.example.com", "__Host-mcp_flow", true},
		{"HTTPS://proxy.example.com", "__Host-mcp_flow", true},
		{"http://localhost:8080", "mcp_flow", false},
	} {
		rr := httptest.NewRecorder()
		digest, err := bindFlowToBrowser(rr, httptest.NewRequest(http.MethodGet, "/authorize", nil), tc.baseURL)
		if err != nil {
			t.Fatalf("%s: %v", tc.baseURL, err)
		}
		cookies := rr.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("%s: %d cookies, want 1", tc.baseURL, len(cookies))
		}
		c := cookies[0]
		// Lax, not Strict: the return from the IdP is a cross-site navigation.
		if c.Name != tc.name || c.Secure != tc.secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode ||
			c.Path != "/" || c.Domain != "" || c.MaxAge != int(sessionTTL.Seconds()) {
			t.Errorf("%s: cookie = %+v", tc.baseURL, c)
		}
		if digest != hashConsentNonce(c.Value) {
			t.Errorf("%s: sealed digest does not match the cookie", tc.baseURL)
		}
	}
}

func TestCallback_RefusesForeignBrowser(t *testing.T) {
	tm := newTestTokenManager(t)
	flowName, _ := flowCookieConfig(testBaseURL)
	bound := mintCallbackSession(t, tm, uuid.NewString())
	unbound, err := tm.SealJSON(sealedSession{
		RedirectURI: "https://app.example.com/cb",
		SessionID:   uuid.NewString(),
		Typ:         token.PurposeSession,
		Audience:    testBaseURL,
		ExpiresAt:   time.Now().Add(time.Minute),
	}, token.PurposeSession)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, state string
		cookie      *http.Cookie
	}{
		{"no_cookie", bound, nil},
		{"other_browser", bound, &http.Cookie{Name: flowName, Value: "fedcba9876543210fedcba9876543210"}},
		{"malformed_cookie", bound, &http.Cookie{Name: flowName, Value: "x"}},
		{"digest_as_cookie", bound, &http.Cookie{Name: flowName, Value: hashConsentNonce(testConsentNonce)}},
		{"right_value_unprefixed_name", bound, &http.Cookie{Name: FlowCookieNameHTTP, Value: testConsentNonce}},
		{"right_value_consent_cookie", bound, &http.Cookie{Name: ConsentCookieNameHTTPS, Value: testConsentNonce}},
		// Sealed before the field existed, or by code that forgot it.
		{"session_without_digest", unbound, &http.Cookie{Name: flowName, Value: testConsentNonce}},
	} {
		for _, query := range []string{"code=fake", "error=access_denied"} {
			t.Run(tc.name+"/"+query, func(t *testing.T) {
				before := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("callback_csrf"))
				req := httptest.NewRequest(http.MethodGet, "/callback?"+query+"&state="+url.QueryEscape(tc.state), nil)
				if tc.cookie != nil {
					req.AddCookie(tc.cookie)
				}
				rr := httptest.NewRecorder()
				CallbackWithVerifyFunc(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), nil, CallbackConfig{})(rr, req)
				var oe OAuthError
				_ = json.NewDecoder(rr.Body).Decode(&oe)
				if rr.Code != http.StatusForbidden || oe.ErrorCode != codeCallbackCookieInvalid || rr.Header().Get("Location") != "" {
					t.Fatalf("status=%d error_code=%q Location=%q", rr.Code, oe.ErrorCode, rr.Header().Get("Location"))
				}
				if got := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("callback_csrf")); got-before != 1 {
					t.Errorf("callback_csrf delta = %v, want 1", got-before)
				}
			})
		}
	}
}

// A refused browser must neither spend the IdP exchange quota nor burn
// the state for the browser that owns it.
func TestCallback_ForeignBrowserSpendsNothing(t *testing.T) {
	tm := newTestTokenManager(t)
	store := replay.NewMemoryStore()
	defer store.Close()
	verify := func(context.Context, string) (*oidc.IDToken, error) { return nil, errors.New("not used") }
	h := CallbackWithVerifyFunc(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), verify, CallbackConfig{
		ReplayStore:        store,
		IdPExchangeLimiter: rate.NewLimiter(0.001, 1),
	})
	target := "/callback?code=fake&state=" + url.QueryEscape(mintCallbackSession(t, tm, uuid.NewString()))

	rr := httptest.NewRecorder()
	h(rr, httptest.NewRequest(http.MethodGet, target, nil))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("foreign browser: status = %d, want 403", rr.Code)
	}
	req := httptest.NewRequest(http.MethodGet, target, nil)
	attachTestFlowCookie(req)
	rr = httptest.NewRecorder()
	h(rr, req)
	// 502: the owner got past the throttle and the claim to the (absent) test IdP.
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("owner after a refused attempt: status = %d, want 502: %s", rr.Code, rr.Body.String())
	}
}
