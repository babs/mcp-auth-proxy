package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/babs/mcp-auth-proxy/v2/handlers"
)

// TestE2E_CallbackBoundToApprovingBrowser is the consent-bypass attack one
// hop after POST /consent: the attacker starts (and approves) a flow for
// their own client, then sends the resulting IdP URL to a victim whose IdP
// session answers silently. /callback must refuse the victim's browser,
// otherwise the victim's code lands on the attacker's redirect_uri.
func TestE2E_CallbackBoundToApprovingBrowser(t *testing.T) {
	for _, mode := range []struct {
		name          string
		renderConsent bool
	}{{"consent_page", true}, {"silent_authorize", false}} {
		t.Run(mode.name, func(t *testing.T) {
			oidcMock := newMockOIDCProvider(t)
			defer oidcMock.Close()
			mcpMock := newMockMCPServer(t)
			defer mcpMock.Close()
			srv := httptest.NewServer(buildTestProxy(t, oidcMock, mcpMock, "http://proxy.test", mode.renderConsent))
			defer srv.Close()

			attackerState, nonce := startFlow(t, newTestBrowser(t), srv.URL, "https://attacker.example/cb", mode.renderConsent)
			oidcMock.Nonce = nonce

			victim := newTestBrowser(t)
			assertCallbackRefused(t, victim, srv.URL, "code=fake", attackerState)
			assertCallbackRefused(t, victim, srv.URL, "error=access_denied", attackerState)

			// A victim mid-flow holds a valid cookie of their own.
			ownState, ownNonce := startFlow(t, victim, srv.URL, "https://app.example.com/cb", mode.renderConsent)
			assertCallbackRefused(t, victim, srv.URL, "code=fake", attackerState)
			assertCallbackRefused(t, victim, srv.URL, "error=access_denied", attackerState)

			// A second tab must not invalidate the first.
			_, _ = startFlow(t, victim, srv.URL, "https://app.example.com/cb", mode.renderConsent)
			oidcMock.Nonce = ownNonce
			status, loc, body := getCallback(t, victim, srv.URL, "code=fake", ownState)
			if status != http.StatusFound || !strings.HasPrefix(loc, "https://app.example.com/cb?") || !strings.Contains(loc, "code=") {
				t.Fatalf("own flow: status=%d Location=%q body=%s", status, loc, body)
			}
		})
	}
}

func newTestBrowser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	return &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// startFlow registers a client and drives /authorize (and the consent
// approval) up to the IdP redirect, returning its state and nonce.
func startFlow(t *testing.T, browser *http.Client, proxyURL, redirectURI string, renderConsent bool) (state, nonce string) {
	t.Helper()
	do := func(method, target, contentType, body string) (location, page string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.Header.Get("Location"), string(b)
	}

	_, regBody := do(http.MethodPost, proxyURL+"/register", "application/json", `{"redirect_uris":["`+redirectURI+`"]}`)
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal([]byte(regBody), &reg); err != nil || reg.ClientID == "" {
		t.Fatalf("register: %v (%s)", err, regBody)
	}
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {reg.ClientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {handlers.ComputePKCEChallenge(e2eCodeVerifier)},
		"code_challenge_method": {"S256"},
		"state":                 {"client-state"},
	}
	target, page := do(http.MethodGet, proxyURL+"/authorize?"+params.Encode(), "", "")
	if renderConsent {
		form := url.Values{"consent_token": {extractE2EConsentToken(t, page)}, "action": {"approve"}, "confirm": {"yes"}}
		_, interstitial := do(http.MethodPost, proxyURL+"/consent", "application/x-www-form-urlencoded", form.Encode())
		target = extractE2EMetaRefresh(t, interstitial)
	}
	idpURL, err := url.Parse(target)
	if err != nil || idpURL.Query().Get("state") == "" {
		t.Fatalf("no IdP redirect: %q (%v)", target, err)
	}
	return idpURL.Query().Get("state"), idpURL.Query().Get("nonce")
}

func getCallback(t *testing.T, browser *http.Client, proxyURL, query, state string) (status int, location, body string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyURL+"/callback?"+query+"&state="+url.QueryEscape(state), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Get("Location"), string(b)
}

func assertCallbackRefused(t *testing.T, browser *http.Client, proxyURL, query, state string) {
	t.Helper()
	status, loc, body := getCallback(t, browser, proxyURL, query, state)
	if status != http.StatusForbidden || loc != "" || !strings.Contains(body, `"error_code":"callback_cookie_invalid"`) {
		t.Errorf("/callback?%s from another browser: status=%d Location=%q body=%s; want 403 callback_cookie_invalid", query, status, loc, body)
	}
}
