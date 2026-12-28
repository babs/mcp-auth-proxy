package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/babs/mcp-auth-proxy/v2/token"
)

const detailsVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

// authorizeRaw sends a valid /authorize request with extra appended to
// its query verbatim.
func authorizeRaw(t *testing.T, tm *token.Manager, redirectURI, extra string, cfg AuthorizeConfig) *httptest.ResponseRecorder {
	t.Helper()
	encID, _ := registerClient(t, tm, []string{redirectURI})
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {encID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {pkceChallenge(detailsVerifier)},
		"code_challenge_method": {"S256"},
		"state":                 {"s"},
	}
	cfg.PKCERequired = true
	cfg.ResourceURIs = []string{testBaseURL + "/mcp"}
	cfg.CanonicalResource = testBaseURL + "/mcp"
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+q.Encode()+extra, nil)
	rr := httptest.NewRecorder()
	Authorize(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), cfg)(rr, req)
	return rr
}

func postToken(t *testing.T, tm *token.Manager, form url.Values, authorization string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rr := httptest.NewRecorder()
	Token(tm, zap.NewNop(), testBaseURL, time.Time{}, nil, TokenConfig{CIMDEnabled: true}, testBaseURL+"/mcp")(rr, req)
	return rr
}

func denyConsent(t *testing.T, tm *token.Manager, redirectURI string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"consent_token": {mintConsentToken(t, tm, redirectURI, "st")}, "action": {"deny"}}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	attachTestConsentCookie(req)
	rr := httptest.NewRecorder()
	Consent(tm, zap.NewNop(), testBaseURL, testOAuth2Config(), ConsentConfig{})(rr, req)
	return rr
}

// TestRedirectDisplay_Host pins the consent page host: the A-label a
// browser would show, never a lookalike or a raw bidi control.
func TestRedirectDisplay_Host(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"cyrillic lookalike", "https://\u0441laude.ai/cb", "xn--laude-0ye.ai"},
		{"cyrillic percent-encoded", "https://%D1%81laude.ai/cb", "xn--laude-0ye.ai"},
		{"idn with port", "https://b\u00fccher.example:8443/cb", "xn--bcher-kva.example:8443"},
		{"bidi override falls back to escapes", "https://evil.example%E2%80%AEia.edualc/cb", "evil.example%E2%80%AEia.edualc"},
		{"bidi override with port", "https://evil.example%E2%80%AEia.edualc:8443/cb", "evil.example%E2%80%AEia.edualc:8443"},
		// IDNA drops these, as the browser does: same host, shown plainly.
		{"zero-width space dropped", "https://cl\u200baude.ai/cb", "claude.ai"},
		{"soft hyphen dropped", "https://cl%C2%ADaude.ai/cb", "claude.ai"},
		{"zero-width joiner refused", "https://cl\u200daude.ai/cb", "cl%E2%80%8Daude.ai"},
		{"nothing left after IDNA", "https://\u200b/cb", "%E2%80%8B"},
		{"nothing left, with port", "https://\u00ad:8443/cb", "%C2%AD:8443"},
		{"ideographic full stop is a dot", "https://claude.ai\u3002evil.example/cb", "claude.ai.evil.example"},
		{"already an A-label", "https://xn--laude-0ye.ai/cb", "xn--laude-0ye.ai"},
		{"underscore kept", "https://my_host.example/cb", "my_host.example"},
		{"capital I posing as l", "https://cIaude.ai/cb", "ciaude.ai"},
		{"capital I with a port", "https://cIaude.ai:8443/cb", "ciaude.ai:8443"},
		{"capital I next to a refused label", "https://cIaude.\u00e9_x.example/cb", "ciaude.%C3%A9_x.example"},
		{"invalid UTF-8 shown as registered", "https://a%FFb.Example/cb", "a%FFb.example"},
		{"IPv6 loopback", "http://[::1]:3000/cb", "[::1]:3000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := redirectDisplay(tc.in); got != tc.want {
				t.Errorf("redirectDisplay(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestConsentPage_ClientHostLowerCase: the page shows this host as the
// client's identity, so a capital I must not pose as an l there either,
// nor in a consent sealed by 2.7.0 and rendered again.
func TestConsentPage_ClientHostLowerCase(t *testing.T) {
	for name, clientName := range map[string]string{"named": "Claude", "nameless": ""} {
		rr := httptest.NewRecorder()
		renderConsent(rr, httptest.NewRequest(http.MethodGet, "/authorize", nil), newTestTokenManager(t), zap.NewNop(), testBaseURL, "",
			sealedConsent{ClientHost: "cIaude.ai:8443", ClientName: clientName, RedirectURI: "https://app.example/cb"}, true)
		if body := rr.Body.String(); !strings.Contains(body, "<code>ciaude.ai:8443</code>") || strings.Contains(body, "cIaude") {
			t.Errorf("%s: client host not in lower case:\n%s", name, body)
		}
	}
}

// TestAuthorize_ConsentPageShowsALabel covers the rendered page, not
// only the helper.
func TestAuthorize_ConsentPageShowsALabel(t *testing.T) {
	rr := authorizeRaw(t, newTestTokenManager(t), "https://\u0441laude.ai/cb", "", AuthorizeConfig{RenderConsentPage: true})
	body := rr.Body.String()
	if rr.Code != http.StatusOK || !strings.Contains(body, "<dd>xn--laude-0ye.ai</dd>") {
		t.Errorf("status %d, A-label not on the page:\n%s", rr.Code, body)
	}
	if strings.Contains(body, "\u0441laude") {
		t.Error("lookalike host reached the page")
	}
}

// TestAuthorize_EmptyParametersAreOmitted pins RFC 6749 §3.1: a
// parameter without a value counts as absent.
func TestAuthorize_EmptyParametersAreOmitted(t *testing.T) {
	for _, tc := range []struct{ name, extra, wantErr string }{
		{"empty resource", "&resource=", ""},
		{"empty then valid resource", "&resource=&resource=" + url.QueryEscape(testBaseURL+"/mcp"), ""},
		{"empty then foreign resource", "&resource=&resource=https%3A%2F%2Fevil.example", "invalid_target"},
		{"valued then empty state", "&state=", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := authorizeRaw(t, newTestTokenManager(t), "https://app.example.com/cb", tc.extra, AuthorizeConfig{})
			loc, err := url.Parse(rr.Header().Get("Location"))
			if err != nil || rr.Code != http.StatusFound {
				t.Fatalf("status %d, Location %q (%v): %s", rr.Code, rr.Header().Get("Location"), err, rr.Body.String())
			}
			if got := loc.Query().Get("error"); got != tc.wantErr {
				t.Errorf("error = %q, want %q", got, tc.wantErr)
			}
		})
	}
	t.Run("two values still repeated", func(t *testing.T) {
		rr := authorizeRaw(t, newTestTokenManager(t), "https://app.example.com/cb", "&state=other", AuthorizeConfig{})
		if rr.Code != http.StatusBadRequest || oauthErrorOf(t, rr).ErrorCode != codeParameterRepeated {
			t.Errorf("status %d body %s, want 400 parameter_repeated", rr.Code, rr.Body.String())
		}
	})
}

// TestToken_EmptyParametersAreOmitted is the /token side. The mixed
// case guards the CIMD refusal: an empty first value must not hide a
// real client_secret.
func TestToken_EmptyParametersAreOmitted(t *testing.T) {
	const cimdID = "https://client.example/meta"
	for _, tc := range []struct {
		name    string
		add     url.Values
		wantErr string
	}{
		{"empty resource", url.Values{"resource": {""}}, "invalid_grant"},
		{"foreign resource after empty", url.Values{"resource": {"", "https://evil.example"}}, "invalid_target"},
		{"empty client_secret", url.Values{"client_secret": {""}}, "invalid_grant"},
		{"empty then real client_secret", url.Values{"client_secret": {"", "real"}}, "invalid_client"},
		{"empty then real client_assertion", url.Values{"client_assertion": {"", "jwt"}}, "invalid_client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"not-a-token"}, "client_id": {cimdID}}
			for k, v := range tc.add {
				form[k] = v
			}
			rr := postToken(t, newTestTokenManager(t), form, "")
			if got := oauthErrorOf(t, rr).Error; got != tc.wantErr {
				t.Errorf("error = %q (%d), want %q", got, rr.Code, tc.wantErr)
			}
		})
	}
}

// TestAuthzResponse_KeepsRegisteredQuery pins RFC 6749 §3.1.2: the
// registered query survives, byte for byte unless a byte is illegal.
func TestAuthzResponse_KeepsRegisteredQuery(t *testing.T) {
	const tail = "error=access_denied&error_description=d&iss=https%3A%2F%2Fauth.example.com&state=s"
	for _, tc := range []struct{ name, in, want string }{
		{"no query", "https://a.example/cb", "?" + tail},
		{"bare question mark", "https://a.example/cb?", "?" + tail},
		{"semicolon", "https://a.example/cb?a=1;b=2", "?a=1;b=2&" + tail},
		{"invalid escape", "https://a.example/cb?a=%zz&k=v", "?a=%zz&k=v&" + tail},
		{"order and repeats", "https://a.example/cb?z=1&a=2&z=3&flag", "?z=1&a=2&z=3&flag&" + tail},
		{"illegal bytes", "https://a.example/cb?q=a b\u00e9\"<", "?q=a%20b%C3%A9%22%3C&" + tail},
		{"emitted key replaced", "https://a.example/cb?state=old&k=v", "?k=v&" + tail},
		{"emitted key percent-encoded", "https://a.example/cb?st%61te=old&k=v", "?k=v&" + tail},
		{"only emitted keys", "https://a.example/cb?iss=x&error=y", "?" + tail},
		{"key not emitted here", "https://a.example/cb?error_uri=r&code=c", "?error_uri=r&code=c&" + tail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := authzErrorURL(tc.in, "s", "access_denied", "d", testBaseURL)
			if want := "https://a.example/cb" + tc.want; err != nil || got != want {
				t.Errorf("got  %s (%v)\nwant %s", got, err, want)
			}
		})
	}
}

// TestNavInterstitial_LinksCarryTheSameURL pins that the meta refresh
// and the link both navigate to the exact response URL: html/template
// normalizes a URL placed in href.
func TestNavInterstitial_LinksCarryTheSameURL(t *testing.T) {
	for _, raw := range []string{
		"https://a.example/cb?q=%zz&k=();foo",
		`https://a.example/cb?q="><script>alert(1)</script>`,
		"https://a.example/cb?q='x'&n=a+b",
	} {
		t.Run(raw, func(t *testing.T) {
			want, err := authzErrorURL(raw, "st", "access_denied", "user declined to authorize this client", testBaseURL)
			if err != nil {
				t.Fatal(err)
			}
			body := denyConsent(t, newTestTokenManager(t), raw).Body.String()
			for _, marker := range []string{`content="0;url=`, `<a href="`} {
				_, rest, _ := strings.Cut(body, marker)
				attr, _, _ := strings.Cut(rest, `"`)
				if got := html.UnescapeString(attr); got != want {
					t.Errorf("%s\n got %s\nwant %s", marker, got, want)
				}
			}
			if strings.Contains(body, "<script") {
				t.Errorf("markup injected:\n%s", body)
			}
		})
	}
}

// TestNavInterstitial_LinkEscapesMarkup drives the renderer with a target
// the builder would never emit, so the link's own escaping is what holds.
func TestNavInterstitial_LinkEscapesMarkup(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/consent", nil)
	renderNavInterstitial(rr, req, zap.NewNop(), `https://a.example/cb?q="><script>alert(1)</script>&r='x' onclick=y`)
	body := rr.Body.String()
	if rr.Code != http.StatusOK || strings.Contains(body, "<script") || strings.Count(body, `<a href="https://a.example/cb?q=&#34;&gt;`) != 1 {
		t.Errorf("status %d, link not escaped:\n%s", rr.Code, body)
	}
}

// TestCallback_IdPErrorRelay pins which IdP errors reach the client: the
// others describe the proxy's own request to the IdP, and are logged.
func TestCallback_IdPErrorRelay(t *testing.T) {
	const clientID = "c1"
	for in, want := range map[string]string{
		"access_denied":             "access_denied",
		"temporarily_unavailable":   "temporarily_unavailable",
		"server_error":              "server_error",
		"invalid_client":            "server_error",
		"unauthorized_client":       "server_error",
		"invalid_request":           "server_error",
		"invalid_scope":             "server_error",
		"unsupported_response_type": "server_error",
		"login_required":            "server_error",
		"x\r\ny":                    "server_error",
	} {
		t.Run(in, func(t *testing.T) {
			tm := newTestTokenManager(t)
			state, err := tm.SealJSON(sealedSession{
				BrowserNonce: hashConsentNonce(testConsentNonce),
				ClientID:     clientID, RedirectURI: "https://app.example.com/cb", OriginalState: "s",
				Typ: token.PurposeSession, Audience: testBaseURL, ExpiresAt: time.Now().Add(time.Minute),
			}, token.PurposeSession)
			if err != nil {
				t.Fatal(err)
			}
			core, logs := observer.New(zapcore.InfoLevel)
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
				"/callback?"+url.Values{"error": {in}, "error_description": {"secret text"}, "state": {state}}.Encode(), nil)
			attachTestFlowCookie(req)
			rr := httptest.NewRecorder()
			CallbackWithVerifyFunc(tm, zap.New(core), testBaseURL, testOAuth2Config(), nil, CallbackConfig{})(rr, req)
			if got := extractAuthzError(t, rr, "https://app.example.com/cb"); got != want {
				t.Errorf("relayed %q, want %q", got, want)
			}
			entries := logs.FilterMessage("idp_authorization_error").All()
			if len(entries) != 1 {
				t.Fatalf("want one idp_authorization_error log, got %d", len(entries))
			}
			fields := entries[0].ContextMap()
			if got := fields["idp_error"]; got != strings.NewReplacer("\r", "", "\n", "").Replace(in) {
				t.Errorf("logged idp_error = %q, want %q without control bytes", got, in)
			}
			if fields["client_id"] != clientID {
				t.Errorf("logged client_id = %q, want %q", fields["client_id"], clientID)
			}
		})
	}
}

// TestCallback_IdPErrorLogLevel pins who can write the IdP error to the
// log: without an open session any caller can, so DEBUG only; from another
// browser it is not written at all.
func TestCallback_IdPErrorLogLevel(t *testing.T) {
	tm := newTestTokenManager(t)
	seal := func(expires time.Time) string {
		state, err := tm.SealJSON(sealedSession{
			BrowserNonce: hashConsentNonce(testConsentNonce),
			ClientID:     "c", RedirectURI: "https://app.example.com/cb",
			Typ: token.PurposeSession, Audience: testBaseURL, ExpiresAt: expires,
		}, token.PurposeSession)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	open, expired := seal(time.Now().Add(time.Minute)), seal(time.Now().Add(-time.Minute))
	for _, tc := range []struct {
		name, state string
		cookie      bool
		status      int
		want        string // every place the IdP's value is logged, as "level message field=value"
	}{
		{"no state", "", true, http.StatusBadRequest, "debug idp_authorization_error_unmatched idp_error=invalid_scope"},
		{"garbage state", "x", true, http.StatusBadRequest, "debug idp_authorization_error_unmatched idp_error=invalid_scope"},
		{"expired session", expired, true, http.StatusBadRequest, "debug idp_authorization_error_unmatched idp_error=invalid_scope"},
		{"foreign browser", open, false, http.StatusForbidden, ""},
		{"approving browser", open, true, http.StatusFound, "info idp_authorization_error idp_error=invalid_scope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core, logs := observer.New(zapcore.DebugLevel)
			q := url.Values{"error": {"invalid_scope"}, "state": {tc.state}}
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/callback?"+q.Encode(), nil)
			if tc.cookie {
				attachTestFlowCookie(req)
			}
			rr := httptest.NewRecorder()
			CallbackWithVerifyFunc(tm, zap.New(core), testBaseURL, testOAuth2Config(), nil, CallbackConfig{})(rr, req)
			var got []string
			for _, e := range logs.All() {
				if strings.Contains(e.Message, "invalid_scope") {
					got = append(got, "message "+e.Message)
				}
				for key, value := range e.ContextMap() {
					if v := fmt.Sprint(value); strings.Contains(v, "invalid_scope") {
						got = append(got, e.Level.String()+" "+e.Message+" "+key+"="+v)
					}
				}
			}
			if rr.Code != tc.status || strings.Join(got, ",") != tc.want {
				t.Errorf("status %d, logged %q; want %d, %q", rr.Code, got, tc.status, tc.want)
			}
		})
	}
}

// TestCallback_SuccessKeepsRegisteredQuery is the success side of
// TestAuthzResponse_KeepsRegisteredQuery: same rule, other call site.
func TestCallback_SuccessKeepsRegisteredQuery(t *testing.T) {
	tm := newTestTokenManager(t)
	state, err := tm.SealJSON(sealedSession{
		BrowserNonce: hashConsentNonce(testConsentNonce),
		ClientID:     uuid.New().String(), RedirectURI: "https://app.example.com/cb?a=1;b=2&c=%zz&code=old&k=v",
		OriginalState: "st", Nonce: "n", SessionID: uuid.New().String(),
		Typ: token.PurposeSession, Audience: testBaseURL, ExpiresAt: time.Now().Add(time.Minute),
	}, token.PurposeSession)
	if err != nil {
		t.Fatal(err)
	}
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer","id_token":"x"}`))
	}))
	defer idp.Close()
	cfg := testOAuth2Config()
	cfg.Endpoint.TokenURL = idp.URL
	verify := func(context.Context, string) (*oidc.IDToken, error) {
		tok := &oidc.IDToken{Subject: "u", Nonce: "n"}
		setIDTokenClaims(t, tok, []byte(`{"sub":"u"}`))
		return tok, nil
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/callback?code=c&state="+url.QueryEscape(state), nil)
	attachTestFlowCookie(req)
	rr := httptest.NewRecorder()
	CallbackWithVerifyFunc(tm, zap.NewNop(), testBaseURL, cfg, verify, CallbackConfig{})(rr, req)

	loc := rr.Result().Header.Get("Location")
	added, ok := strings.CutPrefix(loc, "https://app.example.com/cb?a=1;b=2&c=%zz&k=v&")
	if rr.Code != http.StatusFound || !ok {
		t.Fatalf("status %d, Location %q does not keep the registered query", rr.Code, loc)
	}
	got, err := url.ParseQuery(added)
	if want := (url.Values{"code": {got.Get("code")}, "iss": {testBaseURL}, "state": {"st"}}); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("response parameters = %v (%v), want one code, iss and state", got, err)
	}
	var sc sealedCode
	if err := tm.OpenJSON(got.Get("code"), &sc, token.PurposeCode); err != nil || sc.Subject != "u" {
		t.Errorf("code does not open as this sign-in's code: subject %q, %v", sc.Subject, err)
	}
}

// TestRegister_JSONTypeErrors pins the RFC 7591 §3.2.2 codes for valid
// JSON that carries the wrong types.
func TestRegister_JSONTypeErrors(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"redirect_uris":"https://a.example/cb"}`, "invalid_redirect_uri"},
		{`{"redirect_uris":[1]}`, "invalid_redirect_uri"},
		{`{"Redirect_URIs":[1]}`, "invalid_redirect_uri"},
		{`{"redirect_uris":["https://a.example/cb"],"client_name":1}`, "invalid_client_metadata"},
		{`{"redirect_uris":["https://a.example/cb"],"token_endpoint_auth_method":["none"]}`, "invalid_client_metadata"},
		// null counts as absent for the optional strings.
		{`{"redirect_uris":["https://a.example/cb"],"client_name":null,"token_endpoint_auth_method":null}`, ""},
		{`{"redirect_uris":null}`, "invalid_redirect_uri"},
		{`[]`, "invalid_request"},
		{`"x"`, "invalid_request"},
		{`{"redirect_uris":`, "invalid_request"},
	} {
		t.Run(tc.body, func(t *testing.T) {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/register", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			Register(newTestTokenManager(t), zap.NewNop(), testBaseURL, RegisterConfig{ClientTTL: DefaultClientTTL})(rr, req)
			wantStatus := http.StatusBadRequest
			if tc.want == "" {
				wantStatus = http.StatusCreated
			}
			if got := oauthErrorOf(t, rr).Error; rr.Code != wantStatus || got != tc.want {
				t.Errorf("%d %q, want %d %q", rr.Code, got, wantStatus, tc.want)
			}
		})
	}
}

// TestRedirectAndResourceTolerances pins the compatibility behavior
// documented in docs/conformance.md: a non-empty fragment is refused, a
// trailing "#" is not, and loopback paths are compared through EscapedPath.
func TestRedirectAndResourceTolerances(t *testing.T) {
	const reg = "http://localhost:800/cb"
	for suffix, want := range map[string]bool{"#": true, "#x": false} {
		if got := matchResource(testBaseURL+"/mcp"+suffix, testBaseURL+"/mcp"); got != want {
			t.Errorf("matchResource with %q = %v, want %v", suffix, got, want)
		}
		if got := redirectURIMatches("http://localhost:999/cb"+suffix, reg); got != want {
			t.Errorf("redirectURIMatches with %q = %v, want %v", suffix, got, want)
		}
	}
	for _, tc := range []struct {
		requested, registered string
		want                  bool
	}{
		{"/%C3%A9", "/é", true},
		{"/%c3%a9", "/é", false},
		{"/é?x", "/é", false},
		{"/%61", "/a", false},
		{"/a/b/%C3%A9", "/a%2Fb/é", true},
	} {
		if got := redirectURIMatches("http://LOCALHOST.:999"+tc.requested, "http://localhost"+tc.registered); got != tc.want {
			t.Errorf("redirectURIMatches(%q, %q) = %v, want %v", tc.requested, tc.registered, got, tc.want)
		}
	}
	if !redirectURIMatches("http://localhost:999/cb", reg) {
		t.Error("loopback port relaxation lost")
	}
}

// TestRedirects_AreNotCacheable pins no-store on the redirects that
// carry state, code or the flow cookie.
func TestRedirects_AreNotCacheable(t *testing.T) {
	tm := newTestTokenManager(t)
	for name, rr := range map[string]*httptest.ResponseRecorder{
		"authorize to IdP": authorizeRaw(t, tm, "https://app.example.com/cb", "", AuthorizeConfig{}),
		"authorize error":  authorizeRaw(t, tm, "https://app.example.com/cb", "&resource=https%3A%2F%2Fevil.example", AuthorizeConfig{}),
		"callback success": forwardingCallback(t, tm, map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": "x"}, false),
	} {
		if rr.Code != http.StatusFound {
			t.Errorf("%s: status %d, want 302: %s", name, rr.Code, rr.Body.String())
		}
		// Result, not rr.Header(): a header set after WriteHeader never
		// reaches the client.
		if got := rr.Result().Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", name, got)
		}
	}
}

// TestToken_ChallengeMatchesScheme pins RFC 6749 §5.2: the challenge
// uses the scheme the client used, and never its credentials.
func TestToken_ChallengeMatchesScheme(t *testing.T) {
	long := strings.Repeat("x", 40)
	for _, tc := range []struct{ name, header, want string }{
		{"basic", "Basic c2VjcmV0", "Basic"},
		{"bearer", "Bearer s3cr3t", "Bearer"},
		{"case kept", "bEaReR s3cr3t", "bEaReR"},
		{"long scheme", long + " s3cr3t", long},
		{"no scheme, only a credential", "s3cr3t", "Basic"},
		{"not a token", `Be"arer s3cr3t`, "Basic"},
		{"separator in scheme", "a,b s3cr3t", "Basic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := postToken(t, newTestTokenManager(t), url.Values{"grant_type": {"refresh_token"}}, tc.header)
			got := rr.Result().Header.Get("WWW-Authenticate")
			if rr.Code != http.StatusUnauthorized || !strings.HasPrefix(got, tc.want+` realm="token", error="invalid_client"`) {
				t.Errorf("%d %q, want 401 with scheme %q", rr.Code, got, tc.want)
			}
			if strings.Contains(got+rr.Body.String(), "s3cr3t") || strings.Contains(got, "c2VjcmV0") {
				t.Errorf("credential echoed: %q", got)
			}
		})
	}
}

// TestToken_VerifierPresenceErrors separates a missing or unexpected
// code_verifier (invalid_request) from a wrong one (invalid_grant).
func TestToken_VerifierPresenceErrors(t *testing.T) {
	const redirectURI = "https://app.example.com/cb"
	other := strings.Repeat("w", 43)
	for _, tc := range []struct {
		name       string
		serverPKCE bool
		challenge  string
		verifier   string
		want       string
	}{
		{"client challenge, verifier missing", false, pkceChallenge(detailsVerifier), "", "invalid_request"},
		{"client challenge, wrong verifier", false, pkceChallenge(detailsVerifier), other, "invalid_grant"},
		{"client challenge, right verifier", false, pkceChallenge(detailsVerifier), detailsVerifier, ""},
		{"no client challenge, verifier sent", true, pkceChallenge(detailsVerifier), other, "invalid_request"},
		{"no client challenge, server verifier guessed", true, pkceChallenge(detailsVerifier), detailsVerifier, "invalid_request"},
		{"no client challenge, no verifier", true, pkceChallenge(detailsVerifier), "", ""},
		{"code without any challenge, verifier sent", false, "", other, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tm := newTestTokenManager(t)
			encID, id := registerClient(t, tm, []string{redirectURI})
			sc := sealedCode{
				TokenID: uuid.New().String(), FamilyID: uuid.New().String(), ClientID: id, RedirectURI: redirectURI,
				CodeChallenge: tc.challenge, ServerPKCE: tc.serverPKCE, Subject: "u", Typ: token.PurposeCode,
				Audience: testBaseURL, Resource: testBaseURL + "/mcp", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(codeTTL),
			}
			if tc.serverPKCE {
				sc.SvrVerifier = detailsVerifier
			}
			code, err := tm.SealJSON(sc, token.PurposeCode)
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {encID}, "redirect_uri": {redirectURI}}
			if tc.verifier != "" {
				form.Set("code_verifier", tc.verifier)
			}
			rr := postToken(t, tm, form, "")
			var body OAuthError
			if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Error != tc.want || (tc.want == "") != (rr.Code == http.StatusOK) {
				t.Errorf("%d %q, want %q", rr.Code, body.Error, tc.want)
			}
		})
	}
}
