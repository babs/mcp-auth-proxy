package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/config"
	"github.com/babs/mcp-auth-proxy/v2/metrics"
	"github.com/babs/mcp-auth-proxy/v2/replay"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

const (
	cimdAppRedirect = "https://app.example/cb"
	cimdAppName     = "CIMD Example App"
)

// cimdDocServer serves the document body(clientID) at /client.json and
// counts hits; the client_id is the server's own URL.
func cimdDocServer(t *testing.T, body func(id string) string) (srv *httptest.Server, clientID string, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body(clientID)))
	}))
	t.Cleanup(srv.Close)
	clientID = cimdURL(t, srv, "/client.json")
	return srv, clientID, hits
}

func cimdValidDoc(id string) string {
	return `{"client_id":` + jsonStr(id) + `,"client_name":` + jsonStr(cimdAppName) + `,"redirect_uris":[` + jsonStr(cimdAppRedirect) + `]}`
}

func authorizeCIMD(t *testing.T, tm *token.Manager, logger *zap.Logger, clientID, redirectURI string, cfg AuthorizeConfig, accept string) *httptest.ResponseRecorder {
	t.Helper()
	params := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI}, "state": {"s"},
		"code_challenge": {pkceChallenge(fwdVerifier)}, "code_challenge_method": {"S256"},
	}
	req := httptest.NewRequest(http.MethodGet, "/authorize?"+params.Encode(), nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rr := httptest.NewRecorder()
	BrowserFacing(Authorize(tm, logger, testBaseURL, testOAuth2Config(), cfg)).ServeHTTP(rr, req)
	return rr
}

// MAP-002-AC8
func TestAuthorize_CIMDDisabled(t *testing.T) {
	_, clientID, hits := cimdDocServer(t, cimdValidDoc)
	before := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("client_id_invalid"))
	rr := authorizeCIMD(t, newTestTokenManager(t), zap.NewNop(), clientID, cimdAppRedirect, AuthorizeConfig{PKCERequired: true}, "")
	var oe OAuthError
	if err := json.NewDecoder(rr.Body).Decode(&oe); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rr.Code != http.StatusBadRequest || oe.Error != "invalid_client" || oe.ErrorCode != codeClientIDUnknown {
		t.Fatalf("got %d %+v, want 400 invalid_client / %s", rr.Code, oe, codeClientIDUnknown)
	}
	if got := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("client_id_invalid")) - before; got != 1 {
		t.Errorf("access_denied{client_id_invalid} delta = %v, want 1", got)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("document server hits = %d, want 0 with CIMD disabled", n)
	}
}

// MAP-002-AC6: a redirect_uri outside the document is refused on the AS
// with the exact shape a DCR client gets.
func TestAuthorize_CIMDRedirectMismatch(t *testing.T) {
	tm := newTestTokenManager(t)
	srv, clientID, _ := cimdDocServer(t, cimdValidDoc)
	decode := func(rr *httptest.ResponseRecorder) OAuthError {
		t.Helper()
		if rr.Code != http.StatusBadRequest || rr.Header().Get("Location") != "" {
			t.Fatalf("want 400 on the AS without Location, got %d Location=%q: %s", rr.Code, rr.Header().Get("Location"), rr.Body.String())
		}
		var oe OAuthError
		if err := json.NewDecoder(rr.Body).Decode(&oe); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return oe
	}
	cimd := decode(authorizeCIMD(t, tm, zap.NewNop(), clientID, "https://evil.example/cb", AuthorizeConfig{PKCERequired: true, CIMD: newTestCIMDResolver(t, srv, "")}, ""))
	encClientID, _ := registerClient(t, tm, []string{cimdAppRedirect})
	dcr := decode(authorizeCIMD(t, tm, zap.NewNop(), encClientID, "https://evil.example/cb", AuthorizeConfig{PKCERequired: true}, ""))
	if cimd.Error != "invalid_request" || cimd.ErrorCode != codeRedirectURIMismatch {
		t.Errorf("CIMD mismatch = %+v, want invalid_request / %s", cimd, codeRedirectURIMismatch)
	}
	if cimd != dcr {
		t.Errorf("CIMD mismatch %+v differs from the DCR mismatch %+v", cimd, dcr)
	}
}

// A resolved document is the registration: the session binds the URL.
func TestAuthorize_CIMDResolvedClient(t *testing.T) {
	tm := newTestTokenManager(t)
	srv, clientID, hits := cimdDocServer(t, cimdValidDoc)
	cfg := AuthorizeConfig{PKCERequired: true, CIMD: newTestCIMDResolver(t, srv, "")}
	rr := authorizeCIMD(t, tm, zap.NewNop(), clientID, cimdAppRedirect, cfg, "")
	if rr.Code != http.StatusFound {
		t.Fatalf("want 302, got %d: %s", rr.Code, rr.Body.String())
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	var session sealedSession
	if err := tm.OpenJSON(loc.Query().Get("state"), &session, token.PurposeSession); err != nil {
		t.Fatalf("open state: %v", err)
	}
	if session.ClientID != clientID || session.RedirectURI != cimdAppRedirect {
		t.Errorf("session = client %q redirect %q, want %q / %q", session.ClientID, session.RedirectURI, clientID, cimdAppRedirect)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("document server hits = %d, want 1", n)
	}

	// MAP-002-AC11: a second /authorize within the TTL is served from the
	// document cache, with the same outcome and no fetch.
	rr = authorizeCIMD(t, tm, zap.NewNop(), clientID, cimdAppRedirect, cfg, "")
	if rr.Code != http.StatusFound {
		t.Fatalf("replay: want 302, got %d: %s", rr.Code, rr.Body.String())
	}
	loc2, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc2.Host != loc.Host || loc2.Path != loc.Path {
		t.Errorf("replay redirected to %s%s, want %s%s", loc2.Host, loc2.Path, loc.Host, loc.Path)
	}
	if err := tm.OpenJSON(loc2.Query().Get("state"), &session, token.PurposeSession); err != nil {
		t.Fatalf("replay: open state: %v", err)
	}
	if session.ClientID != clientID || session.RedirectURI != cimdAppRedirect {
		t.Errorf("replay session = client %q redirect %q, want %q / %q", session.ClientID, session.RedirectURI, clientID, cimdAppRedirect)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("document server hits after replay = %d, want 1: the cached document must serve the second /authorize", n)
	}
}

// Every resolution failure maps to one of the two metadata codes, with
// its own denial reason and the advice a browser gets.
func TestAuthorize_CIMDResolveFailures(t *testing.T) {
	cases := []struct {
		name     string
		body     func(id string) string
		status   int
		clientID string // "" = the document server's URL
		guarded  bool   // production dial guard
		hosts    string // CIMD_ALLOWED_HOSTS
		result   cimdResult
		wantCode string
		wantHint string
	}{
		{name: "url_invalid", clientID: "https://meta.example", body: cimdValidDoc, result: cimdURLInvalid, wantCode: codeClientMetadataInvalid, wantHint: hintClientPublisher},
		{name: "doc_invalid", body: func(id string) string { return cimdValidDoc(id + "/") }, result: cimdDocInvalid, wantCode: codeClientMetadataInvalid, wantHint: hintClientPublisher},
		{name: "auth_method_unsupported", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt"}`
		}, result: cimdAuthMethodUnsupported, wantCode: codeClientMetadataInvalid, wantHint: hintClientPublisher},
		{name: "fetch_error", body: cimdValidDoc, status: http.StatusNotFound, result: cimdFetchError, wantCode: codeClientMetadataUnavailable, wantHint: hintTransientRestart},
		{name: "too_large", body: func(id string) string {
			return cimdValidDoc(id)[:len(cimdValidDoc(id))-1] + `,"pad":"` + strings.Repeat("a", cimdMaxBodyBytes) + `"}`
		}, result: cimdTooLarge, wantCode: codeClientMetadataUnavailable, wantHint: hintTransientRestart},
		{name: "ssrf_blocked", body: cimdValidDoc, guarded: true, result: cimdSSRFBlocked, wantCode: codeClientMetadataUnavailable, wantHint: hintTransientRestart},
		// MAP-002-AC7
		{name: "host_not_allowed", body: cimdValidDoc, hosts: "*.example.com", result: cimdHostNotAllowed, wantCode: codeClientMetadataHostNotAllowed, wantHint: hintContact},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			var clientID string
			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = w.Write([]byte(tc.body(clientID)))
			}))
			defer srv.Close()
			clientID = cimdURL(t, srv, "/client.json")
			if tc.clientID != "" {
				clientID = tc.clientID
			}
			opts := CIMDResolverOptions{DialGuardOverride: allowLoopbackDial, TLSClientConfigOverride: trustTestServer(srv), ResolveHostOverride: "127.0.0.1"}
			if tc.guarded {
				opts.DialGuardOverride = nil
			}
			hosts, err := config.ParseCIMDHostAllowlist(tc.hosts)
			if err != nil {
				t.Fatal(err)
			}
			cfg := AuthorizeConfig{PKCERequired: true, CIMD: NewCIMDResolver(zap.NewNop(), config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, hosts, opts)}
			reason := "cimd_" + string(tc.result)
			before := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues(reason))

			rr := authorizeCIMD(t, newTestTokenManager(t), zap.NewNop(), clientID, cimdAppRedirect, cfg, "")
			var oe OAuthError
			if err := json.NewDecoder(rr.Body).Decode(&oe); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if rr.Code != http.StatusBadRequest || oe.Error != "invalid_client" || oe.ErrorCode != tc.wantCode {
				t.Errorf("got %d %+v, want 400 invalid_client / %s", rr.Code, oe, tc.wantCode)
			}
			if got := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues(reason)) - before; got != 1 {
				t.Errorf("access_denied{%s} delta = %v, want 1", reason, got)
			}

			rr = authorizeCIMD(t, newTestTokenManager(t), zap.NewNop(), clientID, cimdAppRedirect, cfg, browserAccept)
			if body := rr.Body.String(); !strings.Contains(body, "&middot; "+tc.wantCode+"</p>") || !strings.Contains(body, tc.wantHint) {
				t.Errorf("page lacks error_code %q or advice %q:\n%s", tc.wantCode, tc.wantHint, body)
			}
		})
	}
}

// cimdCodeForm is the code grant for a CIMD client.
func cimdCodeForm(t *testing.T, tm *token.Manager, clientID, redirectURI string) url.Values {
	t.Helper()
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {sealCode(t, tm, clientID, redirectURI, pkceChallenge(fwdVerifier), "user", "u@example.com")},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {fwdVerifier},
	}
}

func openRefresh(t *testing.T, tm *token.Manager, rr *httptest.ResponseRecorder) (string, sealedRefresh) {
	t.Helper()
	var resp map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	rt, _ := resp["refresh_token"].(string)
	var sr sealedRefresh
	if err := tm.OpenJSON(rt, &sr, token.PurposeRefresh); err != nil {
		t.Fatalf("open refresh: %v", err)
	}
	return rt, sr
}

// The refresh token of a CIMD session carries its redirect URI, and the
// refresh grant re-checks it against REDIRECT_URIS_ALLOWLIST exactly as a
// DCR session's indexed URI is re-checked.
func TestToken_CIMDRefreshRecheck(t *testing.T) {
	const clientID = "https://meta.example/client.json"
	tm := newTestTokenManager(t)
	store := replay.NewMemoryStore()
	t.Cleanup(func() { _ = store.Close() })
	admits := TokenConfig{CIMDEnabled: true, RedirectURIsAllowlist: mustWebAllowlist(t, cimdAppRedirect)}
	narrowed := TokenConfig{CIMDEnabled: true, RedirectURIsAllowlist: mustWebAllowlist(t, "https://other.example/cb")}

	rr := postGrant(t, tm, zap.NewNop(), store, admits, cimdCodeForm(t, tm, clientID, cimdAppRedirect))
	if rr.Code != http.StatusOK {
		t.Fatalf("code grant: want 200, got %d: %s", rr.Code, rr.Body.String())
	}
	rt, sr := openRefresh(t, tm, rr)
	if sr.ClientID != clientID || sr.RedirectURI != cimdAppRedirect || sr.RedirectURIIndex != 0 {
		t.Fatalf("issued refresh = client %q uri %q index %d, want %q / %q / 0", sr.ClientID, sr.RedirectURI, sr.RedirectURIIndex, clientID, cimdAppRedirect)
	}

	before := notAllowlistedDenials()
	core, logs := observer.New(zap.WarnLevel)
	rr = postGrant(t, tm, zap.New(core), store, narrowed, refreshForm(clientID, rt))
	assertNotAllowlisted(t, rr, logs, before, "invalid_grant", noLongerAllowlistedErr, "grant_type", "refresh_token", cimdAppRedirect)

	rr = postGrant(t, tm, zap.NewNop(), store, admits, refreshForm(clientID, rt))
	if rr.Code != http.StatusOK {
		t.Fatalf("refresh under the admitting list: want 200, got %d: %s", rr.Code, rr.Body.String())
	}
	if _, rotated := openRefresh(t, tm, rr); rotated.RedirectURI != cimdAppRedirect {
		t.Errorf("rotated refresh RedirectURI = %q, want %q", rotated.RedirectURI, cimdAppRedirect)
	}
}

// A CIMD refresh token without its redirect URI is refused: the synthetic
// client has no registered list, so the legacy fallback would pass it.
func TestToken_CIMDRefreshWithoutRedirectURIRefused(t *testing.T) {
	const clientID = "https://meta.example/client.json"
	tm := newTestTokenManager(t)
	core, logs := observer.New(zap.WarnLevel)
	rr := postGrant(t, tm, zap.New(core), nil, TokenConfig{CIMDEnabled: true}, refreshForm(clientID, sealSession(t, tm, clientID, 0)))
	if body := oauthErrorOf(t, rr); rr.Code != http.StatusBadRequest || body.Error != "invalid_grant" || body.ErrorCode != codeRedirectURIMismatch {
		t.Fatalf("got %d %+v, want 400 invalid_grant / %s", rr.Code, body, codeRedirectURIMismatch)
	}
	entries := logs.FilterMessage("access_denied_redirect_uri_not_allowlisted").All()
	if len(entries) != 1 || entries[0].ContextMap()["redirect_uri"] != "" {
		t.Errorf("denial log = %v, want one access_denied_redirect_uri_not_allowlisted with empty redirect_uri", entries)
	}
}

func TestToken_CIMDRejectsClientAuthentication(t *testing.T) {
	const clientID = "https://meta.example/client.json"
	tm := newTestTokenManager(t)
	rr := postGrant(t, tm, zap.NewNop(), nil, TokenConfig{CIMDEnabled: true}, cimdCodeForm(t, tm, clientID, cimdAppRedirect))
	if rr.Code != http.StatusOK {
		t.Fatalf("mint CIMD refresh fixture: want 200, got %d: %s", rr.Code, rr.Body.String())
	}
	rt, _ := openRefresh(t, tm, rr)

	for _, field := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
		t.Run(field, func(t *testing.T) {
			for _, form := range []url.Values{
				cimdCodeForm(t, tm, clientID, cimdAppRedirect),
				refreshForm(clientID, rt),
			} {
				form.Set(field, "synthetic")
				rr := postGrant(t, tm, zap.NewNop(), nil, TokenConfig{CIMDEnabled: true}, form)
				if body := oauthErrorOf(t, rr); rr.Code != http.StatusBadRequest || body.Error != "invalid_client" {
					t.Errorf("%s: got %d %+v, want 400 invalid_client", form.Get("grant_type"), rr.Code, body)
				}
			}
		})
	}

	t.Run("cimd disabled", func(t *testing.T) {
		for _, form := range []url.Values{
			cimdCodeForm(t, tm, clientID, cimdAppRedirect),
			refreshForm(clientID, rt),
		} {
			form.Set("client_assertion", "synthetic")
			rr := postGrant(t, tm, zap.NewNop(), nil, TokenConfig{}, form)
			if body := oauthErrorOf(t, rr); rr.Code != http.StatusBadRequest || body.Error != "invalid_grant" || body.ErrorCode != codeClientIDUnknown {
				t.Errorf("%s: got %d %+v, want 400 invalid_grant / %s", form.Get("grant_type"), rr.Code, body, codeClientIDUnknown)
			}
		}
	})
}

// /token binds a CIMD grant to the URL by string comparison, and refuses
// the URL outright when CIMD is disabled.
func TestToken_CIMDClientBinding(t *testing.T) {
	const clientID = "https://meta.example/client.json"
	tm := newTestTokenManager(t)
	enabled := TokenConfig{CIMDEnabled: true}

	t.Run("disabled", func(t *testing.T) {
		before := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("client_id_invalid"))
		rr := postGrant(t, tm, zap.NewNop(), nil, TokenConfig{}, cimdCodeForm(t, tm, clientID, cimdAppRedirect))
		if body := oauthErrorOf(t, rr); rr.Code != http.StatusBadRequest || body.Error != "invalid_grant" || body.ErrorCode != codeClientIDUnknown {
			t.Errorf("got %d %+v, want 400 invalid_grant / %s", rr.Code, body, codeClientIDUnknown)
		}
		if got := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("client_id_invalid")) - before; got != 1 {
			t.Errorf("access_denied{client_id_invalid} delta = %v, want 1", got)
		}
	})
	t.Run("other URL", func(t *testing.T) {
		form := cimdCodeForm(t, tm, clientID, cimdAppRedirect)
		form.Set("client_id", "https://meta.example/other.json")
		rr := postGrant(t, tm, zap.NewNop(), nil, enabled, form)
		if body := oauthErrorOf(t, rr); rr.Code != http.StatusBadRequest || body.ErrorDescription != "client_id mismatch" {
			t.Errorf("got %d %+v, want 400 client_id mismatch", rr.Code, body)
		}
	})
	// MAP-002-AC9: the DCR path is untouched by the CIMD wiring.
	t.Run("sealed client_id still opens", func(t *testing.T) {
		encClientID, internalID := registerClient(t, tm, []string{cimdAppRedirect})
		form := cimdCodeForm(t, tm, internalID, cimdAppRedirect)
		form.Set("client_id", encClientID)
		rr := postGrant(t, tm, zap.NewNop(), nil, enabled, form)
		if rr.Code != http.StatusOK {
			t.Fatalf("DCR code grant with CIMD enabled: want 200, got %d: %s", rr.Code, rr.Body.String())
		}
		if _, sr := openRefresh(t, tm, rr); sr.RedirectURI != "" || sr.RedirectURIIndex != 1 {
			t.Errorf("DCR refresh = uri %q index %d, want the index only", sr.RedirectURI, sr.RedirectURIIndex)
		}
	})
}

// In forwarding mode a CIMD refresh token carries the longest host the
// proxy accepts (only the host is bounded; the document's 5 KiB cap
// bounds the rest of the client_id), the longest redirect URI, and the
// IdP refresh token: it either seals under the cap or fails closed
// through the existing path.
func TestToken_CIMDForwardingSealCap(t *testing.T) {
	label := strings.Repeat("a", 63)
	clientID := "https://" + strings.Join([]string{label, label, label, strings.Repeat("a", 61)}, ".") + "/client.json"
	long := "https://x.example/" + strings.Repeat("p", 512-len("https://x.example/"))
	for _, tc := range []struct {
		name  string
		idpRT string
		want  int
	}{
		{"seals", fwdIdPRTNext, http.StatusOK},
		{"fails closed", strings.Repeat("r", 70<<10), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tm := newTestTokenManager(t)
			for _, purpose := range []string{token.PurposeCode, token.PurposeAccess, token.PurposeRefresh} {
				tm.SetMaxSealedLen(purpose, token.ForwardingMaxSealedLen)
			}
			idp := newFakeIdP(t)
			idp.succeed(fwdIdPAT, tc.idpRT, 3600)
			cfg := TokenConfig{ForwardIdPToken: true, IdPRefresher: idp.refresher(), VerifyIDToken: fakeVerifyIDToken, CIMDEnabled: true}
			code, err := tm.SealJSON(sealedCode{
				TokenID: uuid.New().String(), FamilyID: uuid.New().String(), ClientID: clientID,
				RedirectURI: long, CodeChallenge: pkceChallenge(fwdVerifier), Subject: "user", Email: "u@example.com",
				Typ: token.PurposeCode, Audience: testBaseURL, ExpiresAt: time.Now().Add(time.Minute), IdPRefreshToken: fwdIdPRT,
			}, token.PurposeCode)
			if err != nil {
				t.Fatal(err)
			}
			core, logs := observer.New(zap.ErrorLevel)
			rr := postGrant(t, tm, zap.New(core), replay.NewMemoryStore(), cfg, url.Values{
				"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {long},
				"client_id": {clientID}, "code_verifier": {fwdVerifier},
			})
			if rr.Code != tc.want {
				t.Fatalf("want %d, got %d: %s", tc.want, rr.Code, rr.Body.String())
			}
			if tc.want != http.StatusOK {
				if body := oauthErrorOf(t, rr); body.Error != "invalid_grant" || body.ErrorCode != codeTokenIssueFailed {
					t.Errorf("got %+v, want invalid_grant / %s", body, codeTokenIssueFailed)
				}
				if logs.FilterMessage("refresh_token_seal_failed").Len() != 1 {
					t.Errorf("want one refresh_token_seal_failed log, got %v", logs.All())
				}
				return
			}
			rt, sr := openRefresh(t, tm, rr)
			if sr.RedirectURI != long || sr.ClientID != clientID || sr.IdPRefreshToken != tc.idpRT {
				t.Errorf("refresh = uri %d bytes client %d bytes idp_rt %q", len(sr.RedirectURI), len(sr.ClientID), sr.IdPRefreshToken)
			}
			if !tm.FitsOpenCap(rt, token.PurposeRefresh) {
				t.Errorf("issued refresh token (%d bytes) exceeds its own open() cap", len(rt))
			}
		})
	}
}

// MAP-002-AC2: the consent page names the metadata host of a CIMD
// client, and warns when the requested redirect_uri is loopback (DCR
// clients get the same warning, no host).
func TestAuthorize_ConsentTrustCues(t *testing.T) {
	const (
		loopbackRegistered = "http://127.0.0.1/cb"
		loopbackRequested  = "http://127.0.0.1:5000/cb"
		notice             = "This client runs on this computer."
	)
	tm := newTestTokenManager(t)
	cases := []struct {
		name         string
		cimd         bool
		redirectURIs []string
		redirectURI  string
		wantNotice   bool
	}{
		{"cimd loopback-only", true, []string{loopbackRegistered}, loopbackRequested, true},
		{"cimd https", true, []string{cimdAppRedirect}, cimdAppRedirect, false},
		{"cimd mixed, loopback requested", true, []string{loopbackRegistered, cimdAppRedirect}, loopbackRequested, true},
		{"cimd mixed, https requested", true, []string{loopbackRegistered, cimdAppRedirect}, cimdAppRedirect, false},
		{"dcr mixed, loopback requested", false, []string{cimdAppRedirect, loopbackRegistered}, loopbackRequested, true},
		{"dcr loopback-only", false, []string{loopbackRegistered}, loopbackRequested, true},
		{"dcr https", false, []string{cimdAppRedirect}, cimdAppRedirect, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := AuthorizeConfig{PKCERequired: true, RenderConsentPage: true}
			var clientID, wantHost string
			if tc.cimd {
				uris, _ := json.Marshal(tc.redirectURIs)
				srv, id, _ := cimdDocServer(t, func(id string) string {
					return `{"client_id":` + jsonStr(id) + `,"client_name":` + jsonStr(cimdAppName) + `,"redirect_uris":` + string(uris) + `}`
				})
				cfg.CIMD = newTestCIMDResolver(t, srv, "")
				clientID = id
				wantHost = "<code>" + strings.TrimSuffix(strings.TrimPrefix(id, "https://"), "/client.json") + "</code>"
			} else {
				clientID, _ = registerClientNamed(t, tm, tc.redirectURIs, cimdAppName)
			}
			rr := authorizeCIMD(t, tm, zap.NewNop(), clientID, tc.redirectURI, cfg, browserAccept)
			if rr.Code != http.StatusOK {
				t.Fatalf("want 200 consent page, got %d: %s", rr.Code, rr.Body.String())
			}
			body := rr.Body.String()
			if !strings.Contains(body, "<strong><bdi>"+cimdAppName+"</bdi></strong>") {
				t.Errorf("client_name missing:\n%s", body)
			}
			if tc.cimd && !strings.Contains(body, "</strong> ("+wantHost+") is requesting") {
				t.Errorf("client host %s missing after the name:\n%s", wantHost, body)
			}
			if !tc.cimd && strings.Contains(body, "<code>") {
				t.Errorf("DCR client rendered a host:\n%s", body)
			}
			if got := strings.Contains(body, notice); got != tc.wantNotice {
				t.Errorf("loopback notice present = %v, want %v:\n%s", got, tc.wantNotice, body)
			}
			// The cues travel in the sealed token so a replay re-render shows the same page.
			var consent sealedConsent
			if err := tm.OpenJSON(extractConsentToken(t, body), &consent, token.PurposeConsent); err != nil {
				t.Fatal(err)
			}
			if consent.LoopbackRedirect != tc.wantNotice || (consent.ClientHost != "") != tc.cimd {
				t.Errorf("sealed consent lb=%v ch=%q", consent.LoopbackRedirect, consent.ClientHost)
			}
		})
	}
}

// MAP-002-AC7: CIMD_ALLOWED_HOSTS is re-checked on both /token grants,
// so narrowing it ends the sessions of clients published outside it.
func TestToken_CIMDHostRecheck(t *testing.T) {
	const clientID = "https://meta.example/client.json"
	tm := newTestTokenManager(t)
	store := replay.NewMemoryStore()
	t.Cleanup(func() { _ = store.Close() })
	hosts := func(raw string) config.CIMDHostAllowlist {
		a, err := config.ParseCIMDHostAllowlist(raw)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	open := TokenConfig{CIMDEnabled: true}
	admits := TokenConfig{CIMDEnabled: true, CIMDAllowedHosts: hosts("Meta.Example")}
	narrowed := TokenConfig{CIMDEnabled: true, CIMDAllowedHosts: hosts("*.meta.example")}
	assertRefused := func(t *testing.T, rr *httptest.ResponseRecorder, before float64) {
		t.Helper()
		if body := oauthErrorOf(t, rr); rr.Code != http.StatusBadRequest || body.Error != "invalid_client" || body.ErrorCode != codeClientMetadataHostNotAllowed {
			t.Fatalf("got %d %+v, want 400 invalid_client / %s", rr.Code, body, codeClientMetadataHostNotAllowed)
		}
		if got := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("cimd_host_not_allowed")) - before; got != 1 {
			t.Errorf("access_denied{cimd_host_not_allowed} delta = %v, want 1", got)
		}
	}

	before := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("cimd_host_not_allowed"))
	assertRefused(t, postGrant(t, tm, zap.NewNop(), store, narrowed, cimdCodeForm(t, tm, clientID, cimdAppRedirect)), before)

	rr := postGrant(t, tm, zap.NewNop(), store, open, cimdCodeForm(t, tm, clientID, cimdAppRedirect))
	if rr.Code != http.StatusOK {
		t.Fatalf("code grant: want 200, got %d: %s", rr.Code, rr.Body.String())
	}
	rt, _ := openRefresh(t, tm, rr)

	before = testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("cimd_host_not_allowed"))
	assertRefused(t, postGrant(t, tm, zap.NewNop(), store, narrowed, refreshForm(clientID, rt)), before)

	rr = postGrant(t, tm, zap.NewNop(), store, admits, refreshForm(clientID, rt))
	if rr.Code != http.StatusOK {
		t.Fatalf("refresh under the admitting list: want 200, got %d: %s", rr.Code, rr.Body.String())
	}
}

// The notice follows the requested redirect_uri; only a CIMD id yields a host.
func TestConsentCueHelpers(t *testing.T) {
	for raw, want := range map[string]bool{
		"":                         false,
		"http://127.0.0.1/cb":      true,
		"http://localhost:8080/cb": true,
		"http://[::1]/cb":          true,
		cimdAppRedirect:            false,
		"://bad":                   false,
	} {
		if got := loopbackRedirect(raw); got != want {
			t.Errorf("loopbackRedirect(%q) = %v, want %v", raw, got, want)
		}
	}
	for id, want := range map[string]string{
		"https://meta.example:8443/c.json": "meta.example:8443",
		"https://%zz/c.json":               "",
		"sealed-dcr-id":                    "",
	} {
		if got := cimdClientHost(id); got != want {
			t.Errorf("cimdClientHost(%q) = %q, want %q", id, got, want)
		}
	}
}
