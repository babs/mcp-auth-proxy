package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/oauth2"
)

func TestAuthorizationCode_RevokeBeforeCutoff(t *testing.T) {
	tm := newTestTokenManager(t)
	encClientID, clientID := registerClientNamed(t, tm, []string{"https://app.example.com/callback"}, "App")
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := ComputePKCEChallenge(verifier)
	cutoff := time.Now()

	sealCode := func(issuedAt, expiresAt time.Time) string {
		t.Helper()
		tok, err := tm.SealJSON(sealedCode{
			TokenID:       uuid.NewString(),
			FamilyID:      uuid.NewString(),
			ClientID:      clientID,
			RedirectURI:   "https://app.example.com/callback",
			CodeChallenge: challenge,
			Subject:       "u1",
			Email:         "u1@example.com",
			Typ:           token.PurposeCode,
			Audience:      testBaseURL,
			IssuedAt:      issuedAt,
			ExpiresAt:     expiresAt,
		}, token.PurposeCode)
		if err != nil {
			t.Fatalf("SealJSON: %v", err)
		}
		return tok
	}

	postCode := func(codeStr string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {codeStr},
			"redirect_uri":  {"https://app.example.com/callback"},
			"client_id":     {encClientID},
			"code_verifier": {verifier},
		}
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		Token(tm, zap.NewNop(), testBaseURL, cutoff, nil, TokenConfig{})(rr, req)
		return rr
	}

	t.Run("explicit_issued_at_before_cutoff_rejected", func(t *testing.T) {
		rr := postCode(sealCode(cutoff.Add(-5*time.Second), cutoff.Add(55*time.Second)))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("legacy_zero_issued_at_before_cutoff_rejected", func(t *testing.T) {
		// ExpiresAt - codeTTL = cutoff - 5s -> revoked.
		rr := postCode(sealCode(time.Time{}, cutoff.Add(codeTTL-5*time.Second)))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("legacy_zero_issued_at_after_cutoff_accepted", func(t *testing.T) {
		// ExpiresAt - codeTTL = cutoff + 5s -> accepted.
		rr := postCode(sealCode(time.Time{}, cutoff.Add(codeTTL+5*time.Second)))
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("issued_after_cutoff_accepted", func(t *testing.T) {
		rr := postCode(sealCode(cutoff.Add(time.Second), cutoff.Add(codeTTL+time.Second)))
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
		}
	})
}

func TestClientNameForbidden_ControlChars(t *testing.T) {
	for _, bad := range []string{
		"a\x01b",
		"a\x1b[31mb",
		"a\x1fb",
		"a\x7fb",
		"a\u0085b",
		"a\u009b31mb",
		"a,b",
		"a\u202eb",
	} {
		if !clientNameForbidden(bad) {
			t.Errorf("clientNameForbidden(%q) = false, want true", bad)
		}
	}
	for _, good := range []string{
		"Friendly MCP Client",
		"Café App (v2)",
		"",
	} {
		if clientNameForbidden(good) {
			t.Errorf("clientNameForbidden(%q) = true, want false", good)
		}
	}
}

func TestCallback_VerifyContextHasDeadline(t *testing.T) {
	tm := newTestTokenManager(t)
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "idp-at",
			"token_type":   "Bearer",
			"id_token":     "fake-id-token",
		})
	}))
	defer tokenSrv.Close()

	session := sealedSession{
		BrowserNonce:  hashConsentNonce(testConsentNonce),
		ClientID:      uuid.NewString(),
		RedirectURI:   "https://app.example.com/cb",
		CodeChallenge: ComputePKCEChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
		OriginalState: "st",
		Nonce:         "n1",
		PKCEVerifier:  "v1",
		SessionID:     uuid.NewString(),
		Typ:           token.PurposeSession,
		Audience:      testBaseURL,
		ExpiresAt:     time.Now().Add(time.Minute),
	}
	stateStr, err := tm.SealJSON(session, token.PurposeSession)
	if err != nil {
		t.Fatal(err)
	}

	var gotDeadline bool
	verify := func(ctx context.Context, _ string) (*oidc.IDToken, error) {
		_, gotDeadline = ctx.Deadline()
		return nil, context.DeadlineExceeded
	}
	o2 := &oauth2.Config{
		ClientID:     "c",
		ClientSecret: "s",
		Endpoint:     oauth2.Endpoint{TokenURL: tokenSrv.URL},
	}

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/callback?code=abc&state="+url.QueryEscape(stateStr), nil)
	attachTestFlowCookie(req)
	rr := httptest.NewRecorder()
	CallbackWithVerifyFunc(tm, zap.NewNop(), testBaseURL, o2, verify, CallbackConfig{})(rr, req)

	if !gotDeadline {
		t.Fatal("verify() was called with a context lacking a deadline")
	}
	if rr.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rr.Code)
	}
}
