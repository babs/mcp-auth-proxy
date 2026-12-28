package handlers

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/replay"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

func TestToken_RedirectURIOptionalWithClientPKCE(t *testing.T) {
	const redirectURI = "https://app.example.com/cb"
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	tm := newTestTokenManager(t)
	encClientID, clientUUID := registerClient(t, tm, []string{redirectURI})

	for _, tc := range []struct {
		name        string
		challenge   string
		serverPKCE  bool
		verifier    string
		redirectURI string
		wantStatus  int
		wantError   string
	}{
		{"client_pkce_absent", ComputePKCEChallenge(verifier), false, verifier, "", http.StatusOK, ""},
		{"client_pkce_match", ComputePKCEChallenge(verifier), false, verifier, redirectURI, http.StatusOK, ""},
		{"client_pkce_mismatch", ComputePKCEChallenge(verifier), false, verifier, redirectURI + "x", http.StatusBadRequest, "invalid_grant"},
		{"client_pkce_absent_wrong_verifier", ComputePKCEChallenge(verifier), false, verifier + "x", "", http.StatusBadRequest, "invalid_grant"},
		{"server_pkce_absent", ComputePKCEChallenge(verifier), true, "", "", http.StatusBadRequest, "invalid_request"},
		{"no_pkce_absent", "", false, "", "", http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := sealedCode{
				TokenID: uuid.NewString(), FamilyID: uuid.NewString(), ClientID: clientUUID,
				RedirectURI: redirectURI, CodeChallenge: tc.challenge, ServerPKCE: tc.serverPKCE,
				Subject: "user-sub", Typ: token.PurposeCode, Audience: testBaseURL,
				IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute),
			}
			if tc.serverPKCE {
				sc.SvrVerifier = verifier
			}
			code, err := tm.SealJSON(sc, token.PurposeCode)
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {encClientID}}
			if tc.redirectURI != "" {
				form.Set("redirect_uri", tc.redirectURI)
			}
			if tc.verifier != "" {
				form.Set("code_verifier", tc.verifier)
			}
			store := replay.NewMemoryStore()
			defer store.Close()
			rr := postGrant(t, tm, zap.NewNop(), store, TokenConfig{}, form)
			if rr.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rr.Code, tc.wantStatus, rr.Body.String())
			}
			if tc.wantError != "" && oauthErrorOf(t, rr).Error != tc.wantError {
				t.Errorf("want error %s", tc.wantError)
			}
		})
	}
}
