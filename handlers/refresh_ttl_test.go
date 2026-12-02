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

	"github.com/babs/mcp-auth-proxy/replay"
	"github.com/babs/mcp-auth-proxy/token"
	"go.uber.org/zap"
)

// familyTTLStore records the family-marker TTL each revocation site passes.
type familyTTLStore struct {
	*replay.MemoryStore
	markTTLs, familyTTLs []time.Duration
}

func (s *familyTTLStore) Mark(ctx context.Context, key string, ttl time.Duration) error {
	s.markTTLs = append(s.markTTLs, ttl)
	return s.MemoryStore.Mark(ctx, key, ttl)
}

func (s *familyTTLStore) ClaimOrCheckFamily(ctx context.Context, familyKey, claimKey string, claimTTL, familyTTL, grace time.Duration) (bool, bool, bool, error) {
	s.familyTTLs = append(s.familyTTLs, familyTTL)
	return s.MemoryStore.ClaimOrCheckFamily(ctx, familyKey, claimKey, claimTTL, familyTTL, grace)
}

// RTL-004-AC1, RTL-004-AC2: the real handler seals the configured
// lifetime at code redemption and at rotation; zero means 168h.
// RTL-004-AC4: both family-marker sites pass 2160h whatever the TTL.
func TestToken_RefreshTokenTTL(t *testing.T) {
	for _, tc := range []struct {
		name string
		ttl  time.Duration
		want time.Duration
	}{
		{"zero defaults to 168h", 0, 168 * time.Hour},
		{"168h", 168 * time.Hour, 168 * time.Hour},
		{"1440h", 1440 * time.Hour, 1440 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tm := newTestTokenManager(t)
			store := &familyTTLStore{MemoryStore: replay.NewMemoryStore()}
			t.Cleanup(func() { _ = store.Close() })
			h := Token(tm, zap.NewNop(), testBaseURL, time.Time{}, store, TokenConfig{RefreshTokenTTL: tc.ttl})

			redirectURI := "https://app.example.com/callback"
			encClientID, internalID := registerClient(t, tm, []string{redirectURI})
			verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
			code := sealCode(t, tm, internalID, redirectURI, pkceChallenge(verifier), "user-sub", "user@example.com")

			post := func(form url.Values) string {
				t.Helper()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()
				h(rr, req)
				var resp struct {
					RefreshToken string `json:"refresh_token"`
				}
				_ = json.NewDecoder(rr.Body).Decode(&resp)
				return resp.RefreshToken
			}
			lifetime := func(raw string) time.Duration {
				t.Helper()
				var sr sealedRefresh
				if err := tm.OpenJSON(raw, &sr, token.PurposeRefresh); err != nil {
					t.Fatalf("open refresh: %v", err)
				}
				return sr.ExpiresAt.Sub(sr.IssuedAt)
			}
			codeForm := url.Values{
				"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
				"client_id": {encClientID}, "code_verifier": {verifier},
			}

			first := post(codeForm)
			if got := lifetime(first); got != tc.want {
				t.Errorf("code redemption: refresh lifetime = %s, want %s", got, tc.want)
			}
			rotated := post(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first}, "client_id": {encClientID}})
			if got := lifetime(rotated); got != tc.want {
				t.Errorf("rotation: refresh lifetime = %s, want %s", got, tc.want)
			}
			if post(codeForm) != "" {
				t.Fatal("code replay issued a refresh token")
			}

			const marker = 2160 * time.Hour
			if len(store.familyTTLs) != 1 || store.familyTTLs[0] != marker {
				t.Errorf("ClaimOrCheckFamily family TTLs = %v, want [%s]", store.familyTTLs, marker)
			}
			if len(store.markTTLs) != 1 || store.markTTLs[0] != marker {
				t.Errorf("code-replay Mark TTLs = %v, want [%s]", store.markTTLs, marker)
			}
		})
	}
}
