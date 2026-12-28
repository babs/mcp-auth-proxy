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

	"github.com/babs/mcp-auth-proxy/v2/replay"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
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

// familyAgeFixture drives the real refresh grant with hand-sealed refresh
// tokens whose stamps the test chooses.
type familyAgeFixture struct {
	tm                    *token.Manager
	store                 *familyTTLStore
	encClientID, clientID string
}

func newFamilyAgeFixture(t *testing.T) *familyAgeFixture {
	t.Helper()
	tm := newTestTokenManager(t)
	store := &familyTTLStore{MemoryStore: replay.NewMemoryStore()}
	t.Cleanup(func() { _ = store.Close() })
	enc, id := registerClient(t, tm, []string{"https://app.example.com/callback"})
	return &familyAgeFixture{tm: tm, store: store, encClientID: enc, clientID: id}
}

func (f *familyAgeFixture) seal(t *testing.T, issuedAt, familyIssuedAt, expiresAt time.Time) (string, sealedRefresh) {
	t.Helper()
	sr := sealedRefresh{
		TokenID: uuid.New().String(), FamilyID: uuid.New().String(),
		Subject: "user-sub", Email: "user@example.com", ClientID: f.clientID,
		Typ: token.PurposeRefresh, Audience: testBaseURL,
		IssuedAt: issuedAt, FamilyIssuedAt: familyIssuedAt, ExpiresAt: expiresAt,
	}
	tok, err := f.tm.SealJSON(sr, token.PurposeRefresh)
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}
	return tok, sr
}

func (f *familyAgeFixture) post(t *testing.T, logger *zap.Logger, revokeBefore time.Time, maxAge time.Duration, rt string) *httptest.ResponseRecorder {
	t.Helper()
	h := Token(f.tm, logger, testBaseURL, revokeBefore, f.store, TokenConfig{RefreshFamilyMaxAge: maxAge})
	return postRefreshGrant(t, h, f.encClientID, rt)
}

const familyAgeDesc = "refresh token family exceeded its maximum age"

// RTL-004-AC9: a still-valid refresh from a lineage older than the cap is
// refused with its own code and Info event, judged on FamilyIssuedAt, or
// on IssuedAt when FamilyIssuedAt is zero. RTL-004-AC11: the refusal makes
// no ClaimOrCheckFamily call.
func TestToken_RefreshFamilyMaxAge_Refused(t *testing.T) {
	const maxAge = 4320 * time.Hour
	now := time.Now()
	for _, tc := range []struct {
		name                     string
		issuedAt, familyIssuedAt time.Time
		wantStamp                time.Time
	}{
		{"family_issued_at_too_old", now.Add(-time.Hour), now.Add(-maxAge - time.Hour), now.Add(-maxAge - time.Hour)},
		{"zero_family_issued_at_judged_on_issued_at", now.Add(-maxAge - time.Hour), time.Time{}, now.Add(-maxAge - time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFamilyAgeFixture(t)
			rt, sr := f.seal(t, tc.issuedAt, tc.familyIssuedAt, now.Add(24*time.Hour))
			core, logs := observer.New(zap.InfoLevel)

			rr := f.post(t, zap.New(core), time.Time{}, maxAge, rt)
			body := oauthErrorOf(t, rr)
			if rr.Code != http.StatusBadRequest || body.Error != "invalid_grant" ||
				body.ErrorDescription != familyAgeDesc || body.ErrorCode != codeRefreshFamilyMaxAge {
				t.Fatalf("got %d %+v, want 400 invalid_grant %q / %s", rr.Code, body, familyAgeDesc, codeRefreshFamilyMaxAge)
			}
			ev := logs.FilterMessage("refresh_token_family_max_age").All()
			if len(ev) != 1 || ev[0].Level != zap.InfoLevel {
				t.Fatalf("refresh_token_family_max_age events = %+v, want one at Info", ev)
			}
			fields := ev[0].ContextMap()
			stamp, _ := fields["family_issued_at"].(time.Time)
			if fields["subject"] != sr.Subject || fields["family_id"] != sr.FamilyID ||
				!stamp.Equal(tc.wantStamp) || fields["max_age"] != "4320h0m0s" {
				t.Errorf("event fields = %v, want subject %q family_id %q family_issued_at %s max_age 4320h0m0s",
					fields, sr.Subject, sr.FamilyID, tc.wantStamp)
			}
			if len(f.store.familyTTLs) != 0 {
				t.Errorf("ClaimOrCheckFamily called %d times on a refused lineage, want 0", len(f.store.familyTTLs))
			}
		})
	}
}

// RTL-004-AC8: a zero cap (REFRESH_FAMILY_MAX_AGE unset, empty, 0 or 0s)
// never refuses for age. RTL-004-AC9: a younger lineage rotates and keeps
// its original FamilyIssuedAt (IssuedAt when FamilyIssuedAt is zero).
func TestToken_RefreshFamilyMaxAge_Rotates(t *testing.T) {
	now := time.Now()
	young := now.Add(-time.Hour)
	for _, tc := range []struct {
		name                       string
		maxAge                     time.Duration
		familyIssuedAt, wantFamily time.Time
	}{
		{"disabled_ten_year_lineage", 0, now.Add(-10 * 365 * 24 * time.Hour), now.Add(-10 * 365 * 24 * time.Hour)},
		{"younger_than_cap", 4320 * time.Hour, now.Add(-4319 * time.Hour), now.Add(-4319 * time.Hour)},
		{"zero_family_issued_at_young_issued_at", 4320 * time.Hour, time.Time{}, young},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFamilyAgeFixture(t)
			rt, _ := f.seal(t, young, tc.familyIssuedAt, now.Add(24*time.Hour))
			rr := f.post(t, zap.NewNop(), time.Time{}, tc.maxAge, rt)
			if rr.Code != http.StatusOK {
				t.Fatalf("got %d %s, want 200", rr.Code, rr.Body.String())
			}
			var resp struct {
				RefreshToken string `json:"refresh_token"`
			}
			if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			var rotated sealedRefresh
			if err := f.tm.OpenJSON(resp.RefreshToken, &rotated, token.PurposeRefresh); err != nil {
				t.Fatalf("open rotated refresh: %v", err)
			}
			if !rotated.FamilyIssuedAt.Equal(tc.wantFamily) {
				t.Errorf("rotated FamilyIssuedAt = %s, want %s", rotated.FamilyIssuedAt, tc.wantFamily)
			}
		})
	}
}

// RTL-004-AC11: the family-age check runs after the REVOKE_BEFORE cutoff
// and the expiry check, and before client validation.
func TestToken_RefreshFamilyMaxAge_Order(t *testing.T) {
	const maxAge = 4320 * time.Hour
	now := time.Now()
	tooOld := now.Add(-maxAge - time.Hour)
	t.Run("cutoff_wins", func(t *testing.T) {
		f := newFamilyAgeFixture(t)
		rt, _ := f.seal(t, now.Add(-time.Hour), tooOld, now.Add(24*time.Hour))
		rr := f.post(t, zap.NewNop(), now.Add(-time.Minute), maxAge, rt)
		if body := oauthErrorOf(t, rr); body.ErrorCode != codeRefreshRevokedCutoff {
			t.Errorf("got %+v, want %s", body, codeRefreshRevokedCutoff)
		}
	})
	// RTL-004-AC11: family age is judged before the client_id mismatch.
	t.Run("family_age_before_client", func(t *testing.T) {
		f := newFamilyAgeFixture(t)
		rt, _ := f.seal(t, now.Add(-time.Hour), tooOld, now.Add(24*time.Hour))
		f.encClientID, _ = registerClient(t, f.tm, []string{"https://other.example.com/callback"})
		rr := f.post(t, zap.NewNop(), time.Time{}, maxAge, rt)
		if body := oauthErrorOf(t, rr); body.ErrorCode != codeRefreshFamilyMaxAge {
			t.Errorf("got %+v, want %s", body, codeRefreshFamilyMaxAge)
		}
	})
	// RTL-004-AC11: family age is judged before the client's registration expiry.
	t.Run("family_age_before_client_expiry", func(t *testing.T) {
		f := newFamilyAgeFixture(t)
		rt, _ := f.seal(t, now.Add(-time.Hour), tooOld, now.Add(24*time.Hour))
		enc, err := f.tm.SealJSON(sealedClient{
			ID: f.clientID, RedirectURIs: []string{"https://app.example.com/callback"},
			Typ: token.PurposeClient, Audience: testBaseURL, ExpiresAt: now.Add(-time.Minute),
		}, token.PurposeClient)
		if err != nil {
			t.Fatalf("SealJSON: %v", err)
		}
		f.encClientID = enc
		rr := f.post(t, zap.NewNop(), time.Time{}, maxAge, rt)
		if body := oauthErrorOf(t, rr); body.ErrorCode != codeRefreshFamilyMaxAge {
			t.Errorf("got %+v, want %s", body, codeRefreshFamilyMaxAge)
		}
	})
	t.Run("expiry_wins", func(t *testing.T) {
		f := newFamilyAgeFixture(t)
		rt, _ := f.seal(t, now.Add(-25*time.Hour), tooOld, now.Add(-time.Minute))
		rr := f.post(t, zap.NewNop(), time.Time{}, maxAge, rt)
		if body := oauthErrorOf(t, rr); body.ErrorDescription != "refresh token expired" || body.ErrorCode != "" {
			t.Errorf("got %+v, want \"refresh token expired\" with no error_code", body)
		}
	})
}
