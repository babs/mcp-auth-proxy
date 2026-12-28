package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/metrics"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"
)

var (
	testSecret  = []byte("test-secret-that-is-at-least-32-bytes!!")
	testBaseURL = "https://mcp-proxy.example.com"
)

func setupAuth(t *testing.T) (*Auth, *token.Manager) {
	t.Helper()
	tm, err := token.NewManager(testSecret)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	auth := NewAuth(tm, zap.NewNop(), testBaseURL, "/mcp", time.Time{})
	return auth, tm
}

func issueToken(t *testing.T, tm *token.Manager, sub, email string, ttl time.Duration) string {
	t.Helper()
	raw, _, err := tm.Issue(testBaseURL, sub, email, "test-client", nil, ttl, "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return raw
}

func TestValidate_ValidToken(t *testing.T) {
	auth, tm := setupAuth(t)
	raw := issueToken(t, tm, "user-123", "user@example.com", 5*time.Minute)

	var capturedSub, capturedEmail string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedSub, _ = r.Context().Value(ContextSubject).(string)
		capturedEmail, _ = r.Context().Value(ContextEmail).(string)
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rr := httptest.NewRecorder()

	auth.Validate(next).ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if capturedSub != "user-123" {
		t.Fatalf("expected sub=user-123, got %q", capturedSub)
	}
	if capturedEmail != "user@example.com" {
		t.Fatalf("expected email=user@example.com, got %q", capturedEmail)
	}
}

func TestValidate_MissingHeader(t *testing.T) {
	auth, _ := setupAuth(t)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	rr := httptest.NewRecorder()

	auth.Validate(next).ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	// RFC 6750 §3.1: missing credential → invalid_request (not invalid_token,
	// which is reserved for a presented token that failed validation).
	if body["error"] != "invalid_request" {
		t.Errorf("expected error=invalid_request, got %q", body["error"])
	}
}

// TestValidate_BlankBearerCredential pins the empty-after-Bearer
// disambiguation: `Authorization: Bearer    ` (whitespace-only
// credential) is malformed, not a failed token. RFC 6750 §3.1
// reserves `invalid_token` for "presented but failed validation"; the
// blank case belongs in `invalid_request` so a client log observer
// can tell "I forgot the token" from "my token expired".
func TestValidate_BlankBearerCredential(t *testing.T) {
	auth, _ := setupAuth(t)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	})

	cases := []struct {
		name   string
		header string
	}{
		{"trailing_spaces", "Bearer    "},
		{"trailing_tab", "Bearer\t\t"},
		{"trailing_mixed", "Bearer  \t  "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
			req.Header.Set("Authorization", tc.header)
			rr := httptest.NewRecorder()
			auth.Validate(next).ServeHTTP(rr, req)

			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rr.Code)
			}
			var body map[string]string
			if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if body["error"] != "invalid_request" {
				t.Errorf("error = %q, want invalid_request (blank credential is malformed, not a failed token)", body["error"])
			}
		})
	}
}

func TestValidate_WWWAuthenticateHeader(t *testing.T) {
	auth, _ := setupAuth(t)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	rr := httptest.NewRecorder()

	auth.Validate(next).ServeHTTP(rr, req)

	wwwAuth := rr.Header().Get("WWW-Authenticate")
	if wwwAuth == "" {
		t.Fatal("expected WWW-Authenticate header on 401 response")
	}

	// RFC 6750 §3: challenge carries error + error_description + resource_metadata.
	// resource_metadata MUST be the path-scoped PRM URL (RFC 9728 §3.3) so a
	// strict client fetches a document whose `resource` matches the URL it
	// called — setupAuth() mounts the proxy at "/mcp", so the metadata URL
	// includes that suffix.
	expected := `Bearer error="invalid_request", error_description="bearer credential is missing or malformed", resource_metadata="` + testBaseURL + `/.well-known/oauth-protected-resource/mcp"`
	if wwwAuth != expected {
		t.Errorf("WWW-Authenticate header mismatch\ngot:  %q\nwant: %q", wwwAuth, expected)
	}
}

// TestValidate_PathScopedResourceMetadata pins R1-H1: when the
// middleware is constructed with a non-empty mount path, the bearer
// challenge points at the path-scoped PRM. RFC 9728 §3.3 requires a
// strict client that fetches the document to find a matching
// `resource` value; pointing at the root PRM (resource=baseURL/)
// would be discarded.
func TestValidate_PathScopedResourceMetadata(t *testing.T) {
	tm, err := token.NewManager(testSecret)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	cases := []struct {
		name     string
		mount    string
		wantPath string
	}{
		{"mcp", "/mcp", "/mcp"},
		{"nested_path", "/api/v1/mcp", "/api/v1/mcp"},
		{"empty_mount_falls_back_to_root", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth := NewAuth(tm, zap.NewNop(), testBaseURL, tc.mount, time.Time{})
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			rr := httptest.NewRecorder()
			auth.Validate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				t.Fatal("next must not be called")
			})).ServeHTTP(rr, req)
			wa := rr.Header().Get("WWW-Authenticate")
			wantSubstr := `resource_metadata="` + testBaseURL + `/.well-known/oauth-protected-resource` + tc.wantPath + `"`
			if !strings.Contains(wa, wantSubstr) {
				t.Errorf("WWW-Authenticate missing path-scoped PRM\ngot:  %q\nwant substring: %q", wa, wantSubstr)
			}
		})
	}
}

func TestValidate_InvalidToken(t *testing.T) {
	auth, _ := setupAuth(t)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer totally-garbage-token")
	rr := httptest.NewRecorder()

	auth.Validate(next).ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["error"] != "invalid_token" {
		t.Errorf("expected error=invalid_token, got %q", body["error"])
	}
}

func TestValidate_ExpiredToken(t *testing.T) {
	auth, tm := setupAuth(t)

	// Issue with a negative TTL so the token is already expired.
	raw := issueToken(t, tm, "user-789", "expired@example.com", -1*time.Second)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rr := httptest.NewRecorder()

	auth.Validate(next).ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
}

// TestValidate_ReasonBucket_ExpiryVsForged pins the reason-label
// split: expired tokens hit access_denied{reason="token_expired"}
// (benign — clients aging out), forged/malformed tokens hit
// {reason="invalid_token"} (attack signal). Conflating both as
// invalid_token would noise up alerts wired against the latter.
func TestValidate_ReasonBucket_ExpiryVsForged(t *testing.T) {
	auth, tm := setupAuth(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("next must not be called")
	})

	send := func(t *testing.T, bearer string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		rr := httptest.NewRecorder()
		auth.Validate(next).ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rr.Code)
		}
	}

	expiredBefore := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("token_expired"))
	invalidBefore := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("invalid_token"))

	send(t, issueToken(t, tm, "u", "u@x", -1*time.Second)) // expired
	send(t, "totally-garbage-token")                       // forged

	if delta := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("token_expired")) - expiredBefore; delta != 1 {
		t.Errorf("token_expired delta = %v, want 1 (expired token must not bucket as invalid_token)", delta)
	}
	if delta := testutil.ToFloat64(metrics.AccessDenied.WithLabelValues("invalid_token")) - invalidBefore; delta != 1 {
		t.Errorf("invalid_token delta = %v, want 1 (forged token must not bucket as token_expired)", delta)
	}
}

func TestValidate_GroupsInContext(t *testing.T) {
	auth, tm := setupAuth(t)

	groups := []string{"admin", "dev"}
	raw, _, err := tm.Issue(testBaseURL, "user-grp", "grp@example.com", "test-client", groups, 5*time.Minute, "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	var capturedGroups []string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedGroups, _ = r.Context().Value(ContextGroups).([]string)
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rr := httptest.NewRecorder()

	auth.Validate(next).ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if len(capturedGroups) != 2 || capturedGroups[0] != "admin" || capturedGroups[1] != "dev" {
		t.Errorf("expected groups [admin dev], got %v", capturedGroups)
	}
}

func TestValidate_RevokedByIat(t *testing.T) {
	tm, err := token.NewManager(testSecret)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Issue a token now
	raw := issueToken(t, tm, "user-revoked", "revoked@example.com", 5*time.Minute)

	// Set cutoff to 1 second in the future — token was issued before it
	cutoff := time.Now().Add(1 * time.Second)
	auth := NewAuth(tm, zap.NewNop(), testBaseURL, "/mcp", cutoff)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rr := httptest.NewRecorder()

	auth.Validate(next).ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
}

func TestValidate_RejectsWrongAudience(t *testing.T) {
	tm, err := token.NewManager(testSecret)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Token minted for a sibling instance with the same secret but different baseURL.
	raw, _, err := tm.Issue("https://other-proxy.example.com", "user-x", "x@example.com", "test-client", nil, 5*time.Minute, "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	auth := NewAuth(tm, zap.NewNop(), testBaseURL, "/mcp", time.Time{})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called for a token with the wrong audience")
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rr := httptest.NewRecorder()

	auth.Validate(next).ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for cross-audience token, got %d", rr.Code)
	}
}

// TestValidate_RejectsCrossMountResource pins R1-M1: a token whose
// `res` claim names a different mount on the same proxy origin must
// be rejected by the bearer middleware. Models the future
// multi-mount case where two MCP backends share the proxy origin
// (and signing secret) — without the resource check, a token minted
// for /mcp-a would silently authorize against /mcp-b. Tokens with
// no `res` claim (legacy / pre-rolling-deploy) stay accepted.
func TestValidate_RejectsCrossMountResource(t *testing.T) {
	tm, err := token.NewManager(testSecret)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	cases := []struct {
		name         string
		tokenRes     string
		expectAccept bool
	}{
		{"matching_resource_accepted", testBaseURL + "/mcp", true},
		{"empty_resource_accepted_for_legacy", "", true},
		{"sibling_mount_rejected", testBaseURL + "/mcp-other", false},
		{"different_origin_rejected", "https://other.example/mcp", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _, err := tm.Issue(testBaseURL, "user", "u@example.com", "cid", nil, 5*time.Minute, tc.tokenRes)
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			auth := NewAuth(tm, zap.NewNop(), testBaseURL, "/mcp", time.Time{})
			var nextCalled bool
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			})
			req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
			req.Header.Set("Authorization", "Bearer "+raw)
			rr := httptest.NewRecorder()
			auth.Validate(next).ServeHTTP(rr, req)

			if tc.expectAccept {
				if !nextCalled || rr.Code != http.StatusOK {
					t.Errorf("want accept, got status=%d nextCalled=%v", rr.Code, nextCalled)
				}
			} else {
				if nextCalled {
					t.Errorf("want reject, but next was called")
				}
				if rr.Code != http.StatusUnauthorized {
					t.Errorf("want 401, got %d", rr.Code)
				}
			}
		})
	}
}

func TestValidate_NotRevokedAfterCutoff(t *testing.T) {
	tm, err := token.NewManager(testSecret)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Set cutoff to 1 hour ago — token issued now is after the cutoff
	cutoff := time.Now().Add(-1 * time.Hour)
	auth := NewAuth(tm, zap.NewNop(), testBaseURL, "/mcp", cutoff)

	raw := issueToken(t, tm, "user-ok", "ok@example.com", 5*time.Minute)

	var called bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rr := httptest.NewRecorder()

	auth.Validate(next).ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if !called {
		t.Fatal("next handler should have been called")
	}
}
