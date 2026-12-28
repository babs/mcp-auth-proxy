package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babs/mcp-auth-proxy/v2/config"
	"github.com/babs/mcp-auth-proxy/v2/metrics"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// TestRegister_RejectionLogs verifies that every 400/413 rejection path on
// POST /register emits exactly one structured Warn log with the expected
// reason, keeps register_redirect_uri_not_allowlisted unchanged without
// duplicating it, and never leaks secrets or control bytes into log fields.
func TestRegister_RejectionLogs(t *testing.T) {
	const secret = "supersecretvalue"

	mustJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return string(b)
	}

	makeURIs := func(n int) []string {
		out := make([]string, n)
		for i := range n {
			out[i] = fmt.Sprintf("https://app-%d.example.com/cb?k=%s", i, secret)
		}
		return out
	}

	extraWild := mustAllowlist(t, "myapp://*")
	extraExact := mustAllowlist(t, "cursor://anysphere.cursor-deeplink/mcp/cb")
	webAllow := mustWebAllowlist(t, "https://allowed.example.com/cb")

	cases := []struct {
		name       string
		body       string
		regCfg     RegisterConfig
		wantStatus int
		wantError  string
		wantEvent  string
		wantReason string
		check      func(t *testing.T, fields map[string]any)
	}{
		{
			name:       "body too large",
			body:       `{"redirect_uris":["https://app.example.com/cb"],"_pad":"` + strings.Repeat("a", maxBodySize+1024) + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
			wantError:  "invalid_request",
			wantEvent:  "register_rejected",
			wantReason: "body_too_large",
			check: func(t *testing.T, fields map[string]any) {
				if fields["max_bytes"] != int64(maxBodySize) {
					t.Errorf("max_bytes = %v, want %d", fields["max_bytes"], maxBodySize)
				}
			},
		},
		{
			name:       "invalid JSON",
			body:       `{"redirect_uris":["` + secret + `"]`,
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_request",
			wantEvent:  "register_rejected",
			wantReason: "invalid_json",
		},
		{
			name:       "trailing JSON",
			body:       `{"redirect_uris":["https://app.example.com/cb"]} {"extra":"` + secret + `"}`,
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_request",
			wantEvent:  "register_rejected",
			wantReason: "trailing_json",
		},
		{
			name:       "redirect_uris element wrong JSON type",
			body:       `{"redirect_uris":[123]}`,
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uris_invalid_type",
			check: func(t *testing.T, fields map[string]any) {
				if fields["field"] != "redirect_uris.0" {
					t.Errorf("field = %v, want redirect_uris.0", fields["field"])
				}
			},
		},
		{
			name:       "redirect_uris scalar wrong JSON type",
			body:       `{"redirect_uris":"https://app.example.com/cb"}`,
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uris_invalid_type",
			check: func(t *testing.T, fields map[string]any) {
				if fields["field"] != "redirect_uris" {
					t.Errorf("field = %v, want redirect_uris", fields["field"])
				}
			},
		},
		{
			name:       "metadata wrong JSON type",
			body:       `{"redirect_uris":["https://app.example.com/cb"],"client_name":42}`,
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_client_metadata",
			wantEvent:  "register_rejected",
			wantReason: "metadata_invalid_type",
			check: func(t *testing.T, fields map[string]any) {
				if fields["field"] != "client_name" {
					t.Errorf("field = %v, want client_name", fields["field"])
				}
			},
		},
		{
			name:       "empty redirect_uris",
			body:       `{"redirect_uris":[]}`,
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uris_empty",
		},
		{
			name:       "redirect_uris exceeds custom max",
			body:       mustJSON(map[string]any{"redirect_uris": makeURIs(4)}),
			regCfg:     RegisterConfig{MaxRedirectURIs: 3},
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uris_too_many",
			check: func(t *testing.T, fields map[string]any) {
				if fields["count"] != int64(4) || fields["max"] != int64(3) {
					t.Errorf("count/max = %v/%v, want 4/3", fields["count"], fields["max"])
				}
			},
		},
		{
			name:       "client_name too long",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"https://app.example.com/cb"}, "client_name": secret + strings.Repeat("x", maxClientNameLength)}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_client_metadata",
			wantEvent:  "register_rejected",
			wantReason: "client_name_too_long",
			check: func(t *testing.T, fields map[string]any) {
				wantLen := len(secret) + maxClientNameLength
				if fields["length"] != int64(wantLen) || fields["max"] != int64(maxClientNameLength) {
					t.Errorf("length/max = %v/%v, want %d/%d", fields["length"], fields["max"], wantLen, maxClientNameLength)
				}
			},
		},
		{
			name:       "client_name forbidden chars",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"https://app.example.com/cb"}, "client_name": "app\r\n\u202e" + secret}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_client_metadata",
			wantEvent:  "register_rejected",
			wantReason: "client_name_forbidden_chars",
		},
		{
			name: "redirect_uri too long",
			body: mustJSON(map[string]any{
				"redirect_uris": []string{"https://app.example.com/cb?tok=" + secret + strings.Repeat("a", config.MaxRedirectURILength)},
			}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_too_long",
			check: func(t *testing.T, fields map[string]any) {
				if fields["max"] != int64(config.MaxRedirectURILength) {
					t.Errorf("max = %v, want %d", fields["max"], config.MaxRedirectURILength)
				}
			},
		},
		{
			name:       "redirect_uri opaque",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"https:opaque-" + secret + "?q=" + secret}}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_opaque",
			check: func(t *testing.T, fields map[string]any) {
				if fields["scheme"] != "https" {
					t.Errorf("scheme = %v, want https", fields["scheme"])
				}
			},
		},
		{
			name:       "redirect_uri no host",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"https:///cb?tok=" + secret}}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_no_host",
			check: func(t *testing.T, fields map[string]any) {
				if fields["scheme"] != "https" || fields["path"] != "/cb" {
					t.Errorf("fields = %v, want scheme=https path=/cb", fields)
				}
			},
		},
		{
			name:       "redirect_uri fragment",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"https://\u202eapp.example.com/cb?tok=" + secret + "#frag-" + secret}}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_fragment",
			check: func(t *testing.T, fields map[string]any) {
				if fields["scheme"] != "https" || fields["host"] != "app.example.com" || fields["path"] != "/cb" {
					t.Errorf("fields = %v, want sanitized scheme/host/path", fields)
				}
			},
		},
		{
			name:       "redirect_uri userinfo",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"https://user:" + secret + "@app.example.com/cb?tok=" + secret}}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_userinfo",
			check: func(t *testing.T, fields map[string]any) {
				if fields["scheme"] != "https" || fields["host"] != "app.example.com" || fields["path"] != "/cb" {
					t.Errorf("fields = %v, want scheme/host/path without userinfo", fields)
				}
			},
		},
		{
			name:       "redirect_uri http non-loopback clamps long path",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"http://app.example.com/cb/" + strings.Repeat("p", 250) + "?tok=" + secret}}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_http_not_loopback",
			check: func(t *testing.T, fields map[string]any) {
				p, _ := fields["path"].(string)
				if fields["scheme"] != "http" || fields["host"] != "app.example.com" || len(p) != 200 || !strings.HasPrefix(p, "/cb/") {
					t.Errorf("fields = %v, want scheme=http host=app.example.com path clamped to 200 bytes", fields)
				}
			},
		},
		{
			name:       "redirect_uri malformed",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"https://app.example.com/%zz?tok=" + secret}}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_malformed",
		},
		{
			name:       "custom scheme not allowlisted",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"cursor://anysphere.cursor-deeplink/mcp/cb?tok=" + secret}}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_not_in_extra_allowlist",
			check: func(t *testing.T, fields map[string]any) {
				if fields["scheme"] != "cursor" || fields["host"] != "anysphere.cursor-deeplink" || fields["path"] != "/mcp/cb" {
					t.Errorf("fields = %v, want scheme=cursor host=anysphere.cursor-deeplink path=/mcp/cb", fields)
				}
			},
		},
		{
			name:       "custom scheme listed but exact URI mismatches",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"cursor://anysphere.cursor-deeplink/mcp/cb2?tok=" + secret}}),
			regCfg:     RegisterConfig{RedirectURIsExtra: extraExact},
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_not_in_extra_allowlist",
			check: func(t *testing.T, fields map[string]any) {
				if fields["scheme"] != "cursor" || fields["host"] != "anysphere.cursor-deeplink" || fields["path"] != "/mcp/cb2" {
					t.Errorf("fields = %v, want scheme=cursor host=anysphere.cursor-deeplink path=/mcp/cb2", fields)
				}
			},
		},
		{
			name:       "custom scheme no host or path",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"myapp://"}}),
			regCfg:     RegisterConfig{RedirectURIsExtra: extraWild},
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_no_host_or_path",
		},
		{
			name:       "custom scheme forbidden char",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"myapp://host/cb?tok=" + secret + "<bad>"}}),
			regCfg:     RegisterConfig{RedirectURIsExtra: extraWild},
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_forbidden_char",
		},
		{
			name:       "custom scheme query semicolon",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"myapp://host/cb?a=" + secret + ";b=1"}}),
			regCfg:     RegisterConfig{RedirectURIsExtra: extraWild},
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_query_semicolon",
		},
		{
			name:       "custom scheme query escape",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"myapp://host/cb?a=%ZZ" + secret}}),
			regCfg:     RegisterConfig{RedirectURIsExtra: extraWild},
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_query_escape",
		},
		{
			name:       "custom scheme non-canonical",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"myapp://host/a{b}?tok=" + secret}}),
			regCfg:     RegisterConfig{RedirectURIsExtra: extraWild},
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_rejected",
			wantReason: "redirect_uri_non_canonical",
		},
		{
			name: "unsupported auth method sanitized and bounded",
			body: mustJSON(map[string]any{
				"redirect_uris":              []string{"https://app.example.com/cb"},
				"token_endpoint_auth_method": "client_secret_post\r\n\u202e" + strings.Repeat("Z", 300),
			}),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_client_metadata",
			wantEvent:  "register_rejected",
			wantReason: "unsupported_auth_method",
			check: func(t *testing.T, fields map[string]any) {
				got, _ := fields["auth_method"].(string)
				if !strings.HasPrefix(got, "client_secret_post") || len(got) > 200 {
					t.Errorf("auth_method = %q (len %d), want prefix client_secret_post and len <= 200", got, len(got))
				}
			},
		},
		{
			name:       "web allowlist refusal keeps dedicated event without duplicate",
			body:       mustJSON(map[string]any{"redirect_uris": []string{"https://other.example.com/cb?tok=" + secret}}),
			regCfg:     RegisterConfig{RedirectURIsAllowlist: webAllow},
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_redirect_uri",
			wantEvent:  "register_redirect_uri_not_allowlisted",
			check: func(t *testing.T, fields map[string]any) {
				if fields["scheme"] != "https" || fields["host"] != "other.example.com" || fields["path"] != "/cb" {
					t.Errorf("fields = %v, want scheme/host/path", fields)
				}
			},
		},
	}

	tm := newTestTokenManager(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			core, logs := observer.New(zap.WarnLevel)
			cfg := tc.regCfg
			cfg.ClientTTL = DefaultClientTTL
			req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			Register(tm, zap.New(core), testBaseURL, cfg)(rr, req)

			if rr.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rr.Code, tc.wantStatus, rr.Body.String())
			}
			var oe OAuthError
			if err := json.NewDecoder(rr.Body).Decode(&oe); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if oe.Error != tc.wantError {
				t.Errorf("error = %q, want %q", oe.Error, tc.wantError)
			}

			all := logs.All()
			if len(all) != 1 {
				t.Fatalf("got %d warn logs, want exactly 1: %v", len(all), all)
			}
			if all[0].Message != tc.wantEvent {
				t.Fatalf("log event = %q, want %q", all[0].Message, tc.wantEvent)
			}
			fields := all[0].ContextMap()
			if tc.wantReason != "" {
				if fields["reason"] != tc.wantReason {
					t.Errorf("reason = %v, want %q", fields["reason"], tc.wantReason)
				}
				if fields["error"] != tc.wantError {
					t.Errorf("error field = %v, want %q", fields["error"], tc.wantError)
				}
			}
			if tc.check != nil {
				tc.check(t, fields)
			}
			for k, v := range fields {
				s, ok := v.(string)
				if !ok {
					continue
				}
				if strings.Contains(s, secret) {
					t.Errorf("field %s = %q leaked secret", k, s)
				}
				if len(s) > 200 {
					t.Errorf("field %s length = %d, want <= 200", k, len(s))
				}
				for _, b := range []byte(s) {
					if b < 0x20 || b > 0x7e {
						t.Errorf("field %s = %q contains non-printable or non-ASCII byte 0x%02x", k, s, b)
						break
					}
				}
			}
		})
	}

	// Happy path emits no warnings.
	core, logs := observer.New(zap.WarnLevel)
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"redirect_uris":["https://app.example.com/cb"]}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	Register(tm, zap.New(core), testBaseURL, RegisterConfig{ClientTTL: DefaultClientTTL})(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("happy path status = %d, want 201", rr.Code)
	}
	if logs.Len() != 0 {
		t.Errorf("happy path emitted warnings: %v", logs.All())
	}
}

// TestRegister_SealedSizeGuard verifies that the default 20×512-byte worst
// case seals within open()'s 16 KiB cap and round-trips, while registrations
// whose sealed client_id would exceed 16 KiB (via higher MAX_REDIRECT_URIS
// or heavy JSON-escape expansion) are rejected at /register with 400 and a
// structured warning instead of minting an unopenable client_id.
func TestRegister_SealedSizeGuard(t *testing.T) {
	tm := newTestTokenManager(t)

	maxURI := func(i int, fill byte) string {
		prefix := fmt.Sprintf("https://app-%02d.example.com/cb?", i)
		return prefix + strings.Repeat(string(fill), config.MaxRedirectURILength-len(prefix))
	}

	t.Run("default 20 maxed URIs plus max client_name fits open cap", func(t *testing.T) {
		uris := make([]string, config.DefaultMaxRedirectURIs)
		for i := range uris {
			uris[i] = maxURI(i, 'a')
		}
		body, _ := json.Marshal(map[string]any{
			"redirect_uris": uris,
			"client_name":   strings.Repeat("n", maxClientNameLength),
		})
		req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		Register(tm, zap.NewNop(), testBaseURL, RegisterConfig{ClientTTL: DefaultClientTTL})(rr, req)

		if rr.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201: %s", rr.Code, rr.Body.String())
		}
		var resp registerResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if !tm.FitsOpenCap(resp.ClientID, token.PurposeClient) {
			t.Fatalf("sealed client_id length %d exceeds open() cap", len(resp.ClientID))
		}
		var sc sealedClient
		if err := tm.OpenJSON(resp.ClientID, &sc, token.PurposeClient); err != nil {
			t.Fatalf("OpenJSON failed on minted client_id: %v", err)
		}
		if len(sc.RedirectURIs) != config.DefaultMaxRedirectURIs {
			t.Errorf("opened %d redirect_uris, want %d", len(sc.RedirectURIs), config.DefaultMaxRedirectURIs)
		}
	})

	t.Run("high MAX_REDIRECT_URIS overflowing 16 KiB is rejected", func(t *testing.T) {
		const n = 30
		uris := make([]string, n)
		for i := range uris {
			uris[i] = maxURI(i, 'a')
		}
		body, _ := json.Marshal(map[string]any{"redirect_uris": uris, "client_name": "wide"})

		before := testutil.ToFloat64(metrics.ClientsRegistered)
		core, logs := observer.New(zap.WarnLevel)
		req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		Register(tm, zap.New(core), testBaseURL, RegisterConfig{ClientTTL: DefaultClientTTL, MaxRedirectURIs: n})(rr, req)

		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
		}
		var oe OAuthError
		if err := json.NewDecoder(rr.Body).Decode(&oe); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if oe.Error != "invalid_client_metadata" || oe.ErrorDescription != "client metadata exceeds maximum sealed size" {
			t.Errorf("got %+v, want invalid_client_metadata / client metadata exceeds maximum sealed size", oe)
		}
		if got := testutil.ToFloat64(metrics.ClientsRegistered); got != before {
			t.Errorf("ClientsRegistered incremented from %v to %v on rejected registration", before, got)
		}
		entries := logs.FilterMessage("register_rejected").All()
		if len(entries) != 1 {
			t.Fatalf("got %d register_rejected logs, want 1", len(entries))
		}
		fields := entries[0].ContextMap()
		if fields["reason"] != "client_metadata_too_large" || fields["error"] != "invalid_client_metadata" ||
			fields["redirect_uri_count"] != int64(n) {
			t.Errorf("log fields = %v", fields)
		}
		if sb, _ := fields["sealed_bytes"].(int64); sb <= 16*1024 {
			t.Errorf("sealed_bytes = %d, want > 16384", sb)
		}
	})

	t.Run("JSON-escape expansion overflowing 16 KiB under default cap is rejected", func(t *testing.T) {
		// Go's json.Marshal HTML-escapes '&' to `\u0026` (6x), so 10 maxed
		// URIs packed with '&' cross the 16 KiB open() cap even under default 20.
		const n = 10
		uris := make([]string, n)
		for i := range uris {
			uris[i] = maxURI(i, '&')
		}
		body, _ := json.Marshal(map[string]any{"redirect_uris": uris})

		before := testutil.ToFloat64(metrics.ClientsRegistered)
		core, logs := observer.New(zap.WarnLevel)
		req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		Register(tm, zap.New(core), testBaseURL, RegisterConfig{ClientTTL: DefaultClientTTL})(rr, req)

		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
		}
		if got := testutil.ToFloat64(metrics.ClientsRegistered); got != before {
			t.Errorf("ClientsRegistered incremented from %v to %v on rejected registration", before, got)
		}
		entries := logs.FilterMessage("register_rejected").All()
		if len(entries) != 1 || entries[0].ContextMap()["reason"] != "client_metadata_too_large" {
			t.Errorf("logs = %v, want one client_metadata_too_large", entries)
		}
	})
}
