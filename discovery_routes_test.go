package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// TestRegisterDiscoveryRoutes locks in the intended status for every
// well-known probe path. The whole point of the discovery carve-outs
// is to prevent the /mcp/* auth-gated catch-all from swallowing these
// probes into 401 — so the test also wires a fake 401 catch-all to
// prove the carve-outs win the chi routing trie.
func TestRegisterDiscoveryRoutes(t *testing.T) {
	baseURL := "https://proxy.example.test"

	r := chi.NewRouter()
	registerDiscoveryRoutes(r, baseURL, "/mcp", "", nil, false)
	// Simulate the production auth-gated catch-all. If any discovery
	// path falls through to this, the assertion on the status will
	// flag it (it writes 401 instead of the expected value).
	r.Group(func(r chi.Router) {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			})
		})
		r.Handle("/*", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			// auth middleware short-circuits before this is reached
		}))
	})

	cases := []struct {
		name   string
		method string
		path   string
		want   int
	}{
		{"prm_root", http.MethodGet, "/.well-known/oauth-protected-resource", http.StatusOK},
		{"prm_mcp", http.MethodGet, "/.well-known/oauth-protected-resource/mcp", http.StatusOK},
		{"as_root", http.MethodGet, "/.well-known/oauth-authorization-server", http.StatusOK},
		{"as_mcp_compat", http.MethodGet, "/.well-known/oauth-authorization-server/mcp", http.StatusOK},
		{"openid_root_404", http.MethodGet, "/.well-known/openid-configuration", http.StatusNotFound},
		{"openid_mcp_404", http.MethodGet, "/.well-known/openid-configuration/mcp", http.StatusNotFound},
		{"mcp_wellknown_as_404", http.MethodGet, "/mcp/.well-known/oauth-authorization-server", http.StatusNotFound},
		{"mcp_wellknown_openid_404", http.MethodGet, "/mcp/.well-known/openid-configuration", http.StatusNotFound},
		// RFC 9110 §9.1: HEAD wherever GET serves metadata.
		{"prm_root_head", http.MethodHead, "/.well-known/oauth-protected-resource", http.StatusOK},
		{"prm_mcp_head", http.MethodHead, "/.well-known/oauth-protected-resource/mcp", http.StatusOK},
		{"as_root_head", http.MethodHead, "/.well-known/oauth-authorization-server", http.StatusOK},
		{"as_mcp_compat_head", http.MethodHead, "/.well-known/oauth-authorization-server/mcp", http.StatusOK},
		// HEAD and POST on the 404 carve-outs must also return 404, not
		// fall through to the auth-gated catch-all (M1 regression guard).
		{"openid_head_404", http.MethodHead, "/.well-known/openid-configuration", http.StatusNotFound},
		{"mcp_wellknown_head_404", http.MethodHead, "/mcp/.well-known/foo", http.StatusNotFound},
		{"mcp_wellknown_post_404", http.MethodPost, "/mcp/.well-known/bar", http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			rr := httptest.NewRecorder()
			r.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Fatalf("%s %s: want %d, got %d (body=%q)",
					tc.method, tc.path, tc.want, rr.Code, rr.Body.String())
			}
		})
	}
}

// TestRegisterDiscoveryRoutes_CustomMount exercises the full
// parameterization for a non-default mount (e.g. /api/v1/mcp): the
// per-resource PRM variant, the AS-meta compat variant, the openid
// 404 variant, and the <mount>/.well-known/* under-resource carve-out
// must all track the mount verbatim. The default "/mcp" paths must
// NOT be served (they'd confuse clients about the canonical resource).
func TestRegisterDiscoveryRoutes_CustomMount(t *testing.T) {
	baseURL := "https://proxy.example.test"
	mount := "/api/v1/mcp"
	r := chi.NewRouter()
	registerDiscoveryRoutes(r, baseURL, mount, "", nil, false)
	r.Group(func(r chi.Router) {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			})
		})
		r.Handle("/*", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	})

	cases := []struct {
		name string
		path string
		want int
	}{
		{"prm_custom", "/.well-known/oauth-protected-resource/api/v1/mcp", http.StatusOK},
		{"as_custom", "/.well-known/oauth-authorization-server/api/v1/mcp", http.StatusOK},
		{"openid_custom_404", "/.well-known/openid-configuration/api/v1/mcp", http.StatusNotFound},
		{"under_mount_wellknown_404", "/api/v1/mcp/.well-known/oauth-authorization-server", http.StatusNotFound},
		// Default /mcp paths must NOT be served for a non-default
		// mount — they fall through to the simulated auth catch-all.
		{"prm_default_not_served", "/.well-known/oauth-protected-resource/mcp", http.StatusUnauthorized},
		{"under_default_not_served", "/mcp/.well-known/oauth-authorization-server", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rr := httptest.NewRecorder()
			r.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Fatalf("%s: want %d, got %d (body=%q)", tc.path, tc.want, rr.Code, rr.Body.String())
			}
		})
	}

	// PRM "resource" field for the custom mount must be baseURL+mount.
	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource"+mount, nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	var meta map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&meta); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if want := baseURL + mount; meta["resource"] != want {
		t.Errorf("resource: want %q, got %v", want, meta["resource"])
	}
}

// Every 404 the proxy emits carries ONE body: the RFC 6749 envelope
// with error_code=not_found. Previously the discovery carve-outs had a
// shape of their own (`{"error":"not_found"}`), so a client parsing
// error_code got nothing from them, and adding a browser-facing 404
// would have produced a third. Asserted across all three producers —
// a discovery carve-out, a stray unrouted path, and a browser-facing
// path answered as JSON — because the point is that they agree.
func TestNotFound_OneBodyEverywhere(t *testing.T) {
	r := chi.NewRouter()
	registerDiscoveryRoutes(r, "https://proxy.example.test", "/mcp", "", nil, false)
	installNotFound(r)

	for _, path := range []string{
		"/.well-known/openid-configuration", // discovery carve-out
		"/nope",                             // stray probe
		"/authorize/",                       // browser-facing, JSON arm
	} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rr := httptest.NewRecorder()
			r.ServeHTTP(rr, req)

			if rr.Code != http.StatusNotFound {
				t.Fatalf("status: want 404, got %d", rr.Code)
			}
			if ct := rr.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type: want application/json, got %q", ct)
			}
			var body map[string]any
			if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if body["error"] != "invalid_request" {
				t.Errorf("error: want invalid_request, got %v", body["error"])
			}
			if body["error_code"] != "not_found" {
				t.Errorf("error_code: want not_found, got %v", body["error_code"])
			}
			if body["error_description"] == nil || body["error_description"] == "" {
				t.Error("error_description is empty — a JSON-only client gets no explanation")
			}
		})
	}
}

// TestRegisterDiscoveryRoutes_ResourceFields verifies the two PRM
// variants advertise distinct "resource" fields (root "/"-suffixed vs
// /mcp-scoped). Catches regressions where both routes accidentally
// point at the same handler.
func TestRegisterDiscoveryRoutes_ResourceFields(t *testing.T) {
	baseURL := "https://proxy.example.test"
	r := chi.NewRouter()
	registerDiscoveryRoutes(r, baseURL, "/mcp", "", nil, false)

	cases := []struct {
		path         string
		wantResource string
	}{
		{"/.well-known/oauth-protected-resource", baseURL + "/"},
		{"/.well-known/oauth-protected-resource/mcp", baseURL + "/mcp"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rr := httptest.NewRecorder()
			r.ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("status: want 200, got %d", rr.Code)
			}
			var meta map[string]any
			if err := json.NewDecoder(rr.Body).Decode(&meta); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if meta["resource"] != tc.wantResource {
				t.Errorf("resource: want %q, got %v", tc.wantResource, meta["resource"])
			}
		})
	}
}

// TestRegisterDiscoveryRoutes_LimiterApplied verifies the rate
// limiter is invoked for every well-known path the function wires.
// Uses a counting middleware as the "limiter" — the assertion is the
// invocation count, not a 429 (the actual httprate behavior is
// covered by httprate's own tests; this test pins the wiring).
func TestRegisterDiscoveryRoutes_LimiterApplied(t *testing.T) {
	var called int
	limiter := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called++
			next.ServeHTTP(w, r)
		})
	}
	r := chi.NewRouter()
	registerDiscoveryRoutes(r, "https://proxy.example.test", "/mcp", "", limiter, false)

	paths := []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/mcp",
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/mcp",
		"/.well-known/openid-configuration",
		"/.well-known/openid-configuration/mcp",
		"/mcp/.well-known/oauth-authorization-server",
	}
	for _, p := range paths {
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
	}
	if called != len(paths) {
		t.Errorf("limiter invoked %d times, want %d (%v)", called, len(paths), paths)
	}
}

// TestDiscoveryHEAD_OnTheWire checks through a real server what a recorder
// cannot: no body, the GET's headers, one rate-limit bucket for both.
func TestDiscoveryHEAD_OnTheWire(t *testing.T) {
	r := chi.NewRouter()
	limit := rateLimiter(3, time.Minute, "discovery", keyByRemoteAddr)
	registerDiscoveryRoutes(r, "https://proxy.example.test", "/mcp", "", limit, false)
	installMethodNotAllowed(r)
	srv := httptest.NewServer(r)
	defer srv.Close()
	type answer struct {
		status int
		header http.Header
		length int64
		body   []byte
	}
	do := func(method string) answer {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+"/.well-known/oauth-authorization-server", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return answer{resp.StatusCode, resp.Header, resp.ContentLength, body}
	}
	get, head := do(http.MethodGet), do(http.MethodHead)
	if head.status != http.StatusOK || len(head.body) != 0 {
		t.Errorf("HEAD: status %d, %d body bytes", head.status, len(head.body))
	}
	if g, h := get.header.Get("Content-Type"), head.header.Get("Content-Type"); g != h || get.length != head.length {
		t.Errorf("HEAD headers differ: %q/%d, GET %q/%d", h, head.length, g, get.length)
	}
	if allow := do(http.MethodPost).header.Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("Allow = %q, want GET, HEAD", allow)
	}
	do(http.MethodHead)
	if got := do(http.MethodGet).status; got != http.StatusTooManyRequests {
		t.Errorf("GET after 3 requests: %d, want 429 (HEAD must share the bucket)", got)
	}
}
