package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/middleware"
	"go.uber.org/zap"
)

// roundTripFunc adapts a plain function to http.RoundTripper for unit tests.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestProxy_ForwardsRequest(t *testing.T) {
	var gotSub, gotEmail, gotAuth string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSub = r.Header.Get("X-User-Sub")
		gotEmail = r.Header.Get("X-User-Email")
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	// Simulate auth middleware having set context values.
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer some-token")
	ctx := context.WithValue(req.Context(), middleware.ContextSubject, "user-123")
	ctx = context.WithValue(ctx, middleware.ContextEmail, "user@example.com")
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if gotSub != "user-123" {
		t.Fatalf("expected X-User-Sub=user-123, got %q", gotSub)
	}
	if gotEmail != "user@example.com" {
		t.Fatalf("expected X-User-Email=user@example.com, got %q", gotEmail)
	}
	if gotAuth != "" {
		t.Fatalf("expected Authorization header to be stripped, got %q", gotAuth)
	}
}

func TestProxy_SSEStreaming(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("upstream ResponseWriter does not implement http.Flusher")
		}

		for i := range 3 {
			fmt.Fprintf(w, "data: event-%d\n\n", i)
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/sse", nil)
	ctx := context.WithValue(req.Context(), middleware.ContextSubject, "sse-user")
	ctx = context.WithValue(ctx, middleware.ContextEmail, "sse@example.com")
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	resp := rr.Result()
	defer resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected Content-Type text/event-stream, got %q", ct)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	for i := range 3 {
		expected := fmt.Sprintf("data: event-%d", i)
		if !strings.Contains(string(body), expected) {
			t.Fatalf("body missing %q; got:\n%s", expected, body)
		}
	}
}

func TestProxy_ForwardsGroups(t *testing.T) {
	var gotGroups string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotGroups = r.Header.Get("X-User-Groups")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	ctx := context.WithValue(req.Context(), middleware.ContextSubject, "user-1")
	ctx = context.WithValue(ctx, middleware.ContextEmail, "u@example.com")
	ctx = context.WithValue(ctx, middleware.ContextGroups, []string{"admin", "dev"})
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if gotGroups != "admin,dev" {
		t.Fatalf("expected X-User-Groups=admin,dev, got %q", gotGroups)
	}
}

func TestProxy_NoGroupsHeader(t *testing.T) {
	var gotGroups string
	var hasHeader bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotGroups = r.Header.Get("X-User-Groups")
		_, hasHeader = r.Header["X-User-Groups"]
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	ctx := context.WithValue(req.Context(), middleware.ContextSubject, "user-1")
	ctx = context.WithValue(ctx, middleware.ContextEmail, "u@example.com")
	// No groups in context
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if hasHeader {
		t.Fatalf("expected no X-User-Groups header, got %q", gotGroups)
	}
}

func TestProxy_StripsSpoofedIdentityHeaders(t *testing.T) {
	var gotSub, gotEmail, gotGroups string
	var hasGroups bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSub = r.Header.Get("X-User-Sub")
		gotEmail = r.Header.Get("X-User-Email")
		gotGroups = r.Header.Get("X-User-Groups")
		_, hasGroups = r.Header["X-User-Groups"]
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	ctx := context.WithValue(context.Background(), middleware.ContextSubject, "real-sub")
	ctx = context.WithValue(ctx, middleware.ContextEmail, "real@example.com")
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/mcp", nil)
	req.Header.Set("X-User-Sub", "spoofed-sub")
	req.Header.Set("X-User-Email", "spoofed@example.com")
	req.Header.Set("X-User-Groups", "admin,root")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if gotSub != "real-sub" {
		t.Fatalf("expected X-User-Sub=real-sub, got %q", gotSub)
	}
	if gotEmail != "real@example.com" {
		t.Fatalf("expected X-User-Email=real@example.com, got %q", gotEmail)
	}
	if hasGroups {
		t.Fatalf("expected spoofed X-User-Groups to be removed, got %q", gotGroups)
	}
}

func TestProxy_Follows307Redirect(t *testing.T) {
	// Simulate a Python backend that redirects /mcp → /mcp/ with 307
	var finalPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			w.Header().Set("Location", "/mcp/")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		finalPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	ctx := context.WithValue(req.Context(), middleware.ContextSubject, "user-1")
	ctx = context.WithValue(ctx, middleware.ContextEmail, "u@example.com")
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	// Should follow the 307 and reach /mcp/
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after following 307, got %d", rr.Code)
	}
	if finalPath != "/mcp/" {
		t.Errorf("expected final path /mcp/, got %q", finalPath)
	}
}

// TestDirector_StripsForwardingHeaders verifies H2: Rewrite removes all
// inbound forwarding/IP headers and arbitrary X-User-* headers before they
// reach the upstream, while still injecting the proxy-owned identity headers.
func TestDirector_StripsForwardingHeaders(t *testing.T) {
	var gotHeader http.Header

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("Cookie", "session=secret")
	req.Header.Set("Proxy-Authorization", "Basic abc123")
	req.Header.Set("X-Real-IP", "5.6.7.8")
	req.Header.Set("Forwarded", "for=1.2.3.4")
	req.Header.Set("True-Client-IP", "9.10.11.12")
	req.Header.Set("X-User-Admin", "true") // non-standard X-User-* must be stripped
	// Some CGI/WSGI upstreams fold "-" and "_" (and PHP's built-in server also folds ".").
	variants := []string{
		"X_user_sub", "X-User_groups", "X_User-Admin", "X_forwarded_for", "Proxy_authorization", "X_real_ip",
		"X.User.Sub", "X.user.groups", "X.User.Admin", "X.Forwarded.For", "Proxy.Authorization", "X.Real.Ip",
		"X_User.Sub", "X.User_Groups", "X-User.Email",
	}
	for _, h := range variants {
		req.Header[h] = []string{"forged"}
	}
	req.Header.Set("X_Trace_Id", "kept")
	req.Header.Set("X.Trace.Id", "kept")

	ctx := context.WithValue(req.Context(), middleware.ContextSubject, "real-sub")
	ctx = context.WithValue(ctx, middleware.ContextEmail, "real@example.com")
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	// Every one of these must be absent at the upstream.
	for _, h := range []string{
		"X-Forwarded-For", "Cookie", "Proxy-Authorization",
		"X-Real-IP", "Forwarded", "True-Client-IP", "X-User-Admin",
	} {
		if v := gotHeader.Get(h); v != "" {
			t.Errorf("header %q must be stripped, but upstream received %q", h, v)
		}
	}
	for name, v := range gotHeader {
		if slices.Contains(v, "forged") {
			t.Errorf("separator variant %q reached the upstream", name)
		}
	}
	if gotHeader.Get("X_Trace_Id") != "kept" {
		t.Error("an unrelated underscore header was stripped")
	}
	if gotHeader.Get("X.Trace.Id") != "kept" {
		t.Error("an unrelated dot header was stripped")
	}

	// Proxy-owned identity headers must still arrive correctly.
	if got := gotHeader.Get("X-User-Sub"); got != "real-sub" {
		t.Errorf("X-User-Sub: want %q, got %q", "real-sub", got)
	}
	if got := gotHeader.Get("X-User-Email"); got != "real@example.com" {
		t.Errorf("X-User-Email: want %q, got %q", "real@example.com", got)
	}
	// Every key in strippedRequestHeaders must be canonical, or lookup misses it.
	for k := range strippedRequestHeaders {
		if canon := http.CanonicalHeaderKey(k); k != canon {
			t.Errorf("strippedRequestHeaders key %q is not canonical (want %q)", k, canon)
		}
	}
}

// TestSameHost verifies M8: the redirect-follow transport treats
// host vs host:default-port as the same origin under the request's
// scheme, and applies case-folding so an upper-cased host matches
// too. Anything with a different hostname or explicit non-default
// port returns false.
func TestSameHost(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"https://example.com/x", "https://example.com:443/x", true},
		{"http://example.com/x", "http://example.com:80/x", true},
		{"https://Example.COM/x", "https://example.com/x", true},
		{"https://example.com/x", "https://example.com:8443/x", false},
		{"https://example.com/x", "https://other.example.com/x", false},
		{"http://example.com:80/x", "https://example.com:443/x", false}, // default ports differ by scheme; scheme mismatch is also caught by the separate H1 check
	}
	for _, tc := range tests {
		t.Run(tc.a+" vs "+tc.b, func(t *testing.T) {
			a, err := url.Parse(tc.a)
			if err != nil {
				t.Fatalf("parse a: %v", err)
			}
			b, err := url.Parse(tc.b)
			if err != nil {
				t.Fatalf("parse b: %v", err)
			}
			if got := sameHost(a, b); got != tc.want {
				t.Errorf("sameHost(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

// TestRedirectFollow_SameHostPortNormalization verifies M8 in situ: a
// 307 whose Location carries the explicit default port is recognized
// as same-host and followed, where the previous raw-string compare
// treated "host" and "host:443" as different hosts.
func TestRedirectFollow_SameHostPortNormalization(t *testing.T) {
	calls := 0
	mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		switch calls {
		case 1:
			// First hit — redirect to the same host with explicit :443.
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": []string{"https://backend.example.com:443/next"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}
	})

	transport := &redirectFollowingTransport{base: mock}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://backend.example.com/original", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after following same-host :443 redirect, got %d", resp.StatusCode)
	}
	if calls != 2 {
		t.Errorf("expected 2 upstream calls (follow), got %d", calls)
	}
}

// TestRedirectFollow_FirstHopStreamsBody verifies H10: on the first
// hop the transport passes the request body straight to the base
// round-tripper without a prior io.ReadAll. The test uses an io.Pipe
// so the client side cannot complete writing until the base starts
// reading — a buffering implementation would deadlock because the
// pipe reader would never be drained.
func TestRedirectFollow_FirstHopStreamsBody(t *testing.T) {
	pr, pw := io.Pipe()
	readStarted := make(chan struct{})
	writeDone := make(chan struct{})

	mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		// Read one byte to prove the base transport is active BEFORE
		// the writer is unblocked. With a pre-buffering implementation
		// we would never reach this point (body read via ReadAll would
		// block waiting for the pipe writer, which is waiting on us).
		buf := make([]byte, 1)
		if _, err := io.ReadFull(req.Body, buf); err != nil {
			return nil, err
		}
		close(readStarted)
		// Drain the rest.
		rest, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader(string(buf) + string(rest))),
		}, nil
	})

	go func() {
		defer close(writeDone)
		if _, err := pw.Write([]byte("a")); err != nil {
			t.Errorf("pipe write 1: %v", err)
			return
		}
		select {
		case <-readStarted:
		case <-time.After(2 * time.Second):
			t.Errorf("base transport did not start reading before writer stalled — proxy is pre-buffering")
			_ = pw.CloseWithError(fmt.Errorf("streaming deadline"))
			return
		}
		if _, err := pw.Write([]byte("bcde")); err != nil {
			t.Errorf("pipe write 2: %v", err)
			return
		}
		_ = pw.Close()
	}()

	transport := &redirectFollowingTransport{base: mock}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", pr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read resp body: %v", err)
	}
	if string(body) != "abcde" {
		t.Errorf("body: want %q, got %q", "abcde", body)
	}

	select {
	case <-writeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("pipe writer did not complete")
	}
}

// TestRedirectFollow_BufferedForReplayOnRedirect verifies the other
// half of H10: once a 307/308 comes back, the body is materialized
// (from the tee'd buffer) and replayed to the next hop. The body is
// only buffered when we actually need to replay.
func TestRedirectFollow_BufferedForReplayOnRedirect(t *testing.T) {
	var hops []string

	mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		hops = append(hops, string(body))
		if req.URL.Path == "/mcp" {
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": []string{"/mcp/"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader("done:" + string(body))),
		}, nil
	})

	transport := &redirectFollowingTransport{base: mock}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", strings.NewReader(`{"m":"tools/list"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read resp body: %v", err)
	}
	want := `done:{"m":"tools/list"}`
	if string(body) != want {
		t.Errorf("final body: want %q, got %q", want, body)
	}
	if len(hops) != 2 || hops[0] != `{"m":"tools/list"}` || hops[1] != `{"m":"tools/list"}` {
		t.Errorf("expected same body on both hops, got %v", hops)
	}
}

// TestRedirectFollow_ExhaustionReturns502 verifies L9: when the redirect
// hop budget is exhausted, the transport synthesizes a 502 Bad Gateway
// with a generic JSON body instead of echoing the last 307/308 verbatim.
// Echoing the redirect would push a Location: pointing into a known-bad
// loop to the MCP client.
func TestRedirectFollow_ExhaustionReturns502(t *testing.T) {
	calls := 0
	// Mock transport: every hop returns a 307 to a sibling path, bouncing
	// forever. The transport should abort after maxRedirects and synthesize
	// a 502.
	mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		next := fmt.Sprintf("/loop-%d", calls)
		return &http.Response{
			StatusCode: http.StatusTemporaryRedirect,
			Header:     http.Header{"Location": []string{next}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})

	transport := &redirectFollowingTransport{base: mock}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://backend.example.com/start", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: unexpected error: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !strings.Contains(string(body), `"error":"bad_gateway"`) {
		t.Errorf("body missing bad_gateway error: %q", body)
	}
	if !strings.Contains(string(body), "too many upstream redirects") {
		t.Errorf("body missing description: %q", body)
	}
	// Location header from the upstream's last 307 must not leak.
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Errorf("Location header should not leak to client, got %q", loc)
	}
}

// TestRedirectFollow_SchemeDowngradeRefused verifies H1: a 307/308 whose
// Location downgrades the scheme (https → http) is returned verbatim to the
// caller instead of being followed, preventing identity headers from leaking
// over cleartext.
func TestRedirectFollow_SchemeDowngradeRefused(t *testing.T) {
	calls := 0
	// Mock transport: always returns a 307 whose Location downgrades to http.
	mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{
			StatusCode: http.StatusTemporaryRedirect,
			Header:     http.Header{"Location": []string{"http://" + req.URL.Host + "/new"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})

	transport := &redirectFollowingTransport{base: mock}

	// Request scheme is https; redirect Location is http (downgrade).
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://backend.example.com/original", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: unexpected error: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 returned verbatim, got %d", resp.StatusCode)
	}
	// Transport must NOT have followed the redirect — exactly one upstream call.
	if calls != 1 {
		t.Errorf("expected 1 upstream call (redirect not followed), got %d", calls)
	}
}

// TestProxy_UpstreamAuthorization_Injected verifies that when the
// operator configures UPSTREAM_AUTHORIZATION, the proxy sends the
// full header value verbatim to the backend on every request, and
// overrides (not appends to) the MCP client's own Authorization
// header which is always stripped in Rewrite first.
func TestProxy_UpstreamAuthorization_Injected(t *testing.T) {
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{
		UpstreamAuthorization: "Bearer upstream-secret-xyz",
	})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	ctx := context.WithValue(context.Background(), middleware.ContextSubject, "u")
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/mcp", nil)
	// The MCP client's own Authorization must not leak through — it's
	// stripped before the upstream-auth injection.
	req.Header.Set("Authorization", "Bearer client-internal-token")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", rr.Code)
	}
	if gotAuth != "Bearer upstream-secret-xyz" {
		t.Errorf("upstream Authorization: want %q, got %q", "Bearer upstream-secret-xyz", gotAuth)
	}
}

// TestProxy_UpstreamAuthorization_EmptyStripsAuth verifies default
// behavior: when UPSTREAM_AUTHORIZATION is unset, the Authorization
// header is stripped and the upstream sees no Authorization.
func TestProxy_UpstreamAuthorization_EmptyStripsAuth(t *testing.T) {
	var authPresent bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, authPresent = r.Header["Authorization"]
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	ctx := context.WithValue(context.Background(), middleware.ContextSubject, "u")
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer client-token")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if authPresent {
		t.Error("upstream received Authorization header; expected it stripped")
	}
}

// TestProxy_ClientBearerStrippedOnEveryHop pins R2-L3: the
// MCP-client bearer credential must be removed on the first hop AND
// every redirect hop, regardless of whether UPSTREAM_AUTHORIZATION
// is set. The strip lives in sanitizeRequestHeaders so a future
// change that adds per-request Authorization in Rewrite
// (e.g. on-behalf-of token) cannot leak the credential across the
// redirect by forgetting to mirror the strip on the cloned request.
func TestProxy_ClientBearerStrippedOnEveryHop(t *testing.T) {
	var gotAuth []string
	var hops atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		n := hops.Add(1)
		if n == 1 {
			w.Header().Set("Location", r.URL.Path+"/")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{}) // no UpstreamAuthorization
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}
	ctx := context.WithValue(context.Background(), middleware.ContextSubject, "u")
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer client-token-MUST-NOT-LEAK")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("want 200 after redirect follow, got %d", rr.Code)
	}
	if len(gotAuth) != 2 {
		t.Fatalf("expected 2 upstream hops, got %d", len(gotAuth))
	}
	for i, a := range gotAuth {
		if a != "" {
			t.Errorf("hop %d leaked client Authorization: %q", i, a)
		}
	}
}

// TestProxy_UpstreamAuthorization_SurvivesRedirect verifies the
// operator-configured Authorization is still present on the second
// hop after a 307 redirect. Backends that emit 307 /mcp → /mcp/
// should still see the upstream credential on the followed request.
func TestProxy_UpstreamAuthorization_SurvivesRedirect(t *testing.T) {
	var gotAuth []string
	var hops atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		n := hops.Add(1)
		if n == 1 {
			w.Header().Set("Location", r.URL.Path+"/")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{
		UpstreamAuthorization: "Bearer upstream-token",
	})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	ctx := context.WithValue(context.Background(), middleware.ContextSubject, "u")
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("want 200 after redirect follow, got %d", rr.Code)
	}
	if len(gotAuth) != 2 {
		t.Fatalf("expected 2 upstream hops, got %d", len(gotAuth))
	}
	for i, a := range gotAuth {
		if a != "Bearer upstream-token" {
			t.Errorf("hop %d Authorization: want %q, got %q", i, "Bearer upstream-token", a)
		}
	}
}

// TestProxy_ForwardsPathVerbatim verifies the proxy does not mangle
// the URL path on its way to the upstream. Client path == upstream
// path, regardless of whether UPSTREAM_MCP_URL carries a path
// component (the router, not the proxy, is responsible for restricting
// which paths even reach this handler).
func TestProxy_ForwardsPathVerbatim(t *testing.T) {
	cases := []struct {
		name         string
		upstreamPath string // appended to the test-server URL
		inPath       string
	}{
		{"origin_only_root_mcp", "", "/mcp"},
		{"origin_only_sub", "", "/mcp/tools/list"},
		{"origin_only_custom", "", "/anything/at/all"},
		{"with_path_root", "/api/v1/mcp", "/api/v1/mcp"},
		{"with_path_sub", "/api/v1/mcp", "/api/v1/mcp/tools/list"},
		{"with_path_trailing_slash", "/api/v1/mcp", "/api/v1/mcp/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath string
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()

			handler, err := Handler(upstream.URL+tc.upstreamPath, zap.NewNop(), Config{})
			if err != nil {
				t.Fatalf("Handler: %v", err)
			}
			req := httptest.NewRequest(http.MethodGet, tc.inPath, nil)
			ctx := context.WithValue(req.Context(), middleware.ContextSubject, "u")
			req = req.WithContext(ctx)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rr.Code)
			}
			if gotPath != tc.inPath {
				t.Errorf("upstream path = %q, want %q (verbatim)", gotPath, tc.inPath)
			}
		})
	}
}

// TestProxy_UpstreamHeaderTimeout_FailsFast verifies the wedged-
// upstream defense: when the backend stops responding mid-handshake
// (no headers in time), the proxy must surface 502 Bad Gateway
// rather than hold the goroutine until the client gives up. The
// 30s production timeout is replaced via Config override to keep
// the test under a second.
func TestProxy_UpstreamHeaderTimeout_FailsFast(t *testing.T) {
	// Upstream that accepts the connection but never writes headers.
	hung := make(chan struct{})
	defer close(hung)
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-hung:
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL, zap.NewNop(), Config{
		ResponseHeaderTimeoutOverride: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	ctx := context.WithValue(req.Context(), middleware.ContextSubject, "u")
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()

	start := time.Now()
	handler.ServeHTTP(rr, req)
	elapsed := time.Since(start)

	if rr.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 (wedged upstream → ErrorHandler)", rr.Code)
	}
	// 100ms timeout + transport bookkeeping; allow generous headroom
	// but cap so a regression that loses the timeout (and lets the
	// request hang for the full 30s default) shows up as a failure.
	if elapsed > 5*time.Second {
		t.Errorf("ServeHTTP took %s — timeout did not fire", elapsed)
	}
}

// TestProxy_ForwardsUpstreamErrorStatus pins the proxy's pass-through
// contract for upstream-emitted error responses. A clean upstream 5xx
// (or 4xx) MUST reach the client unchanged (POST server/discover aside,
// see TestRewriteDiscoverFailure) — only transport-level
// failures should be rewritten to 502 by the ErrorHandler. Without
// this regression guard, a future change to the error handler could
// silently squash genuine upstream signals.
func TestProxy_ForwardsUpstreamErrorStatus(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"500", http.StatusInternalServerError, `{"error":"internal","detail":"db unreachable"}`},
		{"502", http.StatusBadGateway, `upstream gateway`},
		{"503", http.StatusServiceUnavailable, `{"error":"overloaded"}`},
		{"504", http.StatusGatewayTimeout, `timeout`},
		{"400", http.StatusBadRequest, `{"error":"bad params"}`},
		{"429", http.StatusTooManyRequests, `slow down`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprint(w, tc.body)
			}))
			defer upstream.Close()

			handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
			if err != nil {
				t.Fatalf("Handler: %v", err)
			}
			req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
			ctx := context.WithValue(req.Context(), middleware.ContextSubject, "u")
			req = req.WithContext(ctx)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if rr.Code != tc.status {
				t.Errorf("status = %d, want %d (upstream code must pass through verbatim)", rr.Code, tc.status)
			}
			if got := rr.Body.String(); got != tc.body {
				t.Errorf("body = %q, want %q (upstream body must pass through verbatim)", got, tc.body)
			}
		})
	}
}

// spyBody records whether the rewrite read or closed the upstream body.
type spyBody struct{ reads, closes int }

func (s *spyBody) Read([]byte) (int, error) { s.reads++; return 0, io.EOF }
func (s *spyBody) Close() error             { s.closes++; return nil }

func TestRewriteDiscoverFailure(t *testing.T) {
	cases := []struct {
		name       string
		httpMethod string
		bodyMethod string // ContextRPCMethod, "" = peek off
		hdrMethod  string // Mcp-Method header
		status     int
		rewrite    bool
	}{
		// UAD-003-AC6, UAD-003-AC7
		{"500", http.MethodPost, "server/discover", "", 500, true},
		{"502", http.MethodPost, "server/discover", "", 502, true},
		{"503", http.MethodPost, "server/discover", "", 503, true},
		{"599", http.MethodPost, "server/discover", "", 599, true},
		{"499", http.MethodPost, "server/discover", "", 499, false},
		{"600", http.MethodPost, "server/discover", "", 600, false},
		// UAD-003-AC8
		{"200", http.MethodPost, "server/discover", "", 200, false},
		{"400", http.MethodPost, "server/discover", "", 400, false},
		{"404", http.MethodPost, "server/discover", "", 404, false},
		// UAD-003-AC9
		{"initialize", http.MethodPost, "initialize", "", 500, false},
		{"tools/call", http.MethodPost, "tools/call", "", 500, false},
		{"tools/list", http.MethodPost, "tools/list", "", 500, false},
		{"batch", http.MethodPost, "server/discover,initialize", "", 500, false},
		{"prefix", http.MethodPost, "server/discover/x", "", 500, false},
		// UAD-003-AC10
		{"header_only", http.MethodPost, "", "server/discover", 500, true},
		{"header_other", http.MethodPost, "", "tools/call", 500, false},
		// UAD-003-AC11
		{"body_wins_no_rewrite", http.MethodPost, "tools/call", "server/discover", 500, false},
		{"body_wins_rewrite", http.MethodPost, "server/discover", "tools/call", 500, true},
		// UAD-003-AC16
		{"get", http.MethodGet, "", "server/discover", 500, false},
		{"head", http.MethodHead, "", "server/discover", 500, false},
		{"delete", http.MethodDelete, "", "server/discover", 500, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, rec := middleware.InjectLogRecord(context.Background())
			if tc.bodyMethod != "" {
				ctx = context.WithValue(ctx, middleware.ContextRPCMethod, tc.bodyMethod)
			}
			req, err := http.NewRequestWithContext(ctx, tc.httpMethod, "https://backend.example.com/mcp", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			if tc.hdrMethod != "" {
				req.Header.Set("Mcp-Method", tc.hdrMethod)
			}
			const upstreamBody = "upstream stack trace"
			resp := &http.Response{
				StatusCode: tc.status,
				Status:     fmt.Sprintf("%d upstream", tc.status),
				Header: http.Header{
					"Content-Type":     {"text/html"},
					"Content-Encoding": {"gzip"},
					"Etag":             {`"abc"`},
				},
				Trailer:          http.Header{"X-Trailer": {"v"}},
				TransferEncoding: []string{"chunked"},
				ContentLength:    -1,
				Body:             io.NopCloser(strings.NewReader(upstreamBody)),
				Request:          req,
			}

			rewriteDiscoverFailure(resp)

			if !tc.rewrite {
				if resp.StatusCode != tc.status || resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("Etag") == "" || resp.Trailer == nil {
					t.Errorf("response changed: status=%d header=%v trailer=%v", resp.StatusCode, resp.Header, resp.Trailer)
				}
				if b, _ := io.ReadAll(resp.Body); string(b) != upstreamBody {
					t.Errorf("body = %q, want upstream body", b)
				}
				if rec.UpstreamStatus != 0 {
					t.Errorf("UpstreamStatus = %d, want 0", rec.UpstreamStatus)
				}
				return
			}
			if resp.StatusCode != http.StatusBadRequest || resp.Status != "400 Bad Request" {
				t.Errorf("status = %d %q, want 400", resp.StatusCode, resp.Status)
			}
			wantHdr := http.Header{
				"Content-Type":   {"application/json"},
				"Content-Length": {fmt.Sprint(len(discoverFallbackBody))},
			}
			if fmt.Sprint(resp.Header) != fmt.Sprint(wantHdr) {
				t.Errorf("header = %v, want %v", resp.Header, wantHdr)
			}
			if resp.Trailer != nil || resp.TransferEncoding != nil {
				t.Errorf("trailer=%v transfer-encoding=%v, want nil", resp.Trailer, resp.TransferEncoding)
			}
			const want = `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request: upstream does not support server/discover"}}`
			if resp.ContentLength != int64(len(want)) {
				t.Errorf("ContentLength = %d, want %d", resp.ContentLength, len(want))
			}
			if b, _ := io.ReadAll(resp.Body); string(b) != want {
				t.Errorf("body = %q, want %q", b, want)
			}
			if rec.UpstreamStatus != tc.status {
				t.Errorf("UpstreamStatus = %d, want %d", rec.UpstreamStatus, tc.status)
			}
		})
	}
}

// UAD-003-AC14: the upstream body is closed, never read.
func TestRewriteDiscoverFailure_ClosesWithoutReading(t *testing.T) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Mcp-Method", "server/discover")
	spy := &spyBody{}
	resp := &http.Response{StatusCode: 500, Header: http.Header{}, Body: spy, Request: req}

	rewriteDiscoverFailure(resp)

	if spy.closes != 1 || spy.reads != 0 {
		t.Errorf("closes=%d reads=%d, want 1 and 0", spy.closes, spy.reads)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

// TestProxy_StripsUpstreamConsentCookies verifies that an upstream MCP
// backend sharing the proxy origin cannot overwrite or fixate the
// proxy's consent CSRF cookies via Set-Cookie, while unrelated upstream
// cookies pass through untouched.
func TestProxy_StripsUpstreamConsentCookies(t *testing.T) {
	t.Run("strips_consent_keeps_unrelated", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Set-Cookie", "__Host-mcp_consent=attacker; Path=/; Secure; HttpOnly")
			w.Header().Add("Set-Cookie", "mcp_consent=attacker; Path=/")
			w.Header().Add("Set-Cookie", " __HOST-MCP_CONSENT =attacker; Path=/")
			w.Header().Add("Set-Cookie", "upstream_session=keep-me; Path=/; HttpOnly")
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
		if err != nil {
			t.Fatalf("Handler: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		req = req.WithContext(context.WithValue(req.Context(), middleware.ContextSubject, "u"))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rr.Code)
		}
		got := rr.Result().Header.Values("Set-Cookie")
		if len(got) != 1 || got[0] != "upstream_session=keep-me; Path=/; HttpOnly" {
			t.Errorf("Set-Cookie = %q, want only upstream_session", got)
		}
	})

	t.Run("removes_header_when_only_consent_cookies", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Set-Cookie", "__Host-mcp_consent=attacker; Path=/")
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		handler, err := Handler(upstream.URL, zap.NewNop(), Config{})
		if err != nil {
			t.Fatalf("Handler: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		req = req.WithContext(context.WithValue(req.Context(), middleware.ContextSubject, "u"))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		if got := rr.Result().Header.Values("Set-Cookie"); len(got) != 0 {
			t.Errorf("Set-Cookie = %q, want absent", got)
		}
	})
}

func TestProxy_RejectsMountTraversal(t *testing.T) {
	var upstreamHits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler, err := Handler(upstream.URL+"/mcp", zap.NewNop(), Config{})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	rejected := []struct {
		name    string
		path    string
		rawPath string
	}{
		{"dotdot", "/mcp/../admin", ""},
		{"dot", "/mcp/./admin", ""},
		{"matrix_dotdot", "/mcp/..;/admin", ""},
		{"matrix_dot", "/mcp/.;/admin", ""},
		{"matrix_param_dotdot", "/mcp/..;jsessionid=1/admin", ""},
		{"matrix_encoded_dotdot", "/mcp/..;/admin", "/mcp/%2e%2e;/admin"},
		{"encoded_dotdot", "/mcp/../admin", "/mcp/%2e%2e/admin"},
		{"encoded_slash", "/mcp/..%2fadmin", "/mcp/..%2fadmin"},
		{"encoded_slash_upper", "/mcp/foo/admin", "/mcp/foo%2F..%2Fadmin"},
		{"encoded_backslash", "/mcp/admin", "/mcp/%5c..%5cadmin"},
		{"literal_backslash", `/mcp/\..\admin`, ""},
		{"sibling_prefix", "/mcp2", ""},
		{"double_leading_slash", "//mcp/sse", ""},
	}
	for _, tc := range rejected {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			before := upstreamHits
			req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
			req.URL.Path = tc.path
			req.URL.RawPath = tc.rawPath
			req = req.WithContext(context.WithValue(req.Context(), middleware.ContextSubject, "u"))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400 (body=%s)", rr.Code, rr.Body.String())
			}
			if upstreamHits != before {
				t.Errorf("traversal request reached upstream")
			}
		})
	}

	allowed := []struct {
		name    string
		path    string
		rawPath string
	}{
		{"exact_mount", "/mcp", ""},
		{"trailing_slash", "/mcp/", ""},
		{"subpath", "/mcp/sse", ""},
		{"dots_in_segment_name", "/mcp/v1.2/tool..name", ""},
		{"encoded_space", "/mcp/file name", "/mcp/file%20name"},
	}
	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			before := upstreamHits
			req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
			req.URL.Path = tc.path
			req.URL.RawPath = tc.rawPath
			req = req.WithContext(context.WithValue(req.Context(), middleware.ContextSubject, "u"))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Errorf("status = %d, want 200 (body=%s)", rr.Code, rr.Body.String())
			}
			if upstreamHits != before+1 {
				t.Errorf("valid request did not reach upstream")
			}
		})
	}
}

func TestRedirectFollow_ReplayCap(t *testing.T) {
	t.Run("no_redirect_streams_body_above_replay_cap", func(t *testing.T) {
		payload := bytes.Repeat([]byte("x"), maxRedirectReplayBodyBytes*4)
		var gotLen int
		mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			gotLen = len(b)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		})
		tr := &redirectFollowingTransport{base: mock}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_ = resp.Body.Close()
		if gotLen != len(payload) {
			t.Errorf("upstream got %d bytes, want %d", gotLen, len(payload))
		}
	})

	t.Run("cap_bounded_and_known_length_above_cap_skips_tee", func(t *testing.T) {
		if maxRedirectReplayBodyBytes > 256<<10 {
			t.Fatalf("maxRedirectReplayBodyBytes = %d, want <= %d", maxRedirectReplayBodyBytes, 256<<10)
		}
		payload := bytes.Repeat([]byte("m"), maxRedirectReplayBodyBytes+1)
		var sawTee, sawJoined bool
		mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			_, sawTee = req.Body.(*replayBodyTee)
			_, sawJoined = req.Body.(*joinedReadCloser)
			_, _ = io.Copy(io.Discard, req.Body)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		})
		tr := &redirectFollowingTransport{base: mock}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_ = resp.Body.Close()
		if sawTee || sawJoined {
			t.Errorf("known-length body above replay cap must pass straight through (sawTee=%v sawJoined=%v)", sawTee, sawJoined)
		}
	})

	t.Run("redirect_rejects_known_length_above_cap", func(t *testing.T) {
		payload := bytes.Repeat([]byte("y"), maxRedirectReplayBodyBytes+1)
		mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			_, _ = io.Copy(io.Discard, req.Body)
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": []string{"/mcp/"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		})
		tr := &redirectFollowingTransport{base: mock}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected error replaying body above cap, got nil")
		}
	})

	t.Run("redirect_rejects_chunked_unknown_length_above_cap", func(t *testing.T) {
		payload := bytes.Repeat([]byte("z"), maxRedirectReplayBodyBytes+1)
		mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			_, _ = io.Copy(io.Discard, req.Body)
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": []string{"/mcp/"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		})
		tr := &redirectFollowingTransport{base: mock}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", io.NopCloser(bytes.NewReader(payload)))
		if err != nil {
			t.Fatal(err)
		}
		req.ContentLength = -1
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected error replaying chunked body above cap, got nil")
		}
	})

	t.Run("redirect_replays_body_at_exact_cap", func(t *testing.T) {
		payload := bytes.Repeat([]byte("a"), maxRedirectReplayBodyBytes)
		var hops []int
		mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			hops = append(hops, len(b))
			if req.URL.Path == "/mcp" {
				return &http.Response{
					StatusCode: http.StatusTemporaryRedirect,
					Header:     http.Header{"Location": []string{"/mcp/"}},
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		})
		tr := &redirectFollowingTransport{base: mock}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip at exact cap: %v", err)
		}
		_ = resp.Body.Close()
		if len(hops) != 2 || hops[0] != len(payload) || hops[1] != len(payload) {
			t.Errorf("hops = %v, want [%d %d]", hops, len(payload), len(payload))
		}
	})
}

type trackingReadCloser struct {
	io.Reader
	closed atomic.Bool
}

func (tr *trackingReadCloser) Close() error {
	tr.closed.Store(true)
	return nil
}

func TestReplayBodyTee_ReleasesBackingArrayAndPropagatesClose(t *testing.T) {
	src := &trackingReadCloser{Reader: bytes.NewReader(bytes.Repeat([]byte("a"), maxRedirectReplayBodyBytes+64))}
	tee := &replayBodyTee{src: src, limit: maxRedirectReplayBodyBytes}

	if _, err := io.Copy(io.Discard, tee); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if !tee.overflowed {
		t.Fatal("expected overflowed=true")
	}
	if cap(tee.buf.Bytes()) != 0 {
		t.Errorf("backing array retained after overflow: cap=%d, want 0", cap(tee.buf.Bytes()))
	}
	// Close detaches hop 1 without closing src so fast 307/308 can still drain.
	if err := tee.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if src.closed.Load() {
		t.Error("Close must not close underlying ReadCloser before redirect decision")
	}
	if _, err := tee.Read(make([]byte, 1)); !errors.Is(err, http.ErrBodyReadAfterClose) {
		t.Errorf("Read after Close = %v, want ErrBodyReadAfterClose", err)
	}
	tee.discardAndClose()
	if !src.closed.Load() {
		t.Error("discardAndClose did not close underlying ReadCloser")
	}
}

func TestRedirectFollow_Fast307WithCloseAndSlowBody_NoRace(t *testing.T) {
	var hop2Body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			w.Header().Set("Connection", "close")
			w.Header().Set("Location", "/mcp/")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		var err error
		hop2Body, err = io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	want := strings.Repeat("chunk-data-", 8)
	pr, pw := io.Pipe()
	tracked := &trackingReadCloser{Reader: pr}
	go func() {
		for range 8 {
			if _, err := pw.Write([]byte("chunk-data-")); err != nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		_ = pw.Close()
	}()

	tr := &redirectFollowingTransport{base: srv.Client().Transport}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/mcp", tracked)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip failed on fast 307 + Connection: close: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if string(hop2Body) != want {
		t.Errorf("hop 2 body = %q, want %q", string(hop2Body), want)
	}
	if !tracked.closed.Load() {
		t.Error("origin request body was not closed")
	}
}

func TestRedirectFollow_Fast307ConnectionClose_ReplaysKnownLengthAndChunked(t *testing.T) {
	cases := []struct {
		name    string
		size    int
		chunked bool
	}{
		{"known_128k", 128 << 10, false},
		{"known_200k", 200 << 10, false},
		{"chunked_98k", 98 << 10, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := bytes.Repeat([]byte("p"), tc.size)
			var gotBody []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/mcp" {
					w.Header().Set("Connection", "close")
					w.Header().Set("Location", "/mcp/")
					w.WriteHeader(http.StatusTemporaryRedirect)
					return
				}
				var err error
				gotBody, err = io.ReadAll(r.Body)
				if err != nil {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			tr := &redirectFollowingTransport{base: srv.Client().Transport}
			var body io.Reader = bytes.NewReader(payload)
			if tc.chunked {
				body = io.NopCloser(bytes.NewReader(payload))
			}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/mcp", body)
			if err != nil {
				t.Fatal(err)
			}
			if tc.chunked {
				req.ContentLength = -1
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if !bytes.Equal(gotBody, payload) {
				t.Errorf("hop 2 body len = %d, want %d matching payload", len(gotBody), len(payload))
			}
		})
	}
}

func TestRedirectFollow_NonRedirectDiscardsBufferAndDetachesBody(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		name := "known_length"
		if chunked {
			name = "chunked"
		}
		t.Run(name, func(t *testing.T) {
			payload := bytes.Repeat([]byte("s"), 200<<10)
			var capturedTee *replayBodyTee
			mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if tee, ok := req.Body.(*replayBodyTee); ok {
					capturedTee = tee
				}
				if _, err := io.Copy(io.Discard, req.Body); err != nil {
					return nil, err
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"text/event-stream"}},
					Body:       io.NopCloser(strings.NewReader("data: ok\n\n")),
					Request:    req,
				}, nil
			})
			tr := &redirectFollowingTransport{base: mock}
			var body io.Reader = bytes.NewReader(payload)
			if chunked {
				body = io.NopCloser(bytes.NewReader(payload))
			}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", body)
			if err != nil {
				t.Fatal(err)
			}
			if chunked {
				req.ContentLength = -1
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()

			if resp.Request.Body != http.NoBody {
				t.Errorf("resp.Request.Body = %T, want http.NoBody on non-redirect response", resp.Request.Body)
			}
			if chunked {
				if capturedTee == nil {
					t.Fatal("expected chunked request to use replayBodyTee")
				}
				if cap(capturedTee.buf.Bytes()) != 0 {
					t.Errorf("tee.buf retained %d bytes on non-redirect SSE response", cap(capturedTee.buf.Bytes()))
				}
			}
		})
	}
}

func TestRedirectFollow_Early401WithBlockingPipe_NoDeadlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()

	tr := &redirectFollowingTransport{base: srv.Client().Transport}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/mcp", pr)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		if err != nil {
			done <- -1
			return
		}
		_ = resp.Body.Close()
		done <- resp.StatusCode
	}()

	select {
	case code := <-done:
		if code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RoundTrip deadlocked on early 401 with blocked pipe body")
	}
}

func TestRedirectFollow_EmptyChunkedPost307(t *testing.T) {
	var hops int
	mock := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		hops++
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if len(b) != 0 {
			t.Errorf("hop %d body len = %d, want 0", hops, len(b))
		}
		if req.URL.Path == "/mcp" {
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": []string{"/mcp/"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	})

	tr := &redirectFollowingTransport{base: mock}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://backend.example.com/mcp", io.NopCloser(strings.NewReader("")))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1 // chunked empty body
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip empty chunked 307: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || hops != 2 {
		t.Errorf("got status=%d hops=%d, want 200 and 2 hops", resp.StatusCode, hops)
	}
}

func TestHandler_StripsReservedTrailersAndUpgrade(t *testing.T) {
	var gotTrailerSub, gotTrailerGroups, gotTrailerCustom, gotUpgrade string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUpgrade = r.Header.Get("Upgrade")
		_, _ = io.ReadAll(r.Body)
		gotTrailerSub = r.Trailer.Get("X-User-Sub")
		gotTrailerGroups = r.Trailer.Get("X-User-Groups")
		gotTrailerCustom = r.Trailer.Get("X-Custom-Trailer")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	h, err := Handler(upstream.URL, zap.NewNop(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), middleware.ContextSubject, "legit-user")
		ctx = context.WithValue(ctx, middleware.ContextGroups, []string{"readers"})
		middleware.RPCPeek(middleware.RPCPeekConfig{MaxBodyBytes: 64 * 1024})(h).ServeHTTP(w, r.WithContext(ctx))
	})
	srv := httptest.NewServer(wrapped)
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	rawReq := fmt.Sprintf(
		"POST /mcp HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nTrailer: X-User-Sub, X-User-Groups, X-Custom-Trailer\r\n\r\n%x\r\n%s\r\n0\r\nX-User-Sub: spoofed-admin\r\nX-User-Groups: superadmins\r\nX-Custom-Trailer: keep-me\r\n\r\n",
		addr, len(body), body,
	)
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if gotTrailerSub != "" || gotTrailerGroups != "" {
		t.Errorf("reserved trailers leaked upstream: X-User-Sub=%q X-User-Groups=%q", gotTrailerSub, gotTrailerGroups)
	}
	if gotTrailerCustom != "keep-me" {
		t.Errorf("non-reserved trailer dropped: got %q, want %q", gotTrailerCustom, "keep-me")
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "h2c")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if gotUpgrade != "" {
		t.Errorf("Upgrade header reached upstream: got %q, want empty", gotUpgrade)
	}
}
