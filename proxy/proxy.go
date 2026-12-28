package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/metrics"
	"github.com/babs/mcp-auth-proxy/v2/middleware"
	"go.uber.org/zap"
)

const (
	maxRedirects = 10
	// Cap proxied request bodies to 16 MiB at the handler boundary.
	maxProxiedBodyBytes = 16 * 1024 * 1024
	// Cap in-memory tee buffering for 307/308 redirect replay so concurrent
	// multi-megabyte POSTs cannot OOM the pod on the common no-redirect path.
	maxRedirectReplayBodyBytes = 256 * 1024
	// Fail fast when an upstream stops sending headers. Stream bodies
	// (SSE) are unaffected because this timeout only covers the headers
	// phase of the response.
	upstreamResponseHeaderTimeout = 30 * time.Second
)

var headerSepReplacer = strings.NewReplacer("_", "-", ".", "-")

// isStrippedRequestHeader reports whether header or trailer name k must be
// dropped before reaching the upstream.
func isStrippedRequestHeader(k string) bool {
	// Some CGI/WSGI upstreams fold "-" and "_" (and PHP's built-in
	// server also folds ".") into one variable, so X_User_Sub or
	// X.User.Sub can reach the application as X-User-Sub.
	name := http.CanonicalHeaderKey(headerSepReplacer.Replace(k))
	// The whole X-User-* family, including names the proxy never sets.
	_, reserved := strippedRequestHeaders[name]
	return reserved || strings.HasPrefix(name, "X-User-")
}

// sanitizeRequestHeaders strips inbound headers and chunked trailers that must
// not reach the upstream: forwarding/IP headers that could spoof client
// identity at the upstream ACL layer, the MCP client's bearer credential,
// Upgrade headers, and any X-User-* names the caller may have injected to
// impersonate a different user. Authorization is always stripped here so the
// redirect-follow hop and the first-hop Rewrite share a single source of truth
// — the operator-supplied upstream credential is re-applied on every hop AFTER
// this runs. Must be called before injectIdentityHeaders so the proxy-owned
// values are never accidentally deleted. Also called on every redirect hop to
// prevent smuggling across path transitions (H2, H9).
func sanitizeRequestHeaders(req *http.Request) {
	for k := range req.Header {
		if isStrippedRequestHeader(k) {
			delete(req.Header, k)
		}
	}
	// Scrub reserved names from chunked trailers too: RPCPeek reads small
	// JSON-RPC bodies to EOF before ReverseProxy clones the request, so
	// client trailers would otherwise reach the upstream in req.Trailer.
	for k := range req.Trailer {
		if isStrippedRequestHeader(k) {
			delete(req.Trailer, k)
		}
	}
}

// strippedRequestHeaders is keyed in canonical form.
var strippedRequestHeaders = map[string]struct{}{
	"Authorization":       {},
	"Cookie":              {},
	"Proxy-Authorization": {},
	"Upgrade":             {},
	"X-Forwarded-For":     {},
	"X-Forwarded-Host":    {},
	"X-Forwarded-Proto":   {},
	"X-Forwarded-Port":    {},
	"Forwarded":           {},
	"X-Real-Ip":           {},
	"True-Client-Ip":      {},
	"X-Original-Uri":      {},
	"X-Original-Host":     {},
}

// injectIdentityHeaders sets the proxy-owned X-User-* headers from the
// validated auth context. Must be called after sanitizeRequestHeaders.
func injectIdentityHeaders(req *http.Request) {
	if sub, ok := req.Context().Value(middleware.ContextSubject).(string); ok {
		req.Header.Set("X-User-Sub", sub)
	}
	if email, ok := req.Context().Value(middleware.ContextEmail).(string); ok {
		req.Header.Set("X-User-Email", email)
	}
	if groups, ok := req.Context().Value(middleware.ContextGroups).([]string); ok && len(groups) > 0 {
		req.Header.Set("X-User-Groups", strings.Join(groups, ","))
	}
}

// sameHost reports whether two URLs target the same host:port once
// implicit default ports (http=80, https=443) and letter case are
// normalized away. Used by the redirect-follow transport so a Location:
// that differs from the original request only in default-port form is
// recognized as same-origin (M8).
func sameHost(a, b *url.URL) bool {
	return normalizedHostPort(a) == normalizedHostPort(b)
}

func normalizedHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return host + ":" + port
}

// redirectFollowingTransport follows 307/308 redirects server-side.
// Python MCP backends (FastAPI/Starlette) redirect /mcp → /mcp/ with 307.
// MCP clients can't follow 307 on POST per HTTP spec, so the proxy handles it.
//
// upstreamAuthorization and forwardIdPToken mirror the Config fields so
// each redirect hop re-applies the upstream Authorization after
// sanitizeRequestHeaders strips it, keeping the first hop and every
// redirect hop on identical header shapes. The forwarded IdP token is
// read from the request context, which req.Clone carries across hops.
type redirectFollowingTransport struct {
	base                  http.RoundTripper
	upstreamAuthorization string
	forwardIdPToken       bool
}

// applyUpstreamAuthorization sets the upstream Authorization header
// after sanitizeRequestHeaders has stripped the client's. Exactly one
// source owns it (config refuses both): the user's IdP access token in
// forwarding mode, else the operator's static value, else none. Shared
// by the first hop and every redirect hop so they cannot drift.
func applyUpstreamAuthorization(req *http.Request, forwardIdPToken bool, static string) bool {
	if forwardIdPToken {
		if tok, ok := req.Context().Value(middleware.ContextIdPAccessToken).(string); ok && tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
			return true
		}
		return false
	}
	if static != "" {
		req.Header.Set("Authorization", static)
	}
	return false
}

// replayBodyTee wraps an unknown-length first-hop body so bytes stream straight
// to upstream while recording at most limit bytes under mu for 307/308 replay.
// Close detaches hop 1 without closing src so a fast 307 can still drain and
// replay; discardAndClose closes src without taking mu (src.Close may still
// serialize with a blocked src.Read on net/http server bodies).
type replayBodyTee struct {
	mu         sync.Mutex
	src        io.ReadCloser
	buf        bytes.Buffer
	limit      int
	overflowed bool
	eof        bool
	hopClosed  atomic.Bool
	discarded  atomic.Bool
	closeOnce  sync.Once
}

func (r *replayBodyTee) Read(p []byte) (int, error) {
	if r.hopClosed.Load() || r.discarded.Load() {
		return 0, http.ErrBodyReadAfterClose
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hopClosed.Load() || r.discarded.Load() {
		if r.discarded.Load() {
			r.buf = bytes.Buffer{}
		}
		return 0, http.ErrBodyReadAfterClose
	}
	n, err := r.src.Read(p)
	if r.discarded.Load() {
		r.buf = bytes.Buffer{}
		return n, err
	}
	if n > 0 && !r.overflowed {
		if n <= r.limit-r.buf.Len() {
			_, _ = r.buf.Write(p[:n])
		} else {
			r.buf = bytes.Buffer{}
			r.overflowed = true
		}
	}
	if errors.Is(err, io.EOF) {
		r.eof = true
	}
	return n, err
}

func (r *replayBodyTee) Close() error {
	r.hopClosed.Store(true)
	return nil
}

func (r *replayBodyTee) discardAndClose() {
	r.hopClosed.Store(true)
	r.discarded.Store(true)
	r.closeOnce.Do(func() {
		_ = r.src.Close()
	})
	if r.mu.TryLock() {
		r.buf = bytes.Buffer{}
		r.mu.Unlock()
	}
}

func (r *replayBodyTee) snapshot() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.eof && !r.overflowed {
		rem := int64(r.limit - r.buf.Len() + 1)
		data, err := io.ReadAll(io.LimitReader(r.src, rem))
		if err != nil {
			return nil, fmt.Errorf("proxy: read request body for replay: %w", err)
		}
		if len(data) > r.limit-r.buf.Len() {
			r.buf = bytes.Buffer{}
			r.overflowed = true
		} else {
			_, _ = r.buf.Write(data)
			r.eof = true
		}
	}
	if r.overflowed {
		return nil, fmt.Errorf("proxy: request body exceeds %d bytes; cannot follow redirect", r.limit)
	}
	out := bytes.Clone(r.buf.Bytes())
	if out == nil {
		out = []byte{}
	}
	r.buf = bytes.Buffer{}
	return out, nil
}

type joinedReadCloser struct {
	io.Reader
	io.Closer
}

// ValidProxiedPath rejects dot-segments (including Tomcat/Jetty ';' matrix
// parameter forms like ..;), backslashes, leading double slashes,
// percent-encoded path separators/dots, and any path escaping mountPath.
func ValidProxiedPath(u *url.URL, mountPath string) bool {
	if u == nil || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || strings.ContainsRune(u.Path, '\\') {
		return false
	}
	if raw := u.RawPath; raw != "" {
		if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
			return false
		}
		low := strings.ToLower(raw)
		if strings.Contains(low, "%2f") || strings.Contains(low, "%5c") || strings.ContainsRune(raw, '\\') {
			return false
		}
		for seg := range strings.SplitSeq(low, "/") {
			before, _, _ := strings.Cut(seg, ";")
			if before == "." || before == ".." || before == "%2e" || before == "%2e%2e" || before == ".%2e" || before == "%2e." {
				return false
			}
		}
	}
	for seg := range strings.SplitSeq(u.Path, "/") {
		before, _, _ := strings.Cut(seg, ";")
		if before == "." || before == ".." {
			return false
		}
	}
	mountPath = strings.TrimRight(mountPath, "/")
	if mountPath != "" && mountPath != "/" {
		clean := path.Clean(u.Path)
		if clean != mountPath && !strings.HasPrefix(clean, mountPath+"/") {
			return false
		}
	}
	return true
}

func (t *redirectFollowingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Shallow-copy so we never mutate the caller's Request struct and so
	// finishNoRedirect can detach resp.Request.Body without racing writeLoop.
	r0 := *req
	req = &r0

	// Known-length bodies within maxRedirectReplayBodyBytes are buffered once so
	// fast 307/308 + Connection: close replies always replay cleanly; unknown-length
	// bodies stream through replayBodyTee without up-front buffering.
	var (
		tee                   *replayBodyTee
		bodyBytes             []byte
		bodyTooLargeForReplay bool
		replacedBody          bool
	)
	if req.Body != nil && req.Body != http.NoBody {
		switch {
		case req.ContentLength > maxRedirectReplayBodyBytes:
			bodyTooLargeForReplay = true
		case req.ContentLength > 0:
			origBody := req.Body
			prefix, err := io.ReadAll(io.LimitReader(origBody, maxRedirectReplayBodyBytes+1))
			if err != nil {
				_ = origBody.Close()
				return nil, fmt.Errorf("proxy: read request body: %w", err)
			}
			if len(prefix) > maxRedirectReplayBodyBytes {
				req.Body = &joinedReadCloser{
					Reader: io.MultiReader(bytes.NewReader(prefix), origBody),
					Closer: origBody,
				}
				req.ContentLength = -1
				bodyTooLargeForReplay = true
				replacedBody = true
			} else {
				_ = origBody.Close()
				bodyBytes = prefix
				req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				req.ContentLength = int64(len(bodyBytes))
				replacedBody = true
			}
		default:
			tee = &replayBodyTee{src: req.Body, limit: maxRedirectReplayBodyBytes}
			req.Body = tee
			replacedBody = true
		}
	}

	finishNoRedirect := func(resp *http.Response) *http.Response {
		if tee != nil {
			tee.discardAndClose()
			tee = nil
		}
		if replacedBody && resp != nil && resp.Request != nil {
			rc := *resp.Request
			rc.Body = http.NoBody
			resp.Request = &rc
		}
		return resp
	}

	var lastResp *http.Response
	for i := range maxRedirects {
		// Honor client cancellation between hops so a caller that gave
		// up during a 307/308 chain doesn't cost one extra upstream RT
		// per remaining hop. The first hop is covered by the base
		// transport's own ctx check; this guard catches subsequent ones.
		if err := req.Context().Err(); err != nil {
			if tee != nil {
				tee.discardAndClose()
			}
			return nil, err
		}
		resp, err := t.base.RoundTrip(req)
		if err != nil {
			if tee != nil {
				tee.discardAndClose()
			}
			return nil, err
		}

		if resp.StatusCode != http.StatusTemporaryRedirect && resp.StatusCode != http.StatusPermanentRedirect {
			return finishNoRedirect(resp), nil
		}

		loc := resp.Header.Get("Location")
		if loc == "" {
			return finishNoRedirect(resp), nil
		}

		nextURL, err := req.URL.Parse(loc)
		if err != nil {
			return finishNoRedirect(resp), nil
		}

		// Security: only follow redirects to the same host (M8 normalized).
		if !sameHost(nextURL, req.URL) {
			return finishNoRedirect(resp), nil
		}

		// Security: reject scheme changes on redirect (H1). An https→http
		// downgrade would replay identity headers over cleartext.
		if nextURL.Scheme != req.URL.Scheme {
			return finishNoRedirect(resp), nil
		}

		// On the last hop, drop the upstream redirect response and
		// synthesize a 502 below (L9). Returning the 307/308 verbatim
		// would push a `Location:` header to the MCP client that points
		// into an upstream redirect loop, which is worse than admitting
		// the upstream is misbehaving.
		if i == maxRedirects-1 {
			if tee != nil {
				tee.discardAndClose()
			}
			_ = resp.Body.Close()
			lastResp = resp
			break
		}

		// First 307/308: materialize the tee'd body if within the replay cap.
		if bodyTooLargeForReplay {
			if tee != nil {
				tee.discardAndClose()
			}
			_ = resp.Body.Close()
			return nil, fmt.Errorf("proxy: request body exceeds %d bytes; cannot follow redirect", maxRedirectReplayBodyBytes)
		}
		if bodyBytes == nil && tee != nil {
			var err error
			bodyBytes, err = tee.snapshot()
			tee.discardAndClose()
			tee = nil
			if err != nil {
				_ = resp.Body.Close()
				return nil, err
			}
		}

		_ = resp.Body.Close()
		req = req.Clone(req.Context())
		req.URL = nextURL
		// Re-sanitize and re-inject on every hop so a compromised upstream
		// cannot smuggle forwarding headers or inject X-User-* across path
		// transitions via redirect chains (H9).
		sanitizeRequestHeaders(req)
		injectIdentityHeaders(req)
		// sanitizeRequestHeaders just stripped Authorization: re-apply.
		applyUpstreamAuthorization(req, t.forwardIdPToken, t.upstreamAuthorization)
		if bodyBytes != nil {
			if len(bodyBytes) == 0 {
				req.Body = http.NoBody
				req.ContentLength = 0
			} else {
				req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				req.ContentLength = int64(len(bodyBytes))
			}
			req.TransferEncoding = nil
		}
	}

	// Exhausted the hop budget (L9). Synthesize a 502 with a generic
	// JSON body. The prior behavior of echoing the last 307/308 leaked
	// upstream internals (Location: into a redirect loop) to the MCP
	// client; a plain 502 tells the client "upstream is broken, give up"
	// which matches what an observer-safe reverse proxy should say.
	if lastResp != nil {
		body := []byte(`{"error":"bad_gateway","error_description":"too many upstream redirects"}`)
		hdr := http.Header{}
		hdr.Set("Content-Type", "application/json")
		hdr.Set("Content-Length", strconv.Itoa(len(body)))
		return &http.Response{
			Status:        "502 Bad Gateway",
			StatusCode:    http.StatusBadGateway,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        hdr,
			Body:          io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	}
	return nil, fmt.Errorf("proxy: too many redirects (max %d)", maxRedirects)
}

// discoverFallbackBody is the legacy-style JSON-RPC error a dual-era
// client reads as "fall back to initialize".
const discoverFallbackBody = `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request: upstream does not support server/discover"}}`

// rewriteDiscoverFailure turns an upstream 5xx on a POST server/discover
// into a 400: the spec defines the legacy fallback on a 4xx only, and
// spec-strict clients treat a 5xx probe answer as a hard failure.
func rewriteDiscoverFailure(resp *http.Response) {
	req := resp.Request
	if req.Method != http.MethodPost || resp.StatusCode < 500 || resp.StatusCode > 599 {
		return
	}
	method, _ := req.Context().Value(middleware.ContextRPCMethod).(string)
	if method == "" {
		method = req.Header.Get("Mcp-Method")
	}
	if method != "server/discover" {
		return
	}
	// Nil when ACCESS_LOG_SKIP_RE matched.
	if rec := middleware.LogRecordFromContext(req.Context()); rec != nil {
		rec.UpstreamStatus = resp.StatusCode
	}
	// Closed, not drained: a slow-dripping body would hang the request.
	_ = resp.Body.Close()
	resp.Header = http.Header{
		"Content-Type":   {"application/json"},
		"Content-Length": {strconv.Itoa(len(discoverFallbackBody))},
	}
	resp.Trailer = nil
	resp.TransferEncoding = nil
	resp.ContentLength = int64(len(discoverFallbackBody))
	resp.StatusCode = http.StatusBadRequest
	resp.Status = "400 Bad Request"
	resp.Body = io.NopCloser(strings.NewReader(discoverFallbackBody))
}

// consentCookieNames mirrors handlers.ConsentCookieName* and FlowCookieName*
// so an upstream MCP backend sharing this origin cannot fixate or clobber
// the proxy's browser-binding cookies via Set-Cookie.
var consentCookieNames = []string{"__Host-mcp_consent", "mcp_consent", "__Host-mcp_flow", "mcp_flow"}

// stripConsentCookies drops any upstream Set-Cookie targeting the
// proxy's browser-binding cookies while leaving unrelated upstream cookies
// intact.
func stripConsentCookies(h http.Header) {
	raw := h.Values("Set-Cookie")
	if len(raw) == 0 {
		return
	}
	kept := make([]string, 0, len(raw))
	for _, v := range raw {
		name, _, _ := strings.Cut(v, "=")
		name = strings.TrimSpace(name)
		blocked := false
		for _, reserved := range consentCookieNames {
			if strings.EqualFold(name, reserved) {
				blocked = true
				break
			}
		}
		if !blocked {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		h.Del("Set-Cookie")
		return
	}
	h["Set-Cookie"] = kept
}

// Config holds optional settings for the reverse-proxy Handler.
type Config struct {
	// UpstreamAuthorization, when non-empty, is set verbatim as the
	// Authorization header on every request forwarded to the upstream
	// MCP backend (and re-applied on every 307/308 redirect hop). The
	// operator provides the full header value including the scheme,
	// e.g. "Bearer s3cr3t" or "Basic dXNlcjpwYXNz". When empty and
	// ForwardIdPToken is off, no Authorization header is sent: Rewrite
	// has already stripped the MCP client's own, so the upstream sees the
	// request un-authenticated at the HTTP layer and must rely on the
	// proxy-injected X-User-* identity headers.
	UpstreamAuthorization string

	// ForwardIdPToken (UPSTREAM_FORWARD_IDP_TOKEN) sets the user's IdP
	// access token, handed over by the auth middleware, as
	// `Authorization: Bearer` on every request and redirect hop to the
	// upstream. Mutually exclusive with UpstreamAuthorization (config
	// refuses both). The client's Authorization header is still stripped:
	// the upstream receives a different token there, issued by the IdP.
	ForwardIdPToken bool

	// ResponseHeaderTimeoutOverride, when non-zero, replaces the
	// 30s upstreamResponseHeaderTimeout default. Test-only knob —
	// production callers leave this at zero. Documented on the
	// Config struct rather than via a package-level variable so
	// the override is scoped to a single Handler instance and
	// cannot leak into another test running in parallel.
	ResponseHeaderTimeoutOverride time.Duration
}

// Handler returns a reverse proxy to the upstream MCP server.
// It strips the Authorization header and injects user identity headers.
// FlushInterval=-1 ensures SSE and chunked streaming work correctly.
func Handler(upstreamURL string, logger *zap.Logger, cfg Config) (http.Handler, error) {
	target, err := url.Parse(upstreamURL)
	if err != nil {
		return nil, err
	}

	// Clone DefaultTransport so ResponseHeaderTimeout is applied without
	// mutating the package-level default. Header timeout fails fast on a
	// wedged upstream; it does NOT cover the response body, so SSE and
	// chunked streams remain uncapped.
	//
	// Two-value assert: a future caller (or test harness) may have
	// swapped DefaultTransport for a non-*http.Transport. Falling back
	// to a fresh *http.Transport keeps startup loud-but-functional
	// instead of panicking.
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	if ok {
		baseTransport = baseTransport.Clone()
	} else {
		baseTransport = &http.Transport{}
	}
	baseTransport.ResponseHeaderTimeout = upstreamResponseHeaderTimeout
	if cfg.ResponseHeaderTimeoutOverride > 0 {
		baseTransport.ResponseHeaderTimeout = cfg.ResponseHeaderTimeoutOverride
	}

	rp := &httputil.ReverseProxy{
		// Rewrite (vs Director) is used intentionally: Director causes
		// httputil.ReverseProxy to append X-Forwarded-For with the client IP
		// after the Director returns, undermining our header sanitisation.
		// Rewrite does not add any forwarding headers automatically.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.Host = target.Host
			// Path is forwarded verbatim: the router ensures the inbound
			// path sits under the UPSTREAM_MCP_URL mount (path on
			// upstream ≡ path on proxy). The upstream and the client
			// see the same URL path.

			// Strip forwarding and caller-supplied identity headers before
			// injecting the proxy-owned values from the validated auth context.
			sanitizeRequestHeaders(pr.Out)
			injectIdentityHeaders(pr.Out)

			// Security: don't leak the MCP client's internal token to
			// upstream. The Del must happen BEFORE the optional
			// UPSTREAM_AUTHORIZATION injection below so the operator-
			// configured value is not accidentally clobbered.
			pr.Out.Header.Del("Authorization")
			if applyUpstreamAuthorization(pr.Out, cfg.ForwardIdPToken, cfg.UpstreamAuthorization) {
				metrics.UpstreamIdPTokenForwarded.Inc()
			}
		},
		// Python backends redirect /mcp → /mcp/ with 307; follow it server-side
		Transport:     &redirectFollowingTransport{base: baseTransport, upstreamAuthorization: cfg.UpstreamAuthorization, forwardIdPToken: cfg.ForwardIdPToken},
		FlushInterval: -1, // Immediate flush for SSE/streaming
		// Never returns an error: that would route to ErrorHandler and
		// turn the answer into a 502.
		ModifyResponse: func(resp *http.Response) error {
			rewriteDiscoverFailure(resp)
			stripConsentCookies(resp.Header)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("proxy_error", zap.Error(err))
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}

	// Cap proxied request bodies. Applies only when a body is present;
	// GET/SSE requests pass through untouched. Prevents an authenticated
	// client from forcing the redirect-follow transport to buffer an
	// unbounded amount of memory during body replay.
	mountPath := strings.TrimRight(target.Path, "/")
	capped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ValidProxiedPath(r.URL, mountPath) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_request","error_description":"invalid request path"}`))
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, maxProxiedBodyBytes)
		}
		rp.ServeHTTP(w, r)
	})

	return capped, nil
}
