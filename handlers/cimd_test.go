package handlers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/config"
	"github.com/babs/mcp-auth-proxy/v2/metrics"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// cimdBodyMarker is planted in document bodies; it must never reach an error message or a log.
const cimdBodyMarker = "SECRET-FROM-BODY"

var cimdAllResults = []cimdResult{cimdOK, cimdURLInvalid, cimdHostNotAllowed, cimdSSRFBlocked, cimdFetchError, cimdTooLarge, cimdDocInvalid, cimdAuthMethodUnsupported}

func cimdFetchTotal() float64 {
	var sum float64
	for _, r := range cimdAllResults {
		sum += testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues(string(r)))
	}
	return sum
}

// MAP-002-AC4
func TestValidateCIMDClientID(t *testing.T) {
	cases := []struct {
		id string
		ok bool
	}{
		{"http://h/x", false},
		{"https://h", false},
		{"https://h/../x", false},
		{"https://h/./x", false},
		{"https://h/%2e%2e/x", false},
		{"https://h/x#f", false},
		{"https://h/x#", false},
		{"https://h/x?y", false},
		{"https://h/x?", false},
		{"https://u@h/x", false},
		{"https://127.0.0.1/x", false},
		{"https://[::1]/x", false},
		{"https://10.0.0.1/x", false},
		{"https:h/x", false},
		{"https:///x", false},
		{"https://*.example.com/c.json", false},
		{"https://<b>x</b>.example.com/c.json", false},
		{"https://a..b/c", false},
		{"https://-h/c", false},
		{"https://" + strings.Repeat("a", 64) + ".example.com/c", false},
		{"https://h/a b", false},
		{"https://h/caf\u00e9.json", false},
		{"HTTPS://h/x", false},
		{"https://h.example.com/a%20b", true},
		{"https://h.example.com/%7Euser/c.json", true},
		{"https://h.example.com/", true},
		{"https://h.example.com/client.json", true},
		{"https://h.example.com:8443/c.json", true},
		{"https://redis/c.json", false},
		{"https://kubernetes./c.json", false},
		{"https://localhost/c.json", false},
		{"https://App.Example.com/c.json", true},
		{"https://" + strings.Repeat("a", 63) + ".example.com/c", true},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			u, err := validateCIMDClientID(tc.id)
			if tc.ok {
				if err != nil || u == nil {
					t.Fatalf("want accepted, got %v", err)
				}
				return
			}
			if err == nil || err.Result != cimdURLInvalid || u != nil {
				t.Fatalf("want *cimdError{url_invalid}, got %#v (url %v)", err, u)
			}
		})
	}
}

// MAP-002-AC4: the authority is bounded before it reaches a log line.
func TestValidateCIMDClientID_HostLength(t *testing.T) {
	label := strings.Repeat("a", 63)
	longest := strings.Join([]string{label, label, label, strings.Repeat("a", 61)}, ".") // 253 bytes
	if _, err := validateCIMDClientID("https://" + longest + ":65535/c"); err != nil {
		t.Fatalf("253-byte name with the longest port: want accepted, got %v", err)
	}
	if _, err := validateCIMDClientID("https://" + strings.Repeat("a", 300) + "/c"); err == nil || err.Result != cimdURLInvalid {
		t.Fatalf("300-byte host: want url_invalid, got %v", err)
	}
}

func TestNewCIMDResolver_Transport(t *testing.T) {
	tr := NewCIMDResolver(zap.NewNop(), config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, config.CIMDHostAllowlist{}, CIMDResolverOptions{}).client.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Error("Proxy set: the dial guard would see the proxy, not the destination")
	}
	if tr.MaxResponseHeaderBytes != 16<<10 {
		t.Errorf("MaxResponseHeaderBytes = %d, want %d", tr.MaxResponseHeaderBytes, 16<<10)
	}
	if !tr.DisableCompression {
		t.Error("DisableCompression = false, want true")
	}
}

// MAP-002-AC5
func TestCIMDRejectSpecialPurpose(t *testing.T) {
	cases := []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"192.0.2.1", false},
		{"198.18.0.1", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"0.0.0.0", false},
		{"192.31.196.1", false}, // AS112-v4
		{"192.52.193.1", false}, // AMT
		{"192.175.48.1", false}, // Direct Delegation AS112
		{"::", false},
		{"::1", false},
		{"fd00::1", false},
		{"fe80::1", false},
		{"fe80::1%eth0", false},
		{"2001:db8::1", false},
		{"2620:4f:8000::1", false}, // Direct Delegation AS112 v6
		{"3fff::1", false},         // documentation, RFC 9637
		{"5f00::1", false},         // SRv6 SIDs, RFC 9602
		{"100:0:0:1::1", false},    // Dummy IPv6 Prefix, RFC 9780
		{"::ffff:127.0.0.1", false},
		{"64:ff9b::a00:1", false},        // NAT64 of 10.0.0.1
		{"64:ff9b:1::a9fe:a9fe", false},  // local-use NAT64 (RFC 8215), not globally reachable
		{"64:ff9b:1:808:8:800::", false}, // same block, public 8.8.8.8 in its RFC 6052 /48 layout
		{"2002:7f00:1::1", false},        // 6to4 of 127.0.0.1
		{"8.8.8.8", true},
		{"2606:4700::1111", true},
		{"64:ff9b::808:808", true}, // NAT64 of 8.8.8.8
		{"2002:808:808::1", true},  // 6to4 of 8.8.8.8
		// Neighbours on both sides of each special-purpose boundary, so a
		// prefix typed one bit too wide in either direction fails here.
		{"192.31.195.1", true},
		{"192.31.197.1", true},
		{"192.52.192.1", true},
		{"192.52.194.1", true},
		{"192.175.47.1", true},
		{"192.175.49.1", true},
		{"2620:4f:7fff::1", true},
		{"2620:4f:8001::1", true},
		{"3ffe:ffff::1", true},
		{"3fff:1000::1", true},
		{"5eff:ffff::1", true},
		{"5f01::1", true},
		{"6000::1", true}, // further out, past the 5f00::/16 block
		{"100:0:0:2::1", true},
	}
	for _, tc := range cases {
		t.Run(tc.addr, func(t *testing.T) {
			err := cimdRejectSpecialPurpose(netip.MustParseAddr(tc.addr))
			if tc.ok && err != nil {
				t.Fatalf("want accepted, got %v", err)
			}
			if !tc.ok && !errors.Is(err, errCIMDBlockedAddress) {
				t.Fatalf("want errCIMDBlockedAddress, got %v", err)
			}
		})
	}
}

// cimdURL rewrites the httptest address to a hostname: an IP literal
// client_id is refused before any dial, and the guard must see the
// address the name resolves to.
func cimdURL(t *testing.T, srv *httptest.Server, path string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	return "https://cimd.test.invalid:" + port + path
}

// trustTestServer trusts the httptest certificate. It names example.com,
// not localhost, so verification runs against that name while the dial
// still goes to the resolved loopback address.
func trustTestServer(srv *httptest.Server) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "example.com"}
}

func allowLoopbackDial(netip.Addr) error { return nil }

// newTestCIMDResolver admits the loopback dial; the production guard is
// exercised by TestCIMDResolve_DefaultGuardBlocksLoopback.
func newTestCIMDResolver(t *testing.T, srv *httptest.Server, allow string) *CIMDResolver {
	t.Helper()
	return NewCIMDResolver(zap.NewNop(), config.RedirectAllowlist{}, mustWebAllowlist(t, allow), config.CIMDHostAllowlist{},
		CIMDResolverOptions{DialGuardOverride: allowLoopbackDial, TLSClientConfigOverride: trustTestServer(srv), ResolveHostOverride: "127.0.0.1"})
}

func assertCIMDResult(t *testing.T, ce *cimdError, want cimdResult, before, beforeTotal float64) *cimdError {
	t.Helper()
	if ce == nil {
		t.Fatalf("want *cimdError{%s}, got nil", want)
	}
	if ce.Result != want {
		t.Fatalf("result = %q, want %q (%v)", ce.Result, want, ce)
	}
	if got := testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues(string(want))) - before; got != 1 {
		t.Errorf("cimd_fetch{%s} delta = %v, want 1", want, got)
	}
	if got := cimdFetchTotal() - beforeTotal; got != 1 {
		t.Errorf("cimd_fetch total delta = %v, want 1", got)
	}
	if strings.Contains(ce.Error(), "client.json") {
		t.Errorf("error echoes the client_id URL: %v", ce)
	}
	if strings.Contains(ce.Error(), cimdBodyMarker) {
		t.Errorf("error echoes document content: %v", ce)
	}
	return ce
}

// MAP-002-AC5
func TestCIMDResolve_DefaultGuardBlocksLoopback(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	r := NewCIMDResolver(zap.NewNop(), config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, config.CIMDHostAllowlist{}, CIMDResolverOptions{TLSClientConfigOverride: trustTestServer(srv), ResolveHostOverride: "127.0.0.1"})
	before, beforeTotal := testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues(string(cimdSSRFBlocked))), cimdFetchTotal()

	client, ce := r.Resolve(context.Background(), cimdURL(t, srv, "/client.json"), "https://proxy.example")
	if client != nil {
		t.Fatalf("want nil client, got %+v", client)
	}
	assertCIMDResult(t, ce, cimdSSRFBlocked, before, beforeTotal)
	if !errors.Is(ce, errCIMDBlockedAddress) {
		t.Errorf("want errCIMDBlockedAddress through the chain, got %v", ce)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("server received %d requests, want 0: the guard must run before the connection", n)
	}
}

// MAP-002-AC5: IPv4 embedded in IPv6 is refused by the production
// transport's dial hook, not only by the table it calls.
func TestCIMDResolve_DialHookUnwrapsEmbeddedIPv4(t *testing.T) {
	tr := NewCIMDResolver(zap.NewNop(), config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, config.CIMDHostAllowlist{}, CIMDResolverOptions{}).client.Transport.(*http.Transport)
	for _, addr := range []string{
		"[::ffff:10.0.0.1]:443",    // IPv4-mapped
		"[64:ff9b::7f00:1]:443",    // NAT64 well-known prefix -> 127.0.0.1
		"[64:ff9b:1::808:808]:443", // NAT64 local-use, blocked whole
		"[2002:c0a8:101::1]:443",   // 6to4 -> 192.168.1.1
	} {
		conn, err := tr.DialContext(context.Background(), "tcp", addr)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, errCIMDBlockedAddress) {
			t.Errorf("dial %s: want errCIMDBlockedAddress, got %v", addr, err)
		}
	}
}

// MAP-002-AC7: CIMD_ALLOWED_HOSTS is judged before any network activity;
// an allowed host (entry matched case-insensitively) reaches the fetch.
func TestCIMDResolve_HostAllowlist(t *testing.T) {
	var hits atomic.Int32
	var clientID string
	// Echoes the requested URL as client_id, so a differently-cased host
	// still yields a byte-equal document.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":` + jsonStr("https://"+r.Host+r.URL.Path) + `,"redirect_uris":["https://app.example/cb"]}`))
	}))
	defer srv.Close()
	clientID = cimdURL(t, srv, "/client.json")
	resolver := func(t *testing.T, raw string) *CIMDResolver {
		t.Helper()
		hosts, err := config.ParseCIMDHostAllowlist(raw)
		if err != nil {
			t.Fatal(err)
		}
		return NewCIMDResolver(zap.NewNop(), config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, hosts,
			CIMDResolverOptions{DialGuardOverride: allowLoopbackDial, TLSClientConfigOverride: trustTestServer(srv), ResolveHostOverride: "127.0.0.1"})
	}

	for _, tc := range []struct {
		name, hosts, clientID string
	}{
		{"glob refuses another domain", "*.example.com", "https://example.org/c.json"},
		{"glob refuses the apex", "*.example.com", "https://example.com/c.json"},
		{"exact refuses a subdomain", "example.com", "https://app.example.com/c.json"},
		{"glob refuses the document host", "*.example.com", clientID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			before, beforeTotal := testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues(string(cimdHostNotAllowed))), cimdFetchTotal()
			client, ce := resolver(t, tc.hosts).Resolve(context.Background(), tc.clientID, "https://proxy.example")
			if client != nil {
				t.Fatalf("want nil client, got %+v", client)
			}
			ce = assertCIMDResult(t, ce, cimdHostNotAllowed, before, beforeTotal)
			if ce.Desc != "client_id host is not allowed by the operator" {
				t.Errorf("description = %q", ce.Desc)
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("document server hits = %d, want 0: the allowlist runs before the fetch", n)
			}
		})
	}

	t.Run("exact entry matches case-insensitively and fetches", func(t *testing.T) {
		hits.Store(0)
		before := testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues("ok"))
		upper := strings.Replace(clientID, "https://cimd.test.invalid:", "https://CIMD.TEST.INVALID:", 1)
		client, ce := resolver(t, "*.example.com, Cimd.Test.Invalid").Resolve(context.Background(), upper, "https://proxy.example")
		if ce != nil {
			t.Fatalf("Resolve: %v", ce)
		}
		if client.ID != upper || hits.Load() != 1 {
			t.Errorf("client %q, hits %d; want %q and 1 fetch", client.ID, hits.Load(), upper)
		}
		if got := testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues("ok")) - before; got != 1 {
			t.Errorf("cimd_fetch{ok} delta = %v, want 1", got)
		}
	})
}

// MAP-002-AC3
func TestCIMDResolve(t *testing.T) {
	const audience = "https://proxy.example"
	validDoc := func(id string) string {
		return `{"client_id":` + jsonStr(id) + `,"client_name":"Example","redirect_uris":["https://app.example/cb","http://127.0.0.1:8080/cb"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"unknown_member":1}`
	}
	cases := []struct {
		name        string
		body        func(id string) string
		status      int
		contentType string
		headerPad   int
		allow       string
		want        cimdResult
		wantHits    int32
		wantDescHas string
	}{
		{name: "valid document", body: validDoc, want: cimdOK},
		{name: "document under REDIRECT_URIS_ALLOWLIST", allow: "https://app.example/cb,http://127.0.0.1/cb",
			body: validDoc, want: cimdOK},
		{name: "client_id trailing slash", body: func(id string) string { return validDoc(id + "/") }, want: cimdDocInvalid},
		{name: "client_id host case", body: func(id string) string {
			return validDoc(strings.Replace(id, "cimd.test.invalid", "CIMD.TEST.INVALID", 1))
		}, want: cimdDocInvalid},
		{name: "empty redirect_uris", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":[]}`
		}, want: cimdDocInvalid},
		{name: "missing redirect_uris", body: func(id string) string { return `{"client_id":` + jsonStr(id) + `}` }, want: cimdDocInvalid},
		{name: "twenty redirect_uris accepted", body: func(id string) string {
			uris := make([]string, config.DefaultMaxRedirectURIs)
			for i := range uris {
				uris[i] = fmt.Sprintf(`"https://a.example/%d"`, i+1)
			}
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":[` + strings.Join(uris, ",") + `]}`
		}, want: cimdOK},
		{name: "twenty-one redirect_uris rejected", body: func(id string) string {
			uris := make([]string, config.DefaultMaxRedirectURIs+1)
			for i := range uris {
				uris[i] = fmt.Sprintf(`"https://a.example/%d"`, i+1)
			}
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":[` + strings.Join(uris, ",") + `]}`
		}, want: cimdDocInvalid},
		{name: "redirect_uri http non-loopback", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["http://app.example/cb"]}`
		}, want: cimdDocInvalid},
		{name: "redirect_uri malformed", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://` + cimdBodyMarker + `.example/%zz"]}`
		}, want: cimdDocInvalid},
		{name: "redirect_uri custom scheme without REDIRECT_URIS_EXTRA", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["com.example.app:/cb"]}`
		}, want: cimdDocInvalid},
		{name: "redirect_uri not in REDIRECT_URIS_ALLOWLIST", allow: "https://app.example/cb", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://evil.example/cb"]}`
		}, want: cimdDocInvalid},
		{name: "client_secret_basic", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"client_secret_basic"}`
		}, want: cimdDocInvalid},
		{name: "private_key_jwt", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt"}`
		}, want: cimdAuthMethodUnsupported},
		{name: "client_secret present", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_secret":"s"}`
		}, want: cimdDocInvalid},
		{name: "client_secret_expires_at present", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_secret_expires_at":0}`
		}, want: cimdDocInvalid},
		{name: "client_secret null is absent", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_secret":null}`
		}, want: cimdOK},
		{name: "grant_types implicit", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"grant_types":["implicit"]}`
		}, want: cimdDocInvalid},
		{name: "grant_types empty", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"grant_types":[]}`
		}, want: cimdDocInvalid},
		{name: "client_name too long", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_name":"` + strings.Repeat("a", maxClientNameLength+1) + `"}`
		}, want: cimdDocInvalid},
		{name: "client_name control byte", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_name":"a\nb"}`
		}, want: cimdDocInvalid},
		{name: "client_name bidi override, JSON escape", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_name":"Claude Desktop\u202e"}`
		}, want: cimdDocInvalid},
		{name: "client_name bidi isolate, raw UTF-8", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_name":"a` + "\u2066" + `b"}`
		}, want: cimdDocInvalid},
		{name: "client_name comma", body: func(id string) string {
			return `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_name":"a,b"}`
		}, want: cimdDocInvalid},
		{name: "body one byte over the cap", wantDescHas: "exceeds the size cap", body: func(id string) string {
			head := `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_name":"`
			tail := `"}`
			return head + strings.Repeat("a", cimdMaxBodyBytes+1-len(head)-len(tail)) + tail
		}, want: cimdTooLarge},
		{name: "body at the cap is read", body: func(id string) string {
			head := `{"client_id":` + jsonStr(id) + `,"redirect_uris":["https://app.example/cb"],"client_name":"`
			tail := `"}`
			return head + strings.Repeat("a", cimdMaxBodyBytes-len(head)-len(tail)) + tail
		}, want: cimdDocInvalid}, // a name filling the cap fails the length rule, not the size cap
		{name: "20 KiB response header", body: validDoc, headerPad: 20 << 10, want: cimdFetchError},
		{name: "text/html", body: validDoc, contentType: "text/html; charset=utf-8", want: cimdFetchError},
		{name: "application/problem+json accepted", body: validDoc, contentType: "application/problem+json", want: cimdOK},
		{name: "missing content-type", body: validDoc, contentType: "-", want: cimdFetchError},
		{name: "HTTP 301", body: validDoc, status: http.StatusMovedPermanently, want: cimdFetchError, wantHits: 1},
		{name: "HTTP 404", body: validDoc, status: http.StatusNotFound, want: cimdFetchError},
		{name: "trailing JSON data", body: func(id string) string { return validDoc(id) + ` {}` }, want: cimdDocInvalid},
		{name: "not an object", body: func(string) string { return `[]` }, want: cimdDocInvalid},
		{name: "malformed JSON", body: func(string) string { return `{` }, want: cimdDocInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			var clientID, srvURL string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.URL.Path == "/other.json" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(validDoc(clientID)))
					return
				}
				switch tc.contentType {
				case "":
					w.Header().Set("Content-Type", "application/json")
				case "-":
				default:
					w.Header().Set("Content-Type", tc.contentType)
				}
				if tc.headerPad > 0 {
					w.Header().Set("X-Pad", strings.Repeat("a", tc.headerPad))
				}
				if tc.status == http.StatusMovedPermanently {
					// Same server, valid document: a followed redirect shows as 2 hits and ok.
					w.Header().Set("Location", srvURL+"/other.json")
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = w.Write([]byte(tc.body(clientID)))
			}))
			defer srv.Close()
			clientID = cimdURL(t, srv, "/client.json")
			srvURL = srv.URL
			r := newTestCIMDResolver(t, srv, tc.allow)
			before, beforeTotal := testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues(string(tc.want))), cimdFetchTotal()

			client, ce := r.Resolve(context.Background(), clientID, audience)

			wantHits := tc.wantHits
			if wantHits == 0 {
				wantHits = 1
			}
			if n := hits.Load(); n != wantHits {
				t.Errorf("server hits = %d, want %d", n, wantHits)
			}
			if tc.want != cimdOK {
				if client != nil {
					t.Errorf("want nil client, got %+v", client)
				}
				assertCIMDResult(t, ce, tc.want, before, beforeTotal)
				if tc.wantDescHas != "" && !strings.Contains(ce.Desc, tc.wantDescHas) {
					t.Errorf("Desc = %q, want it to name %q", ce.Desc, tc.wantDescHas)
				}
				return
			}
			if ce != nil {
				t.Fatalf("Resolve: %v", ce)
			}
			if got := testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues("ok")) - before; got != 1 {
				t.Errorf("cimd_fetch{ok} delta = %v, want 1", got)
			}
			if got := cimdFetchTotal() - beforeTotal; got != 1 {
				t.Errorf("cimd_fetch total delta = %v, want 1", got)
			}
			var doc cimdDocument
			if err := json.Unmarshal([]byte(tc.body(clientID)), &doc); err != nil {
				t.Fatal(err)
			}
			if client.ID != clientID || client.ClientName != doc.ClientName || strings.Join(client.RedirectURIs, " ") != strings.Join(doc.RedirectURIs, " ") {
				t.Errorf("client = %+v, want ID %q name %q redirect_uris %q", client, clientID, doc.ClientName, doc.RedirectURIs)
			}
			if client.Typ != token.PurposeClient || client.Audience != audience || !client.ExpiresAt.IsZero() {
				t.Errorf("client = %+v, want typ %q aud %q and zero ExpiresAt", client, token.PurposeClient, audience)
			}
			if clientExpired(client) {
				t.Error("CIMD client must never expire")
			}
		})
	}
}

// Full semaphore: refused without a request; drained: served.
func TestCIMDResolve_CapacityExhausted(t *testing.T) {
	var hits atomic.Int32
	var clientID string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":` + jsonStr(clientID) + `,"redirect_uris":["https://app.example/cb"]}`))
	}))
	defer srv.Close()
	clientID = cimdURL(t, srv, "/client.json")
	r := newTestCIMDResolver(t, srv, "")
	for range cap(r.sem) {
		r.sem <- struct{}{}
	}
	before, beforeTotal := testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues(string(cimdFetchError))), cimdFetchTotal()
	_, ce := r.Resolve(context.Background(), clientID, "https://proxy.example")
	assertCIMDResult(t, ce, cimdFetchError, before, beforeTotal)
	if !errors.Is(ce, errCIMDCapacity) {
		t.Errorf("want errCIMDCapacity as the cause, got %v", ce)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("server hits = %d, want 0", n)
	}
	for range cap(r.sem) {
		<-r.sem
	}
	if _, ce := r.Resolve(context.Background(), clientID, "https://proxy.example"); ce != nil {
		t.Fatalf("after drain: %v", ce)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("server hits = %d, want 1", n)
	}
	if n := len(r.sem); n != 0 {
		t.Fatalf("semaphore holds %d slot(s) after a served fetch, want 0: the slot leaked", n)
	}
}

// A host that is not a hostname is refused before the host is recorded
// for the log and before any lookup or dial: the WARN carries
// reason=url_invalid and an empty client_id_host, never the raw bytes.
func TestCIMDResolve_NonHostnameRefusedBeforeLog(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	dialed := false
	r := NewCIMDResolver(zap.New(core), config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, config.CIMDHostAllowlist{},
		CIMDResolverOptions{DialGuardOverride: func(netip.Addr) error { dialed = true; return nil }})
	_, ce := r.Resolve(context.Background(), "https://ex\u00e4mple.invalid/c", "https://proxy.example")
	if ce == nil || ce.Result != cimdURLInvalid {
		t.Fatalf("want url_invalid, got %v", ce)
	}
	entries := logs.FilterMessage("cimd_resolve_failed").All()
	if len(entries) != 1 {
		t.Fatalf("want 1 cimd_resolve_failed entry, got %d", len(entries))
	}
	if ctx := entries[0].ContextMap(); ctx["client_id_host"] != "" || ctx["reason"] != string(cimdURLInvalid) {
		t.Errorf("log fields = %v, want empty client_id_host and reason url_invalid: the host is judged before it is recorded", ctx)
	}
	if dialed {
		t.Error("a dial was attempted")
	}
}

// The logged cause is clamped: a metadata host answering with a 12 KiB
// Content-Type must not land 12 KiB in the WARN line.
func TestCIMDResolve_LogCauseClamped(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/"+strings.Repeat("a", 12<<10))
	}))
	defer srv.Close()
	core, logs := observer.New(zap.WarnLevel)
	r := newTestCIMDResolver(t, srv, "")
	r.logger = zap.New(core)
	_, ce := r.Resolve(context.Background(), cimdURL(t, srv, "/client.json"), "https://proxy.example")
	if ce == nil || ce.Result != cimdFetchError {
		t.Fatalf("want fetch_error, got %v", ce)
	}
	entries := logs.FilterMessage("cimd_resolve_failed").All()
	if len(entries) != 1 {
		t.Fatalf("want 1 cimd_resolve_failed entry, got %d", len(entries))
	}
	got, _ := entries[0].ContextMap()["error"].(string)
	if got == "" || len(got) > 200 {
		t.Errorf("error field length = %d, want 1..200: %q", len(got), got[:min(len(got), 60)])
	}
}

// TestCIMDResolve_PrivateKeyJWTDescription pins the error_description
// clients are told to act on.
func TestCIMDResolve_PrivateKeyJWTDescription(t *testing.T) {
	_, ce := parseCIMDDocument([]byte(`{"client_id":"https://h/c","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt"}`), "https://h/c", config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, 0)
	if ce == nil || ce.Result != cimdAuthMethodUnsupported || ce.Desc != "private_key_jwt not supported, use none" {
		t.Fatalf("got %#v", ce)
	}
}

// TestCIMDResolve_MaxRedirectURIs verifies that SetMaxRedirectURIs propagates
// the configured cap to document validation and restores the default on <= 0.
func TestCIMDResolve_MaxRedirectURIs(t *testing.T) {
	makeDoc := func(id string, n int) string {
		uris := make([]string, n)
		for i := range uris {
			uris[i] = fmt.Sprintf(`"https://a.example/%d"`, i+1)
		}
		return `{"client_id":` + jsonStr(id) + `,"redirect_uris":[` + strings.Join(uris, ",") + `]}`
	}
	var count int
	var clientID string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(makeDoc(clientID, count)))
	}))
	defer srv.Close()
	clientID = cimdURL(t, srv, "/client.json")

	r := newTestCIMDResolver(t, srv, "")
	r.SetMaxRedirectURIs(3)
	if r.MaxRedirectURIs() != 3 {
		t.Fatalf("MaxRedirectURIs() = %d, want 3", r.MaxRedirectURIs())
	}

	count = 3
	if _, ce := r.Resolve(context.Background(), clientID, "https://proxy.example"); ce != nil {
		t.Fatalf("3 URIs under cap 3: unexpected error %v", ce)
	}
	count = 4
	if _, ce := r.Resolve(context.Background(), clientID, "https://proxy.example"); ce == nil || ce.Result != cimdDocInvalid {
		t.Fatalf("4 URIs under cap 3: got %v, want cimdDocInvalid", ce)
	}

	r.SetMaxRedirectURIs(0)
	if r.MaxRedirectURIs() != config.DefaultMaxRedirectURIs {
		t.Fatalf("MaxRedirectURIs() after 0 = %d, want %d", r.MaxRedirectURIs(), config.DefaultMaxRedirectURIs)
	}
	if _, ce := r.Resolve(context.Background(), clientID, "https://proxy.example"); ce != nil {
		t.Fatalf("4 URIs after restoring default cap: unexpected error %v", ce)
	}
}

func TestIsCIMDClientID(t *testing.T) {
	for id, want := range map[string]bool{
		"https://h/c":      true,
		"HTTPS://h/c":      false,
		"http://h/c":       false,
		"aHR0cHM6Ly9oL2M=": false,
		"":                 false,
	} {
		if got := isCIMDClientID(id); got != want {
			t.Errorf("isCIMDClientID(%q) = %v, want %v", id, got, want)
		}
	}
}

func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// A client_id whose host is not a hostname is refused before any network
// activity, even when it would match a CIMD_ALLOWED_HOSTS glob.
func TestCIMDResolve_HostNotHostname(t *testing.T) {
	hosts, err := config.ParseCIMDHostAllowlist("*.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dialed := false
	r := NewCIMDResolver(zap.NewNop(), config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, hosts,
		CIMDResolverOptions{DialGuardOverride: func(netip.Addr) error { dialed = true; return nil }})
	for _, id := range []string{"https://*.example.com/c.json", "https://<b>x</b>.example.com/c.json"} {
		before, beforeTotal := testutil.ToFloat64(metrics.CIMDFetch.WithLabelValues(string(cimdURLInvalid))), cimdFetchTotal()
		_, ce := r.Resolve(context.Background(), id, "https://proxy.example")
		assertCIMDResult(t, ce, cimdURLInvalid, before, beforeTotal)
	}
	if dialed {
		t.Error("a dial was attempted for a non-hostname host")
	}
}

func TestCIMDResolve_PerHostConcurrencyCap(t *testing.T) {
	started := make(chan struct{}, cimdMaxPerHostInFlight+1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }

	var clientID string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":` + jsonStr(clientID) + `,"redirect_uris":["https://app.example/cb"]}`))
	}))
	defer srv.Close()
	// Registered after srv.Close() so LIFO releases blocked handlers before Close waits.
	defer releaseAll()
	clientID = cimdURL(t, srv, "/client.json")
	r := newTestCIMDResolver(t, srv, "")

	done := make(chan *cimdError, cimdMaxPerHostInFlight)
	for range cimdMaxPerHostInFlight {
		go func() {
			_, ce := r.Resolve(context.Background(), clientID, "https://proxy.example")
			done <- ce
		}()
	}
	for range cimdMaxPerHostInFlight {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for in-flight CIMD fetches to start")
		}
	}

	// Next concurrent request to the same host must fail fast without exhausting global sem.
	if len(r.sem) >= cap(r.sem) {
		t.Fatalf("global sem full (%d/%d) from single host", len(r.sem), cap(r.sem))
	}
	extra := make(chan *cimdError, 1)
	go func() {
		_, ce := r.Resolve(context.Background(), clientID, "https://proxy.example")
		extra <- ce
	}()
	select {
	case ce := <-extra:
		if ce == nil || !errors.Is(ce, errCIMDCapacity) {
			t.Fatalf("expected errCIMDCapacity at per-host cap, got %v", ce)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("extra same-host fetch blocked instead of failing fast at per-host cap")
	}

	releaseAll()
	for range cimdMaxPerHostInFlight {
		if err := <-done; err != nil {
			t.Errorf("in-flight resolve failed: %v", err)
		}
	}
}

func TestCIMD_FQDNDialAddr(t *testing.T) {
	cases := map[string]string{
		"redis.default:443":     "redis.default.:443",
		"example.com:443":       "example.com.:443",
		"example.com.:443":      "example.com.:443",
		"127.0.0.1:443":         "127.0.0.1:443",
		"[::1]:443":             "[::1]:443",
		"[::ffff:10.0.0.1]:443": "[::ffff:10.0.0.1]:443",
	}
	for in, want := range cases {
		if got := fqdnDialAddr(in); got != want {
			t.Errorf("fqdnDialAddr(%q) = %q, want %q", in, got, want)
		}
	}

	r := NewCIMDResolver(zap.NewNop(), config.RedirectAllowlist{}, config.WebRedirectAllowlist{}, config.CIMDHostAllowlist{}, CIMDResolverOptions{})
	tr := r.client.Transport.(*http.Transport)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := tr.DialContext(ctx, "tcp", "redis.default.invalid:443")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) {
		t.Skipf("environment did not return *net.DNSError for .invalid lookup: %v", err)
	}
	if !strings.HasSuffix(dnsErr.Name, ".") {
		t.Errorf("DNS lookup name = %q, want trailing dot to bypass ndots search domains", dnsErr.Name)
	}
}

func TestWriteCIMDError_SSRFMatchesFetchDescription(t *testing.T) {
	req1 := httptest.NewRequest(http.MethodGet, "/authorize", nil)
	rr1 := httptest.NewRecorder()
	writeCIMDError(rr1, req1, cimdSSRFBlocked)

	req2 := httptest.NewRequest(http.MethodGet, "/authorize", nil)
	rr2 := httptest.NewRecorder()
	writeCIMDError(rr2, req2, cimdFetchError)

	if rr1.Code != rr2.Code || rr1.Body.String() != rr2.Body.String() {
		t.Errorf("SSRF and fetch errors differ (DNS oracle):\n ssrf = %d %s\nfetch = %d %s",
			rr1.Code, rr1.Body.String(), rr2.Code, rr2.Body.String())
	}
}

func TestCIMDRejectSpecialPurpose_DeprecatedIPv6Forms(t *testing.T) {
	for _, raw := range []string{"fec0::1", "::10.0.0.1", "::ffff:0:10.0.0.1"} {
		addr := netip.MustParseAddr(raw)
		if err := cimdRejectSpecialPurpose(addr); err == nil {
			t.Errorf("cimdRejectSpecialPurpose(%s) = nil, want blocked", raw)
		}
	}
}
