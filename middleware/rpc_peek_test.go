package middleware

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// helpers

func makeJSONRequest(body string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.ContentLength = int64(len(body))
	return r
}

func withLogRec(r *http.Request) (*http.Request, *RequestLogRecord) {
	ctx, rec := InjectLogRecord(r.Context())
	return r.WithContext(ctx), rec
}

func withSubEmail(r *http.Request, sub, email string) *http.Request {
	ctx := context.WithValue(r.Context(), ContextSubject, sub)
	ctx = context.WithValue(ctx, ContextEmail, email)
	return r.WithContext(ctx)
}

func defaultCfg() RPCPeekConfig {
	return RPCPeekConfig{MaxBodyBytes: 65536, Logger: zap.NewNop()}
}

func smallCfg(max int64) RPCPeekConfig {
	return RPCPeekConfig{MaxBodyBytes: max, Logger: zap.NewNop()}
}

// Test 1: single JSON-RPC populates method, tool, id in record and context.
func TestRPCPeek_Single(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"}}`
	r := makeJSONRequest(body)
	r = withSubEmail(r, "user-123", "user@example.com")
	r, rec := withLogRec(r)

	var downstreamCtx context.Context
	mw := RPCPeek(defaultCfg())(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		downstreamCtx = req.Context()
		w.WriteHeader(http.StatusOK)
	}))
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if rec.Sub != "user-123" {
		t.Errorf("rec.Sub = %q, want %q", rec.Sub, "user-123")
	}
	if rec.Email != "user@example.com" {
		t.Errorf("rec.Email = %q, want %q", rec.Email, "user@example.com")
	}
	if rec.RPCMethod != "tools/call" {
		t.Errorf("rec.RPCMethod = %q, want %q", rec.RPCMethod, "tools/call")
	}
	if rec.RPCTool != "shell" {
		t.Errorf("rec.RPCTool = %q, want %q", rec.RPCTool, "shell")
	}
	if rec.RPCID != "1" {
		t.Errorf("rec.RPCID = %q, want %q", rec.RPCID, "1")
	}
	// Context keys must also be set for downstream code.
	if v, _ := downstreamCtx.Value(ContextRPCMethod).(string); v != "tools/call" {
		t.Errorf("ContextRPCMethod = %q, want %q", v, "tools/call")
	}
	if v, _ := downstreamCtx.Value(ContextRPCTool).(string); v != "shell" {
		t.Errorf("ContextRPCTool = %q, want %q", v, "shell")
	}
	if v, _ := downstreamCtx.Value(ContextRPCID).(string); v != "1" {
		t.Errorf("ContextRPCID = %q, want %q", v, "1")
	}
}

// Test 2: batch JSON-RPC joins all method names with comma.
func TestRPCPeek_Batch(t *testing.T) {
	body := `[{"method":"a"},{"method":"b"}]`
	r := makeJSONRequest(body)
	r, rec := withLogRec(r)

	mw := RPCPeek(defaultCfg())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if rec.RPCMethod != "a,b" {
		t.Errorf("rec.RPCMethod = %q, want %q", rec.RPCMethod, "a,b")
	}
	if len(rec.RPCBatch) != 2 {
		t.Fatalf("rec.RPCBatch len = %d, want 2", len(rec.RPCBatch))
	}
	if rec.RPCBatch[0].Method != "a" || rec.RPCBatch[0].Tool != "" {
		t.Errorf("RPCBatch[0] = %+v, want {Method:a, Tool:}", rec.RPCBatch[0])
	}
	if rec.RPCBatch[1].Method != "b" || rec.RPCBatch[1].Tool != "" {
		t.Errorf("RPCBatch[1] = %+v, want {Method:b, Tool:}", rec.RPCBatch[1])
	}
}

// TestRPCPeek_Batch_ToolsCall_ExtractsTool verifies that a batch
// entry with method=="tools/call" preserves its params.name as the
// per-call Tool field — the metrics observer relies on this to fan
// out per-tool counts inside a batch. Non-tools/call entries leave
// Tool empty (params.name only matters for tool-call shape).
func TestRPCPeek_Batch_ToolsCall_ExtractsTool(t *testing.T) {
	body := `[
		{"method":"tools/call","params":{"name":"weather"}},
		{"method":"initialize"},
		{"method":"tools/call","params":{"name":"search"}},
		{"method":"prompts/get","params":{"name":"shouldnt-be-extracted"}}
	]`
	r := makeJSONRequest(body)
	r, rec := withLogRec(r)

	mw := RPCPeek(defaultCfg())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if rec.RPCMethod != "tools/call,initialize,tools/call,prompts/get" {
		t.Errorf("rec.RPCMethod = %q", rec.RPCMethod)
	}
	want := []RPCCall{
		{Method: "tools/call", Tool: "weather"},
		{Method: "initialize", Tool: ""},
		{Method: "tools/call", Tool: "search"},
		{Method: "prompts/get", Tool: ""}, // params.name MUST NOT leak here
	}
	if len(rec.RPCBatch) != len(want) {
		t.Fatalf("RPCBatch len = %d, want %d (%v)", len(rec.RPCBatch), len(want), rec.RPCBatch)
	}
	for i, w := range want {
		if rec.RPCBatch[i] != w {
			t.Errorf("RPCBatch[%d] = %+v, want %+v", i, rec.RPCBatch[i], w)
		}
	}
}

// TestLogRecordFromContext covers the exported accessor: returns the
// injected pointer for a context that carries one, nil otherwise.
func TestLogRecordFromContext(t *testing.T) {
	ctx := context.Background()
	if got := LogRecordFromContext(ctx); got != nil {
		t.Errorf("uninjected ctx: got %+v, want nil", got)
	}
	ctx, want := InjectLogRecord(ctx)
	if got := LogRecordFromContext(ctx); got != want {
		t.Errorf("injected ctx: got %p, want %p", got, want)
	}
}

// Test 3: non-JSON content type is a passthrough — no rpc fields set.
func TestRPCPeek_NonJSON(t *testing.T) {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(`{"method":"tools/call"}`))
	r.Header.Set("Content-Type", "text/plain")
	r.ContentLength = 23
	r, rec := withLogRec(r)

	called := false
	mw := RPCPeek(defaultCfg())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if !called {
		t.Fatal("next handler should be called on non-JSON")
	}
	if rec.RPCMethod != "" {
		t.Errorf("expected no RPCMethod for non-JSON, got %q", rec.RPCMethod)
	}
}

// TestRPCPeek_ContentTypeCaseInsensitive pins R2-L2: the
// Content-Type header value is case-insensitive on type/subtype
// per RFC 9110 §8.3 and may carry parameters; without
// canonicalisation a client sending "Application/JSON" or
// "application/json; charset=utf-8" would bypass peek and silently
// suppress per-tool metrics + access-log enrichment.
func TestRPCPeek_ContentTypeCaseInsensitive(t *testing.T) {
	cases := []string{
		"application/json",
		"Application/JSON",
		"APPLICATION/JSON",
		"application/json; charset=utf-8",
		"Application/JSON; charset=UTF-8",
	}
	for _, ct := range cases {
		t.Run(ct, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"}}`
			r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(body))
			r.Header.Set("Content-Type", ct)
			r.ContentLength = int64(len(body))
			r, rec := withLogRec(r)

			mw := RPCPeek(defaultCfg())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			mw.ServeHTTP(httptest.NewRecorder(), r)

			if rec.RPCMethod != "tools/call" {
				t.Errorf("Content-Type %q: rec.RPCMethod = %q, want tools/call", ct, rec.RPCMethod)
			}
			if rec.RPCTool != "shell" {
				t.Errorf("Content-Type %q: rec.RPCTool = %q, want shell", ct, rec.RPCTool)
			}
		})
	}
}

// Test 4: Content-Length > max is a passthrough — no rpc fields set.
func TestRPCPeek_ContentLengthExceedsMax(t *testing.T) {
	body := `{"method":"tools/call"}`
	r := makeJSONRequest(body)
	r.ContentLength = 1000 // claims 1000 bytes; max = 10
	r, rec := withLogRec(r)

	called := false
	mw := RPCPeek(smallCfg(10))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if !called {
		t.Fatal("next handler should be called when Content-Length > max")
	}
	if rec.RPCMethod != "" {
		t.Errorf("expected no RPCMethod when CL > max, got %q", rec.RPCMethod)
	}
}

// Test 5: malformed JSON → next is still called, no rpc fields, no panic.
func TestRPCPeek_MalformedJSON(t *testing.T) {
	body := `{not valid json at all`
	r := makeJSONRequest(body)
	r, rec := withLogRec(r)

	called := false
	mw := RPCPeek(defaultCfg())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if !called {
		t.Fatal("next handler should be called even on malformed JSON")
	}
	if rec.RPCMethod != "" || rec.RPCTool != "" || rec.RPCID != "" {
		t.Errorf("expected no rpc fields on malformed JSON, got method=%q tool=%q id=%q",
			rec.RPCMethod, rec.RPCTool, rec.RPCID)
	}
}

// Test 6: empty method field → no RPCMethod context key or record field.
func TestRPCPeek_EmptyMethod(t *testing.T) {
	body := `{"jsonrpc":"2.0","method":"","params":{"name":"tool"}}`
	r := makeJSONRequest(body)
	r, rec := withLogRec(r)

	mw := RPCPeek(defaultCfg())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if rec.RPCMethod != "" {
		t.Errorf("expected no RPCMethod for empty method field, got %q", rec.RPCMethod)
	}
}

// Test 7: downstream handler receives the full original body byte-for-byte.
func TestRPCPeek_BodyReplay(t *testing.T) {
	original := `{"jsonrpc":"2.0","method":"tools/list","id":42}`
	r := makeJSONRequest(original)
	r, _ = withLogRec(r)

	var got []byte
	mw := RPCPeek(defaultCfg())(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		got, _ = io.ReadAll(req.Body)
		w.WriteHeader(http.StatusOK)
	}))
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if !bytes.Equal(got, []byte(original)) {
		t.Errorf("body not replayed correctly\ngot:  %q\nwant: %q", got, original)
	}
}

// Test 8: Content-Length within max but actual body is larger → ReadAll hits
// the max+1 limit, request passes through without rpc fields.
func TestRPCPeek_BodyLargerThanMaxDespiteSmallCL(t *testing.T) {
	const max = 10
	actual := strings.Repeat("x", max+2) // 12 bytes; CL claims 10

	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(actual))
	r.Header.Set("Content-Type", "application/json")
	r.ContentLength = max // lie: claim exactly max bytes

	r, rec := withLogRec(r)

	called := false
	mw := RPCPeek(smallCfg(max))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if !called {
		t.Fatal("next handler should be called even when actual body > CL")
	}
	if rec.RPCMethod != "" {
		t.Errorf("expected no RPCMethod when body overflows, got %q", rec.RPCMethod)
	}
}

// Test: MaxBodyBytes=0 disables peek entirely; body is untouched.
func TestRPCPeek_DisabledWhenMaxZero(t *testing.T) {
	body := `{"jsonrpc":"2.0","method":"tools/call"}`
	r := makeJSONRequest(body)
	r, rec := withLogRec(r)

	var got []byte
	mw := RPCPeek(RPCPeekConfig{MaxBodyBytes: 0, Logger: zap.NewNop()})(
		http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			got, _ = io.ReadAll(req.Body)
			w.WriteHeader(http.StatusOK)
		}),
	)
	mw.ServeHTTP(httptest.NewRecorder(), r)

	if rec.RPCMethod != "" {
		t.Errorf("expected no RPCMethod when disabled, got %q", rec.RPCMethod)
	}
	// Body must still reach downstream unchanged.
	if !bytes.Equal(got, []byte(body)) {
		t.Errorf("body not preserved when peek disabled\ngot:  %q\nwant: %q", got, body)
	}
}

func TestRPCPeek_ChunkedBodyInspectedAndReplayed(t *testing.T) {
	t.Run("small_chunked_extracts_rpc_fields", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"secret_tool"}}`
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", io.NopCloser(strings.NewReader(body)))
		r.Header.Set("Content-Type", "application/json")
		r.ContentLength = -1 // simulates Transfer-Encoding: chunked
		r, rec := withLogRec(r)

		var got []byte
		mw := RPCPeek(defaultCfg())(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			got, _ = io.ReadAll(req.Body)
			w.WriteHeader(http.StatusOK)
		}))
		mw.ServeHTTP(httptest.NewRecorder(), r)

		if rec.RPCMethod != "tools/call" || rec.RPCTool != "secret_tool" || rec.RPCID != "7" {
			t.Errorf("chunked RPC fields = (%q, %q, %q), want (tools/call, secret_tool, 7)", rec.RPCMethod, rec.RPCTool, rec.RPCID)
		}
		if string(got) != body {
			t.Errorf("replayed body = %q, want %q", got, body)
		}
	})

	t.Run("oversized_chunked_replays_full_stream_without_truncation", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"big","pad":"` + strings.Repeat("a", 200) + `"}}`
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", io.NopCloser(strings.NewReader(body)))
		r.Header.Set("Content-Type", "application/json")
		r.ContentLength = -1
		r, rec := withLogRec(r)

		var got []byte
		mw := RPCPeek(smallCfg(64))(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			got, _ = io.ReadAll(req.Body)
			w.WriteHeader(http.StatusOK)
		}))
		mw.ServeHTTP(httptest.NewRecorder(), r)

		if rec.RPCMethod != "" {
			t.Errorf("oversized chunked body should skip parsing, got method=%q", rec.RPCMethod)
		}
		if string(got) != body {
			t.Errorf("oversized chunked body truncated: len=%d, want %d", len(got), len(body))
		}
	})
}
