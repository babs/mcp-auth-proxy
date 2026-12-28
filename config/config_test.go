package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/babs/mcp-auth-proxy/v2/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// setAllRequired sets every mandatory env var to a valid value.
// REDIS_URL is set too so the default PROD_MODE=true posture does
// not reject these test loads on the "no replay store" check.
func setAllRequired(t *testing.T) {
	t.Helper()
	t.Setenv("OIDC_ISSUER_URL", "https://issuer.example.com")
	t.Setenv("OIDC_CLIENT_ID", "client-id")
	t.Setenv("OIDC_CLIENT_SECRET", "client-secret")
	t.Setenv("PROXY_BASE_URL", "https://proxy.example.com")
	t.Setenv("UPSTREAM_MCP_URL", "http://localhost:3000/mcp")
	// Non-periodic 64-char hex from a real `openssl rand -hex 32`
	// sample; clears the obvious-weakness check (no period at any
	// divisor of its length).
	t.Setenv("TOKEN_SIGNING_SECRET", "9e65686d6a0c5900eb2717cb34108e0020941a4dd572c4417700d9c0c632daa8")
	t.Setenv("REDIS_URL", "redis://localhost:6379/0")
}

func TestLoad_AllVarsSet(t *testing.T) {
	setAllRequired(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.OIDCIssuerURL != "https://issuer.example.com" {
		t.Errorf("OIDCIssuerURL = %q, want %q", cfg.OIDCIssuerURL, "https://issuer.example.com")
	}
	if cfg.OIDCClientID != "client-id" {
		t.Errorf("OIDCClientID = %q, want %q", cfg.OIDCClientID, "client-id")
	}
	if cfg.OIDCClientSecret != "client-secret" {
		t.Errorf("OIDCClientSecret = %q, want %q", cfg.OIDCClientSecret, "client-secret")
	}
	if cfg.ProxyBaseURL != "https://proxy.example.com" {
		t.Errorf("ProxyBaseURL = %q, want %q", cfg.ProxyBaseURL, "https://proxy.example.com")
	}
	if cfg.UpstreamMCPURL != "http://localhost:3000/mcp" {
		t.Errorf("UpstreamMCPURL = %q, want %q", cfg.UpstreamMCPURL, "http://localhost:3000/mcp")
	}
	if string(cfg.TokenSigningSecret) != "9e65686d6a0c5900eb2717cb34108e0020941a4dd572c4417700d9c0c632daa8" {
		t.Errorf("TokenSigningSecret = %q, want fixture value", cfg.TokenSigningSecret)
	}
}

func TestLoad_MissingVars(t *testing.T) {
	required := []string{
		"OIDC_ISSUER_URL",
		"OIDC_CLIENT_ID",
		"OIDC_CLIENT_SECRET",
		"PROXY_BASE_URL",
		"UPSTREAM_MCP_URL",
		"TOKEN_SIGNING_SECRET",
	}

	for _, skip := range required {
		t.Run(skip, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv(skip, "") // clear the one we want missing

			_, err := Load()
			if err == nil {
				t.Fatalf("expected error when %s is missing, got nil", skip)
			}
			if !strings.Contains(err.Error(), skip) {
				t.Errorf("error %q should mention %q", err, skip)
			}
		})
	}
}

func TestLoad_ShortSecret(t *testing.T) {
	setAllRequired(t)
	t.Setenv("TOKEN_SIGNING_SECRET", "short-10ch")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error for short secret, got nil")
	}
	if !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Errorf("error %q should mention 'at least 32 bytes'", err)
	}
}

func TestLoad_Defaults(t *testing.T) {
	setAllRequired(t)
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("METRICS_ADDR", "")
	t.Setenv("LOG_LEVEL", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, ":8080")
	}
	if cfg.MetricsAddr != "127.0.0.1:9090" {
		t.Errorf("MetricsAddr = %q, want %q", cfg.MetricsAddr, "127.0.0.1:9090")
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, "info")
	}
}

func TestLoad_TrailingSlashTrimmed(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROXY_BASE_URL", "https://proxy.example.com/")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.ProxyBaseURL != "https://proxy.example.com" {
		t.Errorf("ProxyBaseURL = %q, want trailing slash trimmed", cfg.ProxyBaseURL)
	}
}

// Issue #45: go-oidc compares the configured issuer byte-for-byte with
// the discovery document's, and Authentik publishes its issuer with a
// trailing slash. Any normalisation here breaks that deployment.
func TestLoad_OIDCIssuerURL_KeptVerbatim(t *testing.T) {
	for _, issuer := range []string{
		"https://issuer.example.com",
		"https://issuer.example.com/",
		"https://idp.example.com/application/o/x/",
		"https://idp.example.com/realms/mcp",
	} {
		t.Run(issuer, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("OIDC_ISSUER_URL", issuer)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.OIDCIssuerURL != issuer {
				t.Errorf("OIDCIssuerURL = %q, want %q (verbatim)", cfg.OIDCIssuerURL, issuer)
			}
		})
	}
}

func TestEnvOrDefault(t *testing.T) {
	tests := []struct {
		name     string
		envVal   string
		wantAddr string
	}{
		{name: "uses_default_when_unset", envVal: "", wantAddr: ":8080"},
		{name: "uses_env_when_set", envVal: ":9999", wantAddr: ":9999"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("LISTEN_ADDR", tc.envVal)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.ListenAddr != tc.wantAddr {
				t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, tc.wantAddr)
			}
		})
	}
}

func TestLoad_GroupsClaim_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.GroupsClaim != "groups" {
		t.Errorf("GroupsClaim = %q, want %q", cfg.GroupsClaim, "groups")
	}
}

func TestLoad_GroupsClaim_Custom(t *testing.T) {
	setAllRequired(t)
	t.Setenv("GROUPS_CLAIM", "roles")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.GroupsClaim != "roles" {
		t.Errorf("GroupsClaim = %q, want %q", cfg.GroupsClaim, "roles")
	}
}

func TestLoad_AllowedGroups(t *testing.T) {
	setAllRequired(t)
	t.Setenv("ALLOWED_GROUPS", " admin , editors , ")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.AllowedGroups) != 2 || cfg.AllowedGroups[0] != "admin" || cfg.AllowedGroups[1] != "editors" {
		t.Errorf("AllowedGroups = %v, want [admin editors]", cfg.AllowedGroups)
	}
}

func TestLoad_AllowedGroups_Empty(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AllowedGroups != nil {
		t.Errorf("AllowedGroups = %v, want nil", cfg.AllowedGroups)
	}
}

// TestLoad_CSPFormActionExtra pins the validation contract for the
// operator-supplied form-action allowlist: accepts scheme://host[:port]
// entries (with whitespace tolerance and empty-entry skip), rejects
// every common paste-error shape (path/query/fragment, userinfo,
// missing scheme, bare wildcard, embedded wildcard). A misconfigured
// allowlist MUST fail startup rather than silently regress Chromium
// consent at first user click.
func TestLoad_CSPFormActionExtra(t *testing.T) {
	t.Run("unset is nil", func(t *testing.T) {
		setAllRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.CSPFormActionExtra != nil {
			t.Errorf("CSPFormActionExtra = %v, want nil", cfg.CSPFormActionExtra)
		}
	})

	t.Run("parses multiple with whitespace and empty skip", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("CSP_FORM_ACTION_EXTRA", " https://a.example , https://b.example:8443 , , https://c.example ")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"https://a.example", "https://b.example:8443", "https://c.example"}
		if len(cfg.CSPFormActionExtra) != len(want) {
			t.Fatalf("CSPFormActionExtra = %v, want %v", cfg.CSPFormActionExtra, want)
		}
		for i, w := range want {
			if cfg.CSPFormActionExtra[i] != w {
				t.Errorf("CSPFormActionExtra[%d] = %q, want %q", i, cfg.CSPFormActionExtra[i], w)
			}
		}
	})

	t.Run("commas-only collapses to nil", func(t *testing.T) {
		// Operators paste-stripping the env value down to just
		// commas (and incidentally whitespace) should land in the
		// same place as unset — not a startup error, just no extras.
		setAllRequired(t)
		t.Setenv("CSP_FORM_ACTION_EXTRA", " , , , ")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.CSPFormActionExtra != nil {
			t.Errorf("CSPFormActionExtra = %v, want nil", cfg.CSPFormActionExtra)
		}
	})

	t.Run("accepts explicit default port", func(t *testing.T) {
		// CSP source matching is default-port-aware per CSP3 §6.7.2,
		// but operators sometimes paste the explicit port. The
		// parser must accept it round-trip without trying to be
		// clever (stripping :443 would be normalisation we don't owe).
		setAllRequired(t)
		t.Setenv("CSP_FORM_ACTION_EXTRA", "https://idp.example.com:443")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.CSPFormActionExtra) != 1 || cfg.CSPFormActionExtra[0] != "https://idp.example.com:443" {
			t.Errorf("CSPFormActionExtra = %v, want [https://idp.example.com:443]", cfg.CSPFormActionExtra)
		}
	})

	t.Run("accepts IPv6 bracketed host", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("CSP_FORM_ACTION_EXTRA", "https://[2001:db8::1]:8443")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.CSPFormActionExtra) != 1 || cfg.CSPFormActionExtra[0] != "https://[2001:db8::1]:8443" {
			t.Errorf("CSPFormActionExtra = %v, want [https://[2001:db8::1]:8443]", cfg.CSPFormActionExtra)
		}
	})

	t.Run("accepts http scheme", func(t *testing.T) {
		// http:// is accepted at parse time — the gating for
		// insecure schemes is OIDC_ALLOW_INSECURE_HTTP on the issuer
		// URL, not a second gate here. An operator allowlisting an
		// http origin in form-action is making an intentional dev
		// choice.
		setAllRequired(t)
		t.Setenv("CSP_FORM_ACTION_EXTRA", "http://keycloak.dev.local:8080")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.CSPFormActionExtra) != 1 || cfg.CSPFormActionExtra[0] != "http://keycloak.dev.local:8080" {
			t.Errorf("CSPFormActionExtra = %v, want [http://keycloak.dev.local:8080]", cfg.CSPFormActionExtra)
		}
	})

	t.Run("preserves order and accepts many entries", func(t *testing.T) {
		// Order matters for the CSP header readability (and grep
		// when debugging) — a future micro-optimisation that
		// sorts or dedups entries would break the operator's
		// expectation that "what I configured is what I see".
		setAllRequired(t)
		t.Setenv("CSP_FORM_ACTION_EXTRA",
			"https://e.example,https://d.example,https://c.example,https://b.example,https://a.example")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{
			"https://e.example",
			"https://d.example",
			"https://c.example",
			"https://b.example",
			"https://a.example",
		}
		if len(cfg.CSPFormActionExtra) != len(want) {
			t.Fatalf("CSPFormActionExtra len = %d, want %d (got %v)", len(cfg.CSPFormActionExtra), len(want), cfg.CSPFormActionExtra)
		}
		for i, w := range want {
			if cfg.CSPFormActionExtra[i] != w {
				t.Errorf("CSPFormActionExtra[%d] = %q, want %q", i, cfg.CSPFormActionExtra[i], w)
			}
		}
	})

	t.Run("canonicalises case to lowercase", func(t *testing.T) {
		// CSP3 §6.7.2.5 makes host-source matching case-insensitive;
		// we lower-case on the way in so the emitted header is the
		// form an operator would grep for.
		setAllRequired(t)
		t.Setenv("CSP_FORM_ACTION_EXTRA", "HTTPS://Foo.Example.COM:8443")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		const want = "https://foo.example.com:8443"
		if len(cfg.CSPFormActionExtra) != 1 || cfg.CSPFormActionExtra[0] != want {
			t.Errorf("CSPFormActionExtra = %v, want [%s]", cfg.CSPFormActionExtra, want)
		}
	})

	for _, bad := range []struct {
		name string
		val  string
	}{
		{"path component", "https://idp.example.com/path"},
		{"trailing slash", "https://idp.example.com/"},
		{"query string", "https://idp.example.com?x=1"},
		{"fragment", "https://idp.example.com#frag"},
		{"userinfo", "https://user@idp.example.com"},
		{"missing scheme", "idp.example.com"},
		{"bare wildcard", "*"},
		{"embedded wildcard", "https://*.example.com"},
		{"empty scheme only", "https://"},
		// CSP3 §2.4 host-char is ALPHA/DIGIT/'-' only — stricter
		// than RFC 3986 reg-name. The remaining sub-delims would
		// terminate the form-action directive when emitted, so the
		// parser rejects them rather than letting a misconfigured
		// allowlist silently weaken the consent page's CSP.
		{"semicolon in host", "https://idp.example.com;injected"},
		{"comma in host", "https://idp.example.com,injected"},
		{"ampersand in host", "https://idp.example.com&injected"},
		{"underscore in host", "https://host_name.example.com"},
		{"space in value", "https://idp.example.com /path"},
	} {
		t.Run("rejects "+bad.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("CSP_FORM_ACTION_EXTRA", bad.val)
			if _, err := Load(); err == nil {
				t.Errorf("Load() unexpectedly succeeded for %q", bad.val)
			}
		})
	}
}

func TestLoad_RevokeBefore(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REVOKE_BEFORE", "2026-03-28T12:00:00Z")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RevokeBefore.IsZero() {
		t.Fatal("RevokeBefore should not be zero")
	}
	if cfg.RevokeBefore.Year() != 2026 || cfg.RevokeBefore.Month() != 3 || cfg.RevokeBefore.Day() != 28 {
		t.Errorf("RevokeBefore = %v, want 2026-03-28", cfg.RevokeBefore)
	}
}

func TestLoad_RevokeBefore_Invalid(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REVOKE_BEFORE", "not-a-date")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for invalid REVOKE_BEFORE")
	}
	if !strings.Contains(err.Error(), "REVOKE_BEFORE") {
		t.Errorf("error %q should mention REVOKE_BEFORE", err)
	}
}

func TestLoad_RevokeBefore_Unset(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.RevokeBefore.IsZero() {
		t.Errorf("RevokeBefore should be zero when unset, got %v", cfg.RevokeBefore)
	}
}

func TestLoad_RefreshRaceGrace_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RefreshRaceGrace != 2*time.Second {
		t.Errorf("RefreshRaceGrace default = %v, want 2s", cfg.RefreshRaceGrace)
	}
}

func TestLoad_RefreshRaceGrace_ZeroDisables(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REFRESH_RACE_GRACE_SEC", "0")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RefreshRaceGrace != 0 {
		t.Errorf("RefreshRaceGrace = %v, want 0 (disabled)", cfg.RefreshRaceGrace)
	}
}

func TestLoad_RefreshRaceGrace_Custom(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REFRESH_RACE_GRACE_SEC", "5")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RefreshRaceGrace != 5*time.Second {
		t.Errorf("RefreshRaceGrace = %v, want 5s", cfg.RefreshRaceGrace)
	}
}

func TestLoad_RefreshRaceGrace_RejectsNonInt(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REFRESH_RACE_GRACE_SEC", "two")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "REFRESH_RACE_GRACE_SEC") {
		t.Fatalf("want error mentioning REFRESH_RACE_GRACE_SEC, got %v", err)
	}
}

func TestLoad_RefreshRaceGrace_RejectsNegative(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REFRESH_RACE_GRACE_SEC", "-1")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), ">= 0") {
		t.Fatalf("want error mentioning >= 0, got %v", err)
	}
}

// TestLoad_RefreshRaceGrace_RejectsAboveCeiling pins the 10-second
// security cap. Wider windows are rejected at startup so the
// operator cannot quietly extend the attacker's ride window.
func TestLoad_RefreshRaceGrace_RejectsAboveCeiling(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REFRESH_RACE_GRACE_SEC", "11")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "<= 10") {
		t.Fatalf("want error mentioning <= 10, got %v", err)
	}
}

func TestLoad_IdPExchangeRate_DefaultDisabled(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.IdPExchangeRatePerSec != 0 {
		t.Errorf("IdPExchangeRatePerSec default = %v, want 0 (disabled)", cfg.IdPExchangeRatePerSec)
	}
	if cfg.IdPExchangeBurst != 50 {
		t.Errorf("IdPExchangeBurst default = %d, want 50", cfg.IdPExchangeBurst)
	}
}

func TestLoad_IdPExchangeRate_Custom(t *testing.T) {
	setAllRequired(t)
	t.Setenv("IDP_EXCHANGE_RATE_PER_SEC", "20")
	t.Setenv("IDP_EXCHANGE_BURST", "100")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.IdPExchangeRatePerSec != 20 {
		t.Errorf("IdPExchangeRatePerSec = %v, want 20", cfg.IdPExchangeRatePerSec)
	}
	if cfg.IdPExchangeBurst != 100 {
		t.Errorf("IdPExchangeBurst = %d, want 100", cfg.IdPExchangeBurst)
	}
}

func TestLoad_IdPExchangeRate_RejectsNegative(t *testing.T) {
	setAllRequired(t)
	t.Setenv("IDP_EXCHANGE_RATE_PER_SEC", "-1")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "IDP_EXCHANGE_RATE_PER_SEC") {
		t.Fatalf("want error mentioning IDP_EXCHANGE_RATE_PER_SEC, got %v", err)
	}
}

func TestLoad_IdPExchangeRate_RejectsNonNumber(t *testing.T) {
	setAllRequired(t)
	t.Setenv("IDP_EXCHANGE_RATE_PER_SEC", "fast")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "must be a number") {
		t.Fatalf("want parse error, got %v", err)
	}
}

func TestLoad_IdPExchangeBurst_RejectsZero(t *testing.T) {
	setAllRequired(t)
	t.Setenv("IDP_EXCHANGE_BURST", "0")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), ">= 1") {
		t.Fatalf("want >= 1 rejection, got %v", err)
	}
}

func TestLoad_ClientRegistrationTTL_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ClientRegistrationTTL != 7*24*time.Hour {
		t.Errorf("ClientRegistrationTTL default = %v, want 168h (7d)", cfg.ClientRegistrationTTL)
	}
}

func TestLoad_ClientRegistrationTTL_Custom(t *testing.T) {
	setAllRequired(t)
	t.Setenv("CLIENT_REGISTRATION_TTL", "720h")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ClientRegistrationTTL != 720*time.Hour {
		t.Errorf("ClientRegistrationTTL = %v, want 720h", cfg.ClientRegistrationTTL)
	}
}

// 0 is the documented opt-in for "never expires" (client_id_expires_at=0),
// not an error: it must load cleanly as a zero duration. Both the
// bare "0" (the natural operator input the docs imply) and "0s" are
// accepted by time.ParseDuration and must both reach the sentinel.
func TestLoad_ClientRegistrationTTL_ZeroMeansNever(t *testing.T) {
	for _, raw := range []string{"0", "0s"} {
		t.Run(raw, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("CLIENT_REGISTRATION_TTL", raw)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.ClientRegistrationTTL != 0 {
				t.Errorf("ClientRegistrationTTL = %v, want 0 (never expires)", cfg.ClientRegistrationTTL)
			}
		})
	}
}

func TestLoad_ClientRegistrationTTL_RejectsNegative(t *testing.T) {
	setAllRequired(t)
	t.Setenv("CLIENT_REGISTRATION_TTL", "-1h")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("want negative rejection, got %v", err)
	}
}

func TestLoad_ClientRegistrationTTL_RejectsAboveCap(t *testing.T) {
	setAllRequired(t)
	t.Setenv("CLIENT_REGISTRATION_TTL", "2400h") // 100 days, > 90d cap
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "90d cap") {
		t.Fatalf("want 90d-cap rejection, got %v", err)
	}
}

func TestLoad_ClientRegistrationTTL_RejectsBadFormat(t *testing.T) {
	setAllRequired(t)
	t.Setenv("CLIENT_REGISTRATION_TTL", "7d") // time.ParseDuration doesn't accept "d"
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "Go duration") {
		t.Fatalf("want format-error, got %v", err)
	}
}

func TestLoad_PKCERequired_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.PKCERequired {
		t.Error("PKCERequired should default to true")
	}
}

func TestLoad_PKCERequired_False(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "false") // toggle being tested is a prod-mode violation
	t.Setenv("PKCE_REQUIRED", "false")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PKCERequired {
		t.Error("PKCERequired should be false when PKCE_REQUIRED=false")
	}
}

// Only the literal false disables, like PKCE_REQUIRED; unlike it, the
// toggle is not a PROD_MODE violation either way.
func TestLoad_CIMDEnabled(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"", true},
		{"false", false},
		{"FALSE", false},
		{"0", true},
		{"true", true},
	} {
		t.Run("CIMD_ENABLED="+tc.raw, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("CIMD_ENABLED", tc.raw)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.CIMDEnabled != tc.want {
				t.Errorf("CIMDEnabled = %v, want %v", cfg.CIMDEnabled, tc.want)
			}
		})
	}
}

func TestLoad_ShutdownTimeout_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ShutdownTimeout != 120*time.Second {
		t.Errorf("ShutdownTimeout default = %v, want 120s", cfg.ShutdownTimeout)
	}
}

func TestLoad_ShutdownTimeout_Custom(t *testing.T) {
	setAllRequired(t)
	t.Setenv("SHUTDOWN_TIMEOUT", "5m")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ShutdownTimeout != 5*time.Minute {
		t.Errorf("ShutdownTimeout = %v, want 5m", cfg.ShutdownTimeout)
	}
}

func TestLoad_ShutdownTimeout_Invalid(t *testing.T) {
	setAllRequired(t)
	t.Setenv("SHUTDOWN_TIMEOUT", "not-a-duration")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for invalid SHUTDOWN_TIMEOUT")
	}
	if !strings.Contains(err.Error(), "SHUTDOWN_TIMEOUT") {
		t.Errorf("error %q should mention SHUTDOWN_TIMEOUT", err)
	}
}

func TestLoad_ShutdownTimeout_Negative(t *testing.T) {
	setAllRequired(t)
	t.Setenv("SHUTDOWN_TIMEOUT", "-1s")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for negative SHUTDOWN_TIMEOUT")
	}
	if !strings.Contains(err.Error(), "positive") {
		t.Errorf("error %q should mention positive requirement", err)
	}
}

func TestLoad_RedisKeyPrefix_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RedisKeyPrefix != "mcp-auth-proxy:" {
		t.Errorf("RedisKeyPrefix default = %q, want %q", cfg.RedisKeyPrefix, "mcp-auth-proxy:")
	}
}

func TestLoad_RedisKeyPrefix_Custom(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REDIS_KEY_PREFIX", "tenant-42:")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RedisKeyPrefix != "tenant-42:" {
		t.Errorf("RedisKeyPrefix = %q, want %q", cfg.RedisKeyPrefix, "tenant-42:")
	}
}

// TestLoad_RedisKeyPrefix_ExplicitEmpty verifies that setting REDIS_KEY_PREFIX
// to the empty string is respected — operators can opt out of namespacing
// without being overridden back to the default.
func TestLoad_RedisKeyPrefix_ExplicitEmpty(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REDIS_KEY_PREFIX", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RedisKeyPrefix != "" {
		t.Errorf("RedisKeyPrefix = %q, want empty (explicit opt-out)", cfg.RedisKeyPrefix)
	}
}

// REDIS_REQUIRED defaults to true so the safe (replay-protected) mode is
// the default. main.go refuses to start when REDIS_URL is unset and this
// flag is true.
func TestLoad_RedisRequired_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.RedisRequired {
		t.Error("RedisRequired should default to true")
	}
}

func TestLoad_RedisRequired_False(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "false") // toggle being tested is a prod-mode violation
	t.Setenv("REDIS_REQUIRED", "false")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RedisRequired {
		t.Error("RedisRequired should be false when REDIS_REQUIRED=false")
	}
}

// COMPAT_ALLOW_STATELESS defaults to false — strict mode refuses /authorize
// requests that omit state. Explicit opt-in restores the legacy behavior
// for MCP Inspector / Cursor compatibility.
func TestLoad_CompatAllowStateless_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.CompatAllowStateless {
		t.Error("CompatAllowStateless should default to false (strict)")
	}
}

func TestLoad_CompatAllowStateless_True(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "false") // toggle being tested is a prod-mode violation
	t.Setenv("COMPAT_ALLOW_STATELESS", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.CompatAllowStateless {
		t.Error("CompatAllowStateless should be true when COMPAT_ALLOW_STATELESS=true")
	}
}

func TestLoad_RenderConsentPage_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.RenderConsentPage {
		t.Error("RenderConsentPage should default to true (consent page on by default)")
	}
}

func TestLoad_RenderConsentPage_False(t *testing.T) {
	setAllRequired(t)
	t.Setenv("RENDER_CONSENT_PAGE", "false")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RenderConsentPage {
		t.Error("RenderConsentPage should be false when RENDER_CONSENT_PAGE=false")
	}
}

// TestLoad_RenderConsentPage_NonStrictBoolean pins the env-parser
// shape: only the literal "false" (case-insensitive) opts out;
// every other value keeps the secure default true. Mirrors
// PKCE_REQUIRED / REDIS_REQUIRED / RATE_LIMIT_ENABLED so an
// operator copy-pasting "0" / "no" / "off" from a different config
// schema does not silently disable the consent page.
func TestLoad_RenderConsentPage_NonStrictBoolean(t *testing.T) {
	cases := map[string]bool{
		"FALSE": false,
		"False": false,
		"false": false,
		"true":  true,
		"":      true,
		"0":     true,
		"no":    true,
		"off":   true,
	}
	for value, want := range cases {
		t.Run("value="+value, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("RENDER_CONSENT_PAGE", value)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.RenderConsentPage != want {
				t.Errorf("RenderConsentPage = %v for env %q, want %v", cfg.RenderConsentPage, value, want)
			}
		})
	}
}

func TestLoad_MCPLogBodyMax_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MCPLogBodyMax != 65536 {
		t.Errorf("MCPLogBodyMax default = %d, want 65536", cfg.MCPLogBodyMax)
	}
}

func TestLoad_MCPLogBodyMax_Zero(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_LOG_BODY_MAX", "0")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MCPLogBodyMax != 0 {
		t.Errorf("MCPLogBodyMax = %d, want 0", cfg.MCPLogBodyMax)
	}
}

func TestLoad_MCPLogBodyMax_Custom(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_LOG_BODY_MAX", "32768")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MCPLogBodyMax != 32768 {
		t.Errorf("MCPLogBodyMax = %d, want 32768", cfg.MCPLogBodyMax)
	}
}

func TestLoad_MCPLogBodyMax_Invalid(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_LOG_BODY_MAX", "not-a-number")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for invalid MCP_LOG_BODY_MAX")
	}
	if !strings.Contains(err.Error(), "MCP_LOG_BODY_MAX") {
		t.Errorf("error %q should mention MCP_LOG_BODY_MAX", err)
	}
}

func TestLoad_AccessLogSkipRE_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AccessLogSkipRE != nil {
		t.Errorf("AccessLogSkipRE should default to nil, got %q", cfg.AccessLogSkipRE.String())
	}
}

func TestLoad_AccessLogSkipRE_Compiled(t *testing.T) {
	setAllRequired(t)
	t.Setenv("ACCESS_LOG_SKIP_RE", `^/healthz$|^/readyz$`)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AccessLogSkipRE == nil {
		t.Fatal("AccessLogSkipRE should be compiled when ACCESS_LOG_SKIP_RE is set")
	}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/healthz", true},
		{"/readyz", true},
		{"/healthz/", false},
		{"/mcp", false},
	} {
		if got := cfg.AccessLogSkipRE.MatchString(tc.path); got != tc.want {
			t.Errorf("MatchString(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestLoad_AccessLogSkipRE_Invalid(t *testing.T) {
	setAllRequired(t)
	t.Setenv("ACCESS_LOG_SKIP_RE", "(")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for invalid ACCESS_LOG_SKIP_RE")
	}
	if !strings.Contains(err.Error(), "ACCESS_LOG_SKIP_RE") {
		t.Errorf("error %q should mention ACCESS_LOG_SKIP_RE", err)
	}
}

func TestLoad_AccessLogSkipRE_WhitespaceTreatedAsUnset(t *testing.T) {
	setAllRequired(t)
	t.Setenv("ACCESS_LOG_SKIP_RE", "  \n\t")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AccessLogSkipRE != nil {
		t.Errorf("whitespace-only ACCESS_LOG_SKIP_RE should be treated as unset, got %q", cfg.AccessLogSkipRE.String())
	}
}

func TestLoad_ToolMetrics_DefaultsOff(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ToolMetricsEnabled {
		t.Error("ToolMetricsEnabled should default to false (cardinality + privacy trade)")
	}
	if cfg.ToolMetricsMaxCardinality != 256 {
		t.Errorf("ToolMetricsMaxCardinality default = %d, want 256", cfg.ToolMetricsMaxCardinality)
	}
}

func TestLoad_ToolMetrics_Enabled(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_TOOL_METRICS", "true")
	t.Setenv("MCP_TOOL_METRICS_MAX_CARDINALITY", "32")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.ToolMetricsEnabled {
		t.Error("ToolMetricsEnabled should be true when MCP_TOOL_METRICS=true")
	}
	if cfg.ToolMetricsMaxCardinality != 32 {
		t.Errorf("ToolMetricsMaxCardinality = %d, want 32", cfg.ToolMetricsMaxCardinality)
	}
}

func TestLoad_ToolMetrics_InvalidCardinality(t *testing.T) {
	cases := []string{"-1", "not-a-number"}
	for _, in := range cases {
		t.Run(in, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("MCP_TOOL_METRICS_MAX_CARDINALITY", in)
			_, err := Load()
			if err == nil {
				t.Fatalf("expected error for %q", in)
			}
			if !strings.Contains(err.Error(), "MCP_TOOL_METRICS_MAX_CARDINALITY") {
				t.Errorf("error should mention the env var, got %q", err)
			}
		})
	}
}

// TestLoad_ToolMetrics_ZeroDisablesCap pins the documented contract:
// MCP_TOOL_METRICS_MAX_CARDINALITY=0 means "no cap" (the consumer at
// metrics.ToolCardinality.ToolLabel reads MaxCardinality > 0 before
// applying the cap). Operators following the docs were previously
// rejected by the config validator — fixed.
func TestLoad_ToolMetrics_ZeroDisablesCap(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_TOOL_METRICS_MAX_CARDINALITY", "0")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("0 should be accepted (disables the cap), got %v", err)
	}
	if cfg.ToolMetricsMaxCardinality != 0 {
		t.Errorf("ToolMetricsMaxCardinality = %d, want 0 (disabled)", cfg.ToolMetricsMaxCardinality)
	}
}

func TestLoad_MCPLogBodyMax_Negative(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_LOG_BODY_MAX", "-1")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for negative MCP_LOG_BODY_MAX")
	}
	if !strings.Contains(err.Error(), "MCP_LOG_BODY_MAX") {
		t.Errorf("error %q should mention MCP_LOG_BODY_MAX", err)
	}
}

// TRUST_PROXY_HEADERS defaults to false. Enabling it opts in to keying the
// rate limiter by XFF/X-Real-IP — only safe behind a trusted frontend.
func TestLoad_TrustProxyHeaders_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.TrustProxyHeaders {
		t.Error("TrustProxyHeaders should default to false")
	}
}

func TestLoad_TrustProxyHeaders_True(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "false") // toggle being tested is a prod-mode violation
	t.Setenv("TRUST_PROXY_HEADERS", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.TrustProxyHeaders {
		t.Error("TrustProxyHeaders should be true when TRUST_PROXY_HEADERS=true")
	}
}

func TestLoad_PerSubjectConcurrency_Default(t *testing.T) {
	setAllRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PerSubjectConcurrency != 16 {
		t.Errorf("PerSubjectConcurrency default = %d, want 16", cfg.PerSubjectConcurrency)
	}
}

func TestLoad_PerSubjectConcurrency_Custom(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_PER_SUBJECT_CONCURRENCY", "64")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PerSubjectConcurrency != 64 {
		t.Errorf("PerSubjectConcurrency = %d, want 64", cfg.PerSubjectConcurrency)
	}
}

func TestLoad_PerSubjectConcurrency_Zero(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_PER_SUBJECT_CONCURRENCY", "0")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PerSubjectConcurrency != 0 {
		t.Errorf("PerSubjectConcurrency = %d, want 0 (disabled)", cfg.PerSubjectConcurrency)
	}
}

func TestLoad_PerSubjectConcurrency_Invalid(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_PER_SUBJECT_CONCURRENCY", "not-a-number")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for invalid MCP_PER_SUBJECT_CONCURRENCY")
	}
	if !strings.Contains(err.Error(), "MCP_PER_SUBJECT_CONCURRENCY") {
		t.Errorf("error %q should mention MCP_PER_SUBJECT_CONCURRENCY", err)
	}
}

func TestLoad_PerSubjectConcurrency_Negative(t *testing.T) {
	setAllRequired(t)
	t.Setenv("MCP_PER_SUBJECT_CONCURRENCY", "-1")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for negative MCP_PER_SUBJECT_CONCURRENCY")
	}
}

// TestLoad_SecretWeaknessWarning_AllSame pins the warn path on the
// most degenerate secret shape: every byte identical. main.go logs
// the warning at startup under PROD_MODE=false; PROD_MODE=true
// promotes it to a hard fail (covered by
// TestLoad_ProdMode_BlocksWeakSecret).
func TestLoad_SecretWeaknessWarning_AllSame(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "false")
	t.Setenv("REDIS_REQUIRED", "false")
	t.Setenv("TOKEN_SIGNING_SECRET", strings.Repeat("a", 32))
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	w := cfg.SecretWeaknessWarning()
	if w == "" {
		t.Fatal("expected non-empty weakness warning for all-same secret")
	}
	if !strings.Contains(w, "single byte") {
		t.Errorf("warning %q should describe the all-same shape", w)
	}
}

// TestLoad_SecretWeaknessWarning_PeriodicRepeat is the headline
// regression test for the entropy-gate rewrite: the previous
// distinct-byte heuristic accepted strings like
// `0123456789abcdef0123456789abcdef` because they have exactly 16
// distinct bytes — but they trivially repeat with period 16 and
// have effectively zero added entropy past that point. The new
// period-detection check catches them.
func TestLoad_SecretWeaknessWarning_PeriodicRepeat(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "false")
	t.Setenv("REDIS_REQUIRED", "false")
	t.Setenv("TOKEN_SIGNING_SECRET", "0123456789abcdef0123456789abcdef")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	w := cfg.SecretWeaknessWarning()
	if w == "" {
		t.Fatal("expected non-empty weakness warning for period-16 secret (the famous distinct-byte false-pass)")
	}
	if !strings.Contains(w, "period") {
		t.Errorf("warning %q should mention the repeating period", w)
	}
}

// TestLoad_SecretWeaknessWarning_PeriodicShort covers the simpler
// `abcabc…` shape an operator might produce by accident.
func TestLoad_SecretWeaknessWarning_PeriodicShort(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "false")
	t.Setenv("REDIS_REQUIRED", "false")
	// 33 chars = 11 × "abc" — period 3, fully repetitive.
	t.Setenv("TOKEN_SIGNING_SECRET", strings.Repeat("abc", 11))
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if w := cfg.SecretWeaknessWarning(); w == "" {
		t.Fatal("expected weakness warning for period-3 secret")
	}
}

// TestLoad_SecretWeaknessWarning_TinyAlphabet pins the
// uneven-run-length near-miss class: shapes that defeat the
// period check by having different run lengths per symbol but
// obviously cluster around a small alphabet. The floor is 8
// distinct bytes — anything below fails.
func TestLoad_SecretWeaknessWarning_TinyAlphabet(t *testing.T) {
	cases := []struct {
		name   string
		secret string
		want   bool // true = warning expected
	}{
		// 2 distinct (`aaaa…b` shape): well below the floor.
		{"two_distinct", strings.Repeat("a", 31) + "b", true},
		// Boundary: 7 distinct in 32 bytes — last value below
		// the floor, must still trip.
		{"seven_distinct_just_below", "aaaaabbbbbcccccdddddeeeeefffffgg", true},
		// Boundary: exactly 8 distinct, non-periodic — floor is
		// open at 8, so this passes. A future tightening that
		// flips the open bound to closed (e.g. `<= 8`) breaks
		// here. Run lengths are uneven (5,5,5,5,5,5,1,1) so the
		// period check doesn't fire either.
		{"eight_distinct_at_floor", "aaaaabbbbbcccccdddddeeeeefffffgh", false},
		// Healthy alphabet (15 distinct, non-periodic): well
		// above the floor, behaves like real random output.
		{"many_distinct_alphanum", "aabbccddeeffgghhiiii0011223344ZZ", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("PROD_MODE", "false")
			t.Setenv("REDIS_REQUIRED", "false")
			t.Setenv("TOKEN_SIGNING_SECRET", tc.secret)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			w := cfg.SecretWeaknessWarning()
			gotWarn := w != ""
			if gotWarn != tc.want {
				t.Fatalf("warn=%v, want %v (warning text: %q)", gotWarn, tc.want, w)
			}
			if tc.want && !strings.Contains(w, "distinct") {
				t.Errorf("warning %q should mention the distinct-byte count", w)
			}
		})
	}
}

// TestWeakSecretReason_FreshRandomNeverFlags exercises the gate
// against fresh crypto/rand output across the three encodings the
// README recommends — raw 32-byte, hex-encoded (`openssl rand -hex
// 32`), base64-encoded (`generate-signing-secret.sh`) — at every
// realistic secret length. Math says the false-positive rate is
// essentially zero; this test demonstrates it under the actual code
// path. 1000 iterations × 3 encodings × 3 lengths = 9000 samples
// per CI run. A flake here is a real bug, not test noise.
func TestWeakSecretReason_FreshRandomNeverFlags(t *testing.T) {
	const iters = 1000
	lengths := []int{32, 48, 64}
	for _, n := range lengths {
		for _, encoding := range []string{"raw", "hex", "base64"} {
			t.Run(encoding+"_"+strconv.Itoa(n), func(t *testing.T) {
				for range iters {
					raw := make([]byte, n)
					if _, err := rand.Read(raw); err != nil {
						t.Fatalf("rand.Read: %v", err)
					}
					var sample []byte
					switch encoding {
					case "raw":
						sample = raw
					case "hex":
						sample = []byte(hex.EncodeToString(raw))
					case "base64":
						sample = []byte(base64.RawStdEncoding.EncodeToString(raw))
					}
					if reason := weakSecretReason(sample); reason != "" {
						t.Fatalf("fresh random %s/%d-byte sample flagged as weak: %q (sample %x)", encoding, n, reason, sample)
					}
				}
			})
		}
	}
}

// TestLoad_SecretWeaknessWarning_NonPeriodic pins the false-positive
// counterpart: a non-periodic secret of any encoding (raw, hex,
// base64) must NOT trip the warning. The previous heuristic
// intermittently failed on real `openssl rand -hex 32` output
// because the hex alphabet is 16 symbols and ~15.75 distinct chars
// is the expected count in 64 draws — so a real random secret
// could randomly fall below the <16 threshold. The new check is
// period-based and never false-flags non-periodic input.
func TestLoad_SecretWeaknessWarning_NonPeriodic(t *testing.T) {
	cases := []struct {
		name   string
		secret string
	}{
		// Two real `openssl rand -hex 32` samples (frozen so the test
		// is deterministic). 64 hex chars each — what the README says
		// to use.
		{"hex_sample_1", "9e65686d6a0c5900eb2717cb34108e0020941a4dd572c4417700d9c0c632daa8"},
		{"hex_sample_2", "522100ab22a0daf7e821fa0d926ddb91a347ccde5e32c607670e15526e295c58"},
		// Real `manifests/scripts/generate-signing-secret.sh` shape:
		// 64 chars from the base64 alphabet, no padding.
		{"base64_sample", "K7nQzGm5T8WfX2pYj4hVcL1bN6dE9aR3vMzU0sIqOoB"},
		// 32 distinct chars in 32 bytes — non-periodic by construction.
		{"alphanum_32", "abcdefghijklmnopqrstuvwxyz012345"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("TOKEN_SIGNING_SECRET", tc.secret)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if w := cfg.SecretWeaknessWarning(); w != "" {
				t.Errorf("non-periodic secret should not warn, got: %q", w)
			}
		})
	}
}

// L2: SHUTDOWN_TIMEOUT above 15m is fatal.
func TestLoad_ShutdownTimeout_Over15mFatal(t *testing.T) {
	setAllRequired(t)
	t.Setenv("SHUTDOWN_TIMEOUT", "16m")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for SHUTDOWN_TIMEOUT >15m")
	}
	if !strings.Contains(err.Error(), "15m") {
		t.Errorf("error %q should mention the 15m cap", err)
	}
}

func TestLoad_ShutdownTimeout_AtBoundary(t *testing.T) {
	setAllRequired(t)
	t.Setenv("SHUTDOWN_TIMEOUT", "15m")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("15m should be accepted, got %v", err)
	}
	if cfg.ShutdownTimeout != 15*time.Minute {
		t.Errorf("ShutdownTimeout = %v, want 15m", cfg.ShutdownTimeout)
	}
}

// L3: REDIS_KEY_PREFIX rejects cluster-hash tags and control bytes.
// (setenv refuses NUL, so the NUL case is covered by
// TestValidateRedisKeyPrefix_DirectNUL below.)
func TestLoad_RedisKeyPrefix_ForbiddenBytes(t *testing.T) {
	bad := []string{
		"tenant-{42}:",
		"tenant{:",
		"tenant}:",
		"tenant\r:",
		"tenant\n:",
		"tenant\t:",
		"tenant\x7f:", // DEL
		"tenanté:",    // non-ASCII
	}
	for _, p := range bad {
		t.Run(p, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("REDIS_KEY_PREFIX", p)
			_, err := Load()
			if err == nil {
				t.Fatalf("expected error for REDIS_KEY_PREFIX=%q", p)
			}
			if !strings.Contains(err.Error(), "REDIS_KEY_PREFIX") {
				t.Errorf("error %q should mention REDIS_KEY_PREFIX", err)
			}
		})
	}
}

// The setenv path refuses NUL in env values on most OSes; hit the
// validator directly so the NUL byte is still covered.
func TestValidateRedisKeyPrefix_DirectNUL(t *testing.T) {
	if err := validateRedisKeyPrefix("tenant\x00:"); err == nil {
		t.Fatal("validateRedisKeyPrefix should reject NUL")
	}
}

func TestLoad_RedisKeyPrefix_AllowsPrintable(t *testing.T) {
	setAllRequired(t)
	t.Setenv("REDIS_KEY_PREFIX", "prod-mcp-v2:")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected printable prefix to be accepted: %v", err)
	}
	if cfg.RedisKeyPrefix != "prod-mcp-v2:" {
		t.Errorf("RedisKeyPrefix = %q, want %q", cfg.RedisKeyPrefix, "prod-mcp-v2:")
	}
}

// L8: PROXY_BASE_URL validation — https required, or http+loopback; no
// userinfo, no fragment, no non-root path.
func TestLoad_ProxyBaseURL_RejectsInvalid(t *testing.T) {
	cases := []struct {
		name, url string
	}{
		{"http_non_loopback", "http://example.com"},
		{"ftp_scheme", "ftp://example.com"},
		{"with_userinfo", "https://user:pass@example.com"},
		{"with_fragment", "https://example.com/#frag"},
		{"with_path", "https://example.com/base"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("PROXY_BASE_URL", tc.url)
			_, err := Load()
			if err == nil {
				t.Fatalf("expected error for PROXY_BASE_URL=%q", tc.url)
			}
			if !strings.Contains(err.Error(), "PROXY_BASE_URL") {
				t.Errorf("error %q should mention PROXY_BASE_URL", err)
			}
		})
	}
}

func TestLoad_ProxyBaseURL_AllowsValid(t *testing.T) {
	cases := []string{
		"https://proxy.example.com",
		"https://proxy.example.com/", // trailing slash trimmed
		"http://localhost:8080",
		"http://127.0.0.1:9090",
		"http://[::1]:8080",
	}
	for _, u := range cases {
		t.Run(u, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("PROXY_BASE_URL", u)
			if _, err := Load(); err != nil {
				t.Fatalf("PROXY_BASE_URL=%q should be accepted: %v", u, err)
			}
		})
	}
}

// TestLoad_ProxyBaseURL_RejectsOpaqueOrQuery covers the 3rd-party M3
// finding: validateProxyBaseURL used to accept "https:foo" (opaque
// URL) and "https://x?y=1" (query string). Both pollute downstream
// issuer metadata / WWW-Authenticate headers, so both are now
// rejected at startup.
func TestLoad_ProxyBaseURL_RejectsOpaqueOrQuery(t *testing.T) {
	bad := []string{
		"https:foo",               // opaque URL, Host=""
		"https:///callback",       // hostless authority
		"https://x?y=1",           // query string
		"https://proxy.example/?", // empty query (still RawQuery != "")
	}
	for _, u := range bad {
		t.Run(u, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("PROXY_BASE_URL", u)
			if _, err := Load(); err == nil {
				t.Fatalf("PROXY_BASE_URL=%q should be rejected", u)
			}
		})
	}
}

// TestLoad_UpstreamMCPURL_Validation covers the validator: absolute
// http(s) URL with host, no userinfo/query/fragment/opaque. A path IS
// allowed and becomes the proxy mount (verbatim both sides). A path
// that collides with a control-plane route owned by the proxy is
// rejected at startup.
func TestLoad_UpstreamMCPURL_Validation(t *testing.T) {
	cases := []struct {
		url string
		ok  bool
	}{
		{"http://mcp-backend:8080/mcp", true},
		{"http://mcp-backend:8080/api", true},
		{"https://mcp.internal.example/mcp", true},
		{"https://mcp.internal.example/api/v1/mcp", true},
		{"http://mcp-backend:8080", false},        // origin-only, no path
		{"http://mcp-backend:8080/", false},       // lone "/" is not a mount
		{"http://backend/token", false},           // collides with /token
		{"http://backend/.well-known/foo", false}, // under reserved
		{"ftp://mcp-backend/mcp", false},
		{"http:foo", false},                 // opaque
		{"http:///api", false},              // hostless
		{"https://backend/mcp?x=1", false},  // query
		{"https://u:p@backend/mcp", false},  // userinfo
		{"https://backend/mcp#frag", false}, // fragment
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("UPSTREAM_MCP_URL", tc.url)
			_, err := Load()
			if tc.ok && err != nil {
				t.Fatalf("UPSTREAM_MCP_URL=%q should be accepted: %v", tc.url, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("UPSTREAM_MCP_URL=%q should be rejected", tc.url)
			}
		})
	}
}

// TestLoad_UpstreamMCPURL_OriginOnlyHint verifies the error message
// on an origin-only URL includes a clean suggestion (no double slash
// when the user supplied a trailing "/").
func TestLoad_UpstreamMCPURL_OriginOnlyHint(t *testing.T) {
	cases := []struct {
		in         string
		wantInHint string
	}{
		{"http://backend", `"http://backend/mcp"`},
		{"http://backend/", `"http://backend/mcp"`},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("UPSTREAM_MCP_URL", tc.in)
			_, err := Load()
			if err == nil {
				t.Fatalf("UPSTREAM_MCP_URL=%q should be rejected", tc.in)
			}
			if !strings.Contains(err.Error(), tc.wantInHint) {
				t.Errorf("error hint should contain %s, got %q", tc.wantInHint, err)
			}
			if strings.Contains(err.Error(), "//mcp") {
				t.Errorf("error hint contains double slash: %q", err)
			}
		})
	}
}

// TestLoad_UpstreamMCPURL_MountPath verifies the derived MCP mount
// path: the path component drives both the public proxy mount and the
// per-resource discovery variants, with trailing-slash normalization.
func TestLoad_UpstreamMCPURL_MountPath(t *testing.T) {
	cases := []struct {
		in        string
		wantURL   string
		wantMount string
	}{
		{"http://backend:8080/mcp", "http://backend:8080/mcp", "/mcp"},
		{"http://backend:8080/mcp/", "http://backend:8080/mcp", "/mcp"},
		{"http://backend:8080/api/v1/mcp", "http://backend:8080/api/v1/mcp", "/api/v1/mcp"},
		{"http://backend:8080/api/v1/mcp/", "http://backend:8080/api/v1/mcp", "/api/v1/mcp"},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("UPSTREAM_MCP_URL", tc.in)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.UpstreamMCPURL != tc.wantURL {
				t.Errorf("UpstreamMCPURL = %q, want %q", cfg.UpstreamMCPURL, tc.wantURL)
			}
			if cfg.UpstreamMCPMountPath != tc.wantMount {
				t.Errorf("UpstreamMCPMountPath = %q, want %q", cfg.UpstreamMCPMountPath, tc.wantMount)
			}
		})
	}
}

// TestLoad_UpstreamMCPURL_RejectsRouterPatternChars pins the
// chi-pattern guard: `:`, `*`, `{`, `}` in the mount path would
// silently register router patterns instead of literal segments.
// Reject at startup so an operator's typo doesn't turn /api/:v/mcp
// into a path-parameter route.
func TestLoad_UpstreamMCPURL_RejectsRouterPatternChars(t *testing.T) {
	cases := []string{
		"http://backend:8080/api/:v/mcp",
		"http://backend:8080/api/*/mcp",
		"http://backend:8080/api/{v}/mcp",
		"http://backend:8080/mcp@1",
		"http://backend:8080/mcp+sub",
	}
	for _, in := range cases {
		t.Run(in, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("UPSTREAM_MCP_URL", in)
			_, err := Load()
			if err == nil {
				t.Fatalf("expected error for %q", in)
			}
			if !strings.Contains(err.Error(), "unreserved characters") {
				t.Errorf("error %q should mention unreserved characters", err)
			}
		})
	}
}

// TestLoad_UpstreamMCPURL_ReservedPrefix_NotShadowed pins the
// reserved-route collision check. The validator rejects exact match
// (`/healthz`) and a slash-bounded prefix (`/healthz/x`) but
// deliberately allows close-but-not-reserved siblings
// (`/healthzfoo`, `/registerx`) — chi mounts those as distinct routes
// from the control plane. This test locks the boundary so a future
// reserved-list addition (e.g. `/healthcheck`) is forced to think
// about the prefix-collision implication.
func TestLoad_UpstreamMCPURL_ReservedPrefix_NotShadowed(t *testing.T) {
	cases := []struct {
		path    string
		wantErr bool
	}{
		// Exact reserved route: rejected.
		{"/healthz", true},
		{"/register", true},
		{"/authorize", true},
		{"/consent", true},
		{"/consent/x", true},
		{"/callback", true},
		{"/token", true},
		// Slash-bounded prefix: rejected.
		{"/healthz/x", true},
		{"/.well-known/x", true},
		// Close-but-not-reserved sibling: ALLOWED. Mount is a
		// literal route, no shadowing risk.
		{"/healthzfoo", false},
		{"/registerx", false},
		{"/tokenize", false},
		{"/callbacks", false},
		{"/consents", false},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("UPSTREAM_MCP_URL", "http://backend:8080"+tc.path)
			_, err := Load()
			if tc.wantErr && err == nil {
				t.Fatalf("expected reserved-route error for %q, got nil", tc.path)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected %q to be allowed (non-reserved sibling), got error: %v", tc.path, err)
			}
		})
	}
}

// TestLoad_ProdMode_BlocksUnsafeFlags covers P1a: PROD_MODE=true must
// fail startup when any compatibility flag that relaxes a security
// control is set. Each violation is tested independently so the
// error message clearly names which one tripped the gate.
func TestLoad_ProdMode_BlocksUnsafeFlags(t *testing.T) {
	cases := []struct {
		name string
		// wantSubstr names the violation expected to fire: asserting
		// only that "PROD_MODE" appears lets any violation stand in for
		// any other, so a message rewritten to the empty string still
		// passed.
		wantSubstr string
		setup      func(t *testing.T)
	}{
		{"pkce_disabled", "PKCE_REQUIRED", func(t *testing.T) { t.Setenv("PKCE_REQUIRED", "false") }},
		{"compat_stateless", "COMPAT_ALLOW_STATELESS", func(t *testing.T) { t.Setenv("COMPAT_ALLOW_STATELESS", "true") }},
		{"redis_not_required", "REDIS_REQUIRED", func(t *testing.T) { t.Setenv("REDIS_REQUIRED", "false") }},
		{"rate_limit_disabled", "RATE_LIMIT_ENABLED", func(t *testing.T) { t.Setenv("RATE_LIMIT_ENABLED", "false") }},
		{"redis_url_unset", "REDIS_URL", func(t *testing.T) {
			// setAllRequired seeds a default REDIS_URL for PROD_MODE
			// compatibility; clear it explicitly for this case.
			t.Setenv("REDIS_URL", "")
		}},
		{"legacy_trust_proxy_headers", "TRUST_PROXY_HEADERS", func(t *testing.T) {
			t.Setenv("TRUST_PROXY_HEADERS", "true")
		}},
		{"insecure_oidc_http", "OIDC_ALLOW_INSECURE_HTTP", func(t *testing.T) {
			t.Setenv("OIDC_ALLOW_INSECURE_HTTP", "true")
			t.Setenv("OIDC_ISSUER_URL", "http://keycloak:8080/realms/mcp-demo")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("PROD_MODE", "true")
			tc.setup(t)
			_, err := Load()
			if err == nil {
				t.Fatalf("PROD_MODE=true with %s should fail startup", tc.name)
			}
			if !strings.Contains(err.Error(), "PROD_MODE") {
				t.Errorf("error should mention PROD_MODE, got %q", err)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("error should name %s, got %q", tc.wantSubstr, err)
			}
		})
	}
}

func TestConfig_SilentConsentWarning(t *testing.T) {
	cases := []struct {
		name     string
		setup    func(t *testing.T)
		wantWarn bool
	}{
		{"default_consent_on", func(*testing.T) {}, false},
		{"consent_off_open_registration", func(t *testing.T) {
			t.Setenv("RENDER_CONSENT_PAGE", "false")
		}, true},
		// Custom schemes are not judged by REDIRECT_URIS_ALLOWLIST, so the warning still fires.
		{"consent_off_custom_schemes_only", func(t *testing.T) {
			t.Setenv("RENDER_CONSENT_PAGE", "false")
			t.Setenv("REDIRECT_URIS_EXTRA", "com.example.app:/cb")
		}, true},
		{"consent_off_blank_allowlist", func(t *testing.T) {
			t.Setenv("RENDER_CONSENT_PAGE", "false")
			t.Setenv("REDIRECT_URIS_ALLOWLIST", " , ")
		}, true},
		{"consent_off_with_allowlist", func(t *testing.T) {
			t.Setenv("RENDER_CONSENT_PAGE", "false")
			t.Setenv("REDIRECT_URIS_ALLOWLIST", "https://app.example.com/cb")
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("PROD_MODE", "true")
			tc.setup(t)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() must not reject %s: %v", tc.name, err)
			}
			got := cfg.SilentConsentWarning()
			if tc.wantWarn && got == "" {
				t.Errorf("SilentConsentWarning() = empty, want non-empty warning")
			}
			if !tc.wantWarn && got != "" {
				t.Errorf("SilentConsentWarning() = %q, want empty", got)
			}
		})
	}
}

func TestLoad_ProdMode_AllowsTrustProxyHeadersWithCIDRs(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "true")
	t.Setenv("REDIS_URL", "redis://localhost:6379/0")
	t.Setenv("TRUST_PROXY_HEADERS", "true")
	t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/8")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("PROD_MODE with CIDR-scoped proxy trust should pass: %v", err)
	}
	if !cfg.TrustProxyHeaders {
		t.Error("TrustProxyHeaders should still reflect the configured legacy flag")
	}
	if len(cfg.TrustedProxyCIDRs) != 1 {
		t.Fatalf("TrustedProxyCIDRs len = %d, want 1", len(cfg.TrustedProxyCIDRs))
	}
}

// TestLoad_ProdMode_BlocksWeakSecret pins the hard-fail behaviour:
// PROD_MODE=true rejects a TOKEN_SIGNING_SECRET that matches an
// obvious-weakness pattern (all-same byte, or short repeating
// period). Same secret is accepted with a warning when
// PROD_MODE=false.
func TestLoad_ProdMode_BlocksWeakSecret(t *testing.T) {
	cases := []struct {
		name    string
		secret  string
		wantSub string // substring expected in the error message
	}{
		{"all_same_byte", strings.Repeat("a", 32), "single byte"},
		// The famous distinct-byte false-pass: 32 chars, exactly 16
		// distinct, period 16. Pre-fix this PASSED the entropy gate;
		// post-fix it must FAIL.
		{"period_16", "0123456789abcdef0123456789abcdef", "period"},
		{"period_3", strings.Repeat("abc", 11), "period"},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/prod_rejects", func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("PROD_MODE", "true")
			t.Setenv("REDIS_URL", "redis://localhost:6379/0")
			t.Setenv("TOKEN_SIGNING_SECRET", tc.secret)
			_, err := Load()
			if err == nil {
				t.Fatalf("expected error for weak secret %q under PROD_MODE=true", tc.name)
			}
			if !strings.Contains(err.Error(), "TOKEN_SIGNING_SECRET") {
				t.Errorf("error %q should mention TOKEN_SIGNING_SECRET", err)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error %q should mention %q", err, tc.wantSub)
			}
		})
		t.Run(tc.name+"/dev_warns", func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("PROD_MODE", "false")
			t.Setenv("REDIS_REQUIRED", "false")
			t.Setenv("TOKEN_SIGNING_SECRET", tc.secret)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("dev mode should accept weak secret with a warning, got error: %v", err)
			}
			if cfg.SecretWeaknessWarning() == "" {
				t.Error("SecretWeaknessWarning should be non-empty for a weak secret")
			}
		})
	}
}

// TestLoad_ProdMode_BlocksWeakPreviousSecret pins the same gate on
// rolling-rotation entries so a cutover cannot regress by carrying
// an old patterned secret in TOKEN_SIGNING_SECRETS_PREVIOUS.
func TestLoad_ProdMode_BlocksWeakPreviousSecret(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "true")
	t.Setenv("REDIS_URL", "redis://localhost:6379/0")
	// Strong primary (set by setAllRequired), weak previous.
	t.Setenv("TOKEN_SIGNING_SECRETS_PREVIOUS", strings.Repeat("b", 32))
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for patterned previous secret under PROD_MODE=true")
	}
	if !strings.Contains(err.Error(), "TOKEN_SIGNING_SECRETS_PREVIOUS") {
		t.Errorf("error %q should mention TOKEN_SIGNING_SECRETS_PREVIOUS", err)
	}
}

// TestLoad_ProdMode_PassesWithSafeDefaults ensures PROD_MODE=true does
// NOT fail when every safety flag is in its default (secure) state
// and REDIS_URL is configured.
func TestLoad_ProdMode_PassesWithSafeDefaults(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "true")
	t.Setenv("REDIS_URL", "redis://localhost:6379/0")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("PROD_MODE with safe defaults should pass: %v", err)
	}
	if !cfg.ProdMode {
		t.Error("ProdMode should be true after PROD_MODE=true")
	}
}

// TestLoad_TokenSigningSecretsPrevious covers G4.1: env-var parsing
// for rolling key rotation. Whitespace-separated so operators can
// paste multi-line blocks from a secret manager; each entry must
// clear the 32-byte floor.
func TestLoad_TokenSigningSecretsPrevious(t *testing.T) {
	// Use non-periodic 32-byte fixtures so the PROD_MODE
	// obvious-weakness check doesn't trip — this test covers
	// parsing / whitespace-splitting / length-floor, not the
	// weakness gate (covered separately).
	longA := "0123456789abcdef0123456789abcdee"
	longB := "fedcba9876543210fedcba9876543211"
	t.Run("single_previous", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("TOKEN_SIGNING_SECRETS_PREVIOUS", longA)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if len(cfg.TokenSigningSecretsPrevious) != 1 {
			t.Errorf("want 1 previous key, got %d", len(cfg.TokenSigningSecretsPrevious))
		}
	})
	t.Run("multiple_whitespace_separated", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("TOKEN_SIGNING_SECRETS_PREVIOUS", longA+" \t\n"+longB)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if len(cfg.TokenSigningSecretsPrevious) != 2 {
			t.Errorf("want 2 previous keys, got %d", len(cfg.TokenSigningSecretsPrevious))
		}
	})
	t.Run("short_secret_fails", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("TOKEN_SIGNING_SECRETS_PREVIOUS", "too-short")
		if _, err := Load(); err == nil {
			t.Fatal("short previous secret must fail startup")
		}
	})
	t.Run("unset_empty", func(t *testing.T) {
		setAllRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.TokenSigningSecretsPrevious != nil {
			t.Errorf("unset should yield nil, got %v", cfg.TokenSigningSecretsPrevious)
		}
	})
}

// TestLoad_TrustedProxyCIDRs covers P1c: parse a comma-separated CIDR
// list, reject typos, take precedence over the legacy bool.
func TestLoad_TrustedProxyCIDRs(t *testing.T) {
	t.Run("parses_multiple", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/8, 172.16.0.0/12 ,192.168.0.0/16")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if len(cfg.TrustedProxyCIDRs) != 3 {
			t.Errorf("want 3 CIDRs, got %d", len(cfg.TrustedProxyCIDRs))
		}
	})
	t.Run("rejects_typo", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/80")
		if _, err := Load(); err == nil {
			t.Fatal("invalid CIDR should fail startup")
		}
	})
	t.Run("unset_empty", func(t *testing.T) {
		setAllRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.TrustedProxyCIDRs != nil {
			t.Errorf("unset should yield nil, got %v", cfg.TrustedProxyCIDRs)
		}
	})
}

// TestLoad_TrustedProxyHeader covers R2-H1 wiring: optional opt-in
// header pin, allowlisted to the three forms operators realistically
// use, typo rejected at startup.
func TestLoad_TrustedProxyHeader(t *testing.T) {
	t.Run("default_unset_yields_empty", func(t *testing.T) {
		setAllRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.TrustedProxyHeader != "" {
			t.Errorf("want empty default, got %q", cfg.TrustedProxyHeader)
		}
	})
	t.Run("accepts_x_real_ip", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("TRUSTED_PROXY_HEADER", "X-Real-IP")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.TrustedProxyHeader != "X-Real-Ip" {
			t.Errorf("want canonical X-Real-Ip, got %q", cfg.TrustedProxyHeader)
		}
	})
	t.Run("accepts_true_client_ip_lowercase", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("TRUSTED_PROXY_HEADER", "true-client-ip")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.TrustedProxyHeader != "True-Client-Ip" {
			t.Errorf("want canonical True-Client-Ip, got %q", cfg.TrustedProxyHeader)
		}
	})
	t.Run("rejects_unknown", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("TRUSTED_PROXY_HEADER", "X-Custom-Forwarded")
		if _, err := Load(); err == nil {
			t.Fatal("unknown header value should fail startup")
		}
	})
}

// TestLoad_UpstreamAuthorizationHeader covers the
// UPSTREAM_AUTHORIZATION_HEADER feature: operator supplies the full
// header value (scheme + credentials); Config captures it verbatim.
func TestLoad_UpstreamAuthorizationHeader(t *testing.T) {
	t.Run("unset_empty", func(t *testing.T) {
		setAllRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.UpstreamAuthorization != "" {
			t.Errorf("want empty, got %q", cfg.UpstreamAuthorization)
		}
	})
	t.Run("full_header_value", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("UPSTREAM_AUTHORIZATION_HEADER", "Bearer upstream-xyz")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.UpstreamAuthorization != "Bearer upstream-xyz" {
			t.Errorf("want %q, got %q", "Bearer upstream-xyz", cfg.UpstreamAuthorization)
		}
	})
}

// TestLoad_UpstreamForwardIdPToken covers the forwarding toggle: off by
// default, only an explicit "true" turns it on, and it cannot coexist
// with the static upstream Authorization header.
func TestLoad_UpstreamForwardIdPToken(t *testing.T) {
	t.Run("default_off", func(t *testing.T) {
		setAllRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.UpstreamForwardIdPToken {
			t.Error("UpstreamForwardIdPToken = true by default, want false")
		}
	})
	t.Run("explicit_true", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("UPSTREAM_FORWARD_IDP_TOKEN", "TRUE")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !cfg.UpstreamForwardIdPToken {
			t.Error("UpstreamForwardIdPToken = false, want true")
		}
	})
	t.Run("non_true_value_stays_off", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("UPSTREAM_FORWARD_IDP_TOKEN", "yes")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.UpstreamForwardIdPToken {
			t.Error("UpstreamForwardIdPToken = true for \"yes\", want false (only \"true\" opts in)")
		}
	})
	t.Run("conflicts_with_upstream_authorization_header", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("UPSTREAM_FORWARD_IDP_TOKEN", "true")
		t.Setenv("UPSTREAM_AUTHORIZATION_HEADER", "Bearer upstream-xyz")
		_, err := Load()
		if err == nil {
			t.Fatal("Load accepted UPSTREAM_FORWARD_IDP_TOKEN together with UPSTREAM_AUTHORIZATION_HEADER")
		}
		for _, name := range []string{"UPSTREAM_FORWARD_IDP_TOKEN", "UPSTREAM_AUTHORIZATION_HEADER"} {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("error %q does not name %s", err, name)
			}
		}
	})
	t.Run("requires_redis_under_prod_mode", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("REDIS_URL", "")
		t.Setenv("UPSTREAM_FORWARD_IDP_TOKEN", "true")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "UPSTREAM_FORWARD_IDP_TOKEN=true requires REDIS_URL") {
			t.Fatalf("Load = %v, want the forwarding error naming REDIS_URL", err)
		}
	})
	t.Run("no_redis_allowed_outside_prod_mode", func(t *testing.T) {
		// main then falls back to the in-memory replay store.
		setAllRequired(t)
		t.Setenv("PROD_MODE", "false")
		t.Setenv("REDIS_REQUIRED", "false")
		t.Setenv("REDIS_URL", "")
		t.Setenv("UPSTREAM_FORWARD_IDP_TOKEN", "true")
		cfg, err := Load()
		if err != nil || !cfg.UpstreamForwardIdPToken || cfg.RedisURL != "" {
			t.Fatalf("Load = %+v, %v; want forwarding on without REDIS_URL", cfg, err)
		}
	})
	t.Run("static_header_alone_still_allowed", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("UPSTREAM_FORWARD_IDP_TOKEN", "false")
		t.Setenv("UPSTREAM_AUTHORIZATION_HEADER", "Bearer upstream-xyz")
		if _, err := Load(); err != nil {
			t.Fatalf("Load: %v", err)
		}
	})
}

func TestLoad_OIDCExtraScopes(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		want   []string
		errSub string
	}{
		{name: "unset", raw: "", want: nil},
		{name: "single", raw: "api://upstream-app/access_as_user", want: []string{"api://upstream-app/access_as_user"}},
		{name: "whitespace_separated", raw: "  api://upstream-app/access_as_user\toffline_access\n", want: []string{"api://upstream-app/access_as_user", "offline_access"}},
		{name: "base_scopes_dropped", raw: "openid offline_access email profile", want: []string{"offline_access"}},
		{name: "duplicates_dropped", raw: "offline_access offline_access groups", want: []string{"offline_access", "groups"}},
		{name: "quote_rejected", raw: `offline_access "bad"`, errSub: "OIDC_EXTRA_SCOPES"},
		{name: "backslash_rejected", raw: `bad\scope`, errSub: "OIDC_EXTRA_SCOPES"},
		{name: "non_ascii_rejected", raw: "scöpe", errSub: "OIDC_EXTRA_SCOPES"},
		{name: "control_char_rejected", raw: "bad\x01scope", errSub: "OIDC_EXTRA_SCOPES"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("OIDC_EXTRA_SCOPES", tc.raw)
			cfg, err := Load()
			if tc.errSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("Load error = %v, want one containing %q", err, tc.errSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !slices.Equal(cfg.OIDCExtraScopes, tc.want) {
				t.Errorf("OIDCExtraScopes = %q, want %q", cfg.OIDCExtraScopes, tc.want)
			}
		})
	}
}

func TestOIDCScopes_BasePlusExtras(t *testing.T) {
	c := &Config{OIDCExtraScopes: []string{"api://upstream-app/access_as_user", "offline_access"}}
	want := []string{"openid", "email", "profile", "api://upstream-app/access_as_user", "offline_access"}
	got := c.OIDCScopes()
	if !slices.Equal(got, want) {
		t.Fatalf("OIDCScopes() = %q, want %q", got, want)
	}
	// Appending to one result must not leak into the next or into the
	// shared base list.
	_ = append(got[:3], "mutated")
	if again := c.OIDCScopes(); !slices.Equal(again, want) {
		t.Errorf("OIDCScopes() after caller mutation = %q, want %q", again, want)
	}
	if !slices.Equal(baseOIDCScopes, []string{"openid", "email", "profile"}) {
		t.Errorf("baseOIDCScopes mutated: %q", baseOIDCScopes)
	}
	if got := (&Config{}).OIDCScopes(); !slices.Equal(got, baseOIDCScopes) {
		t.Errorf("OIDCScopes() without extras = %q, want the base scopes", got)
	}
}

func TestForwardingScopeWarning(t *testing.T) {
	cases := []struct {
		name     string
		cfg      Config
		wantWarn bool
	}{
		{name: "forwarding_off", cfg: Config{}, wantWarn: false},
		{name: "forwarding_off_with_scopes", cfg: Config{OIDCExtraScopes: []string{"offline_access"}}, wantWarn: false},
		{name: "forwarding_on_no_scopes", cfg: Config{UpstreamForwardIdPToken: true}, wantWarn: true},
		{name: "forwarding_on_with_scopes", cfg: Config{UpstreamForwardIdPToken: true, OIDCExtraScopes: []string{"offline_access"}}, wantWarn: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.cfg.ForwardingScopeWarning()
			if (got != "") != tc.wantWarn {
				t.Errorf("ForwardingScopeWarning() = %q, want warning=%v", got, tc.wantWarn)
			}
		})
	}
}

func TestLoad_OIDCIssuerURL_AllowsExplicitDevCleartext(t *testing.T) {
	setAllRequired(t)
	t.Setenv("PROD_MODE", "false")
	t.Setenv("OIDC_ALLOW_INSECURE_HTTP", "true")
	t.Setenv("OIDC_ISSUER_URL", "http://keycloak:8080/realms/mcp-demo")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected explicit dev cleartext issuer to be accepted: %v", err)
	}
	if cfg.OIDCIssuerURL != "http://keycloak:8080/realms/mcp-demo" {
		t.Errorf("OIDCIssuerURL = %q", cfg.OIDCIssuerURL)
	}
}

// TestLoad_OIDCIssuerURL_RejectsCleartextAndHostless covers the
// 3rd-party H2 finding: OIDC_ISSUER_URL used to accept any non-empty
// string. Cleartext http:// to a real IdP exposes the client secret
// during discovery and the authorization-code exchange.
func TestLoad_OIDCIssuerURL_RejectsCleartextAndHostless(t *testing.T) {
	cases := []struct {
		issuer string
		ok     bool
	}{
		{"https://idp.example.com", true},
		{"https://idp.example.com/realms/x", true},
		{"http://localhost:8080", true}, // loopback dev
		{"http://127.0.0.1/realms/dev", true},
		{"http://idp.example.com", false}, // cleartext external
		{"ftp://idp.example.com", false},  // unsupported scheme
		{"https:idp.example.com", false},  // opaque, Host=""
		{"https:///realms/x", false},      // hostless
		{"not a url at all %%%", false},   // parse error
	}
	for _, tc := range cases {
		t.Run(tc.issuer, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("OIDC_ISSUER_URL", tc.issuer)
			_, err := Load()
			if tc.ok && err != nil {
				t.Fatalf("OIDC_ISSUER_URL=%q should be accepted: %v", tc.issuer, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("OIDC_ISSUER_URL=%q should be rejected", tc.issuer)
			}
		})
	}
}

// GROUPS_CLAIM_MAX_BYTES is operator-tunable but bounded at both ends:
// the ceiling is measured (TestGroupsCeilingFitsHeaderBudget), and the
// floor stops a typo truncating every user's groups to nothing.
func TestLoad_GroupsClaimMaxBytes(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    int
		wantErr string
	}{
		{"default when unset", "", token.DefaultGroupsMaxBytes, ""},
		{"accepted mid-range", "6144", 6144, ""},
		{"accepted at floor", "1024", 1024, ""},
		{"accepted at ceiling", "40960", 40960, ""},
		{"below floor rejected", "512", 0, "must be >= 1024"},
		{"above ceiling rejected", "49152", 0, "must be <= 40960"},
		{"non-integer rejected", "8k", 0, "must be an integer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			if tc.raw != "" {
				t.Setenv("GROUPS_CLAIM_MAX_BYTES", tc.raw)
			}
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("GROUPS_CLAIM_MAX_BYTES=%q should fail startup", tc.raw)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error should contain %q, got %q", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.GroupsClaimMaxBytes != tc.want {
				t.Errorf("GroupsClaimMaxBytes = %d, want %d", cfg.GroupsClaimMaxBytes, tc.want)
			}
		})
	}
}

func TestLoad_MaxRedirectURIs(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    int
		wantErr string
	}{
		{"default when unset", "", DefaultMaxRedirectURIs, ""},
		{"accepted mid-range", "10", 10, ""},
		{"accepted at floor", "1", 1, ""},
		{"accepted at ceiling", "100", MaxRedirectURIsCap, ""},
		{"zero rejected", "0", 0, "must be >= 1"},
		{"negative rejected", "-5", 0, "must be >= 1"},
		{"above ceiling rejected", "101", 0, "must be <= 100"},
		{"non-integer rejected", "ten", 0, "must be an integer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			if tc.raw != "" {
				t.Setenv("MAX_REDIRECT_URIS", tc.raw)
			}
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("MAX_REDIRECT_URIS=%q should fail startup", tc.raw)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error should contain %q, got %q", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.MaxRedirectURIs != tc.want {
				t.Errorf("MaxRedirectURIs = %d, want %d", cfg.MaxRedirectURIs, tc.want)
			}
		})
	}
}

// The GROUPS_CLAIM_MAX_BYTES ceiling exists so a budget the config
// accepts still mints a token that fits the server's header block. Both
// bounds are DERIVED here, never restated: an earlier version of this
// test carried its own copy of the ceiling and stayed green when the
// real one moved, which is the exact failure it was written to prevent.
func TestGroupsCeilingFitsHeaderBudget(t *testing.T) {
	// Ceiling: probe what Load() actually accepts.
	accepted := func(n int) bool {
		setAllRequired(t)
		t.Setenv("GROUPS_CLAIM_MAX_BYTES", strconv.Itoa(n))
		_, err := Load()
		return err == nil
	}
	lo, hi := 1024, 64<<10
	if !accepted(lo) {
		t.Fatalf("the documented floor %d is rejected — this test cannot find the ceiling", lo)
	}
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if accepted(mid) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	ceiling := lo

	// Header budget: read it from the server main actually builds.
	src, err := os.ReadFile(filepath.Join("..", "main.go"))
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	m := regexp.MustCompile(`MaxHeaderBytes:\s+(\d+)\s*<<\s*(\d+)`).FindSubmatch(src)
	if m == nil {
		t.Fatal("no MaxHeaderBytes shift literal in main.go — this test went blind")
	}
	base, _ := strconv.Atoi(string(m[1]))
	shift, _ := strconv.Atoi(string(m[2]))
	maxHeaderBytes := base << shift

	// Room the rest of a request's headers need beside the bearer token.
	const otherHeaders = 1 << 10

	tm, err := token.NewManager([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	tm.SetGroupsMaxBytes(ceiling)
	var groups []string
	for total := 0; ; {
		g := fmt.Sprintf("CN=application-platform-engineering-team-members-%04d,OU=Security Groups,OU=Corporate,DC=corp,DC=example,DC=com", len(groups))
		if total+len(g)+1 > ceiling {
			break
		}
		groups = append(groups, g)
		total += len(g) + 1
	}
	at, _, err := tm.Issue("https://proxy.example", "subject-1234", "user@example.com", "client-uuid", groups, time.Hour, "https://proxy.example/mcp")
	if err != nil {
		t.Fatal(err)
	}
	line := len("Authorization: Bearer ") + len(at)
	if line+otherHeaders > maxHeaderBytes {
		t.Errorf("at the config ceiling (%d B of groups) the Authorization header is %d B; with %d B for other headers that exceeds MaxHeaderBytes %d — lower the ceiling in config.go or raise MaxHeaderBytes in main.go",
			ceiling, line, otherHeaders, maxHeaderBytes)
	}
	t.Logf("derived ceiling %d B, derived MaxHeaderBytes %d B -> Authorization %d B, %d B spare", ceiling, maxHeaderBytes, line, maxHeaderBytes-line)
}

// TestLoad_RedirectURIsExtra pins the REDIRECT_URIS_EXTRA contract:
// exact URIs or <scheme>://*, everything else fails startup with a
// reason-specific error.
func TestLoad_RedirectURIsExtra(t *testing.T) {
	t.Run("unset yields empty allowlist", func(t *testing.T) {
		setAllRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.RedirectURIsExtra.Entries()) != 0 {
			t.Errorf("Entries = %v, want empty", cfg.RedirectURIsExtra.Entries())
		}
		if cfg.RedirectURIsExtra.Check("warp://x/cb") == nil {
			t.Error("empty allowlist allowed warp://x/cb")
		}
	})

	t.Run("accepts exact, wildcard and host-less entries", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("REDIRECT_URIS_EXTRA", " warp://dev.warp.Warp-Stable/mcp/callback , , vscode://h/cb?windowId=1&x=a%20b , warp://h/caf%C3%A9?q=%C3%A9 , myapp://h/a%20b%2Fc , CuRsOr://* , com.example.app:/cb , Warp://h/cb , cursor://* , warp://h/cb , warp://x/"+strings.Repeat("a", 503))
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		// Duplicates (after scheme lower-casing) are dropped; 512 chars is the inclusive cap.
		want := []string{"warp://dev.warp.Warp-Stable/mcp/callback", "vscode://h/cb?windowId=1&x=a%20b", "warp://h/caf%C3%A9?q=%C3%A9", "myapp://h/a%20b%2Fc", "cursor://*", "com.example.app:/cb", "warp://h/cb", "warp://x/" + strings.Repeat("a", 503)}
		if !slices.Equal(cfg.RedirectURIsExtra.Entries(), want) {
			t.Errorf("Entries = %v, want %v", cfg.RedirectURIsExtra.Entries(), want)
		}
		for raw, allowed := range map[string]bool{
			"warp://dev.warp.Warp-Stable/mcp/callback": true,
			"warp://dev.warp.Warp-Stable/mcp/other":    false,
			"cursor://anything/at/all":                 true,
			"CURSOR://anything":                        true,
			"com.example.app:/cb":                      true,
			"com.example.app:/other":                   false,
			"https://dev.warp.Warp-Stable/cb":          false,
			"warp://h/cb":                              true,
			"WARP://h/cb":                              true,
			"cursor://evil.com@x/cb":                   false,
			"cursor://h/cb#f":                          false,
			"cursor:foo":                               false,
			"cursor://h/cb?q=a b":                      false,
		} {
			if got := cfg.RedirectURIsExtra.Check(raw) == nil; got != allowed {
				t.Errorf("Check(%q) == nil is %v, want %v", raw, got, allowed)
			}
		}
	})

	for _, bad := range []struct{ name, val, wantErr string }{
		{"bare wildcard", "*", "wildcards are only supported"},
		{"path wildcard", "warp://host/*", "wildcards are only supported"},
		{"scheme wildcard", "*://x", "wildcards are only supported"},
		{"opaque wildcard", "warp:*", "wildcards are only supported"},
		{"double wildcard", "*://*", "wildcards are only supported"},
		{"empty scheme wildcard", "://*", "missing or invalid scheme"},
		{"https exact", "https://x/cb", `scheme "https" is not allowed`},
		{"http uppercase exact", "HTTP://localhost/cb", `scheme "http" is not allowed`},
		{"https wildcard", "HTTPS://*", `scheme "https" is not allowed`},
		{"intent", "intent://x/cb", `scheme "intent" is not allowed`},
		{"view-source wildcard", "view-source://*", `scheme "view-source" is not allowed`},
		{"jar", "jar://x/cb", `scheme "jar" is not allowed`},
		{"filesystem", "filesystem://x/cb", `scheme "filesystem" is not allowed`},
		{"chrome", "chrome://settings/x", `scheme "chrome" is not allowed`},
		{"chrome-extension wildcard", "chrome-extension://*", `scheme "chrome-extension" is not allowed`},
		{"moz-extension", "moz-extension://x/cb", `scheme "moz-extension" is not allowed`},
		{"ms-settings", "ms-settings://x/cb", `scheme "ms-settings" is not allowed`},
		{"ws", "ws://x/cb", `scheme "ws" is not allowed`},
		{"wss wildcard", "WSS://*", `scheme "wss" is not allowed`},
		{"ms-msdt", "ms-msdt://x/cb", `scheme "ms-msdt" is not allowed`},
		{"search-ms wildcard", "search-ms://*", `scheme "search-ms" is not allowed`},
		{"search", "search://x/cb", `scheme "search" is not allowed`},
		{"ms-officecmd", "ms-officecmd://x/cb", `scheme "ms-officecmd" is not allowed`},
		{"ms-word", "MS-WORD://x/cb", `scheme "ms-word" is not allowed`},
		{"ms-excel wildcard", "ms-excel://*", `scheme "ms-excel" is not allowed`},
		{"ms-powerpoint", "ms-powerpoint://x/cb", `scheme "ms-powerpoint" is not allowed`},
		{"quote in host", `warp://a"b/cb`, "must not contain unencoded spaces"},
		{"markup in host", "warp://a<script>/cb", "must not contain unencoded spaces"},
		{"space in query", "warp://h/cb?q=a b", "must not contain unencoded spaces"},
		{"control byte", "warp://h/c\x7fb", "invalid control character"},
		{"bad escape in query", "warp://h/cb?x=%zz", "invalid percent-escape"},
		{"semicolon query", "warp://h/cb?a=1;b=2", "must not use ';' separators"},
		{"non-ASCII query", "warp://h/cb?q=é", "must not contain unencoded spaces"},
		{"non-ASCII path", "warp://h/café", "must not contain unencoded spaces"},
		{"non-ASCII host", "warp://hé/cb", "must not contain unencoded spaces"},
		{"control byte 0x01", "warp://h/a\x01b", "invalid control character"},
		{"control byte in query", "warp://h/cb?q=a\x01b", "invalid control character"},
		{"encoded NUL", "myapp://h/%00", "percent-encoded control characters"},
		{"encoded CRLF", "myapp://h/%0d%0a", "percent-encoded control characters"},
		{"encoded DEL", "myapp://h/%7F", "percent-encoded control characters"},
		{"encoded US in query", "myapp://h/cb?x=%1f", "percent-encoded control characters"},
		{"trailing percent in query", "warp://h/cb?x=%", "invalid percent-escape"},
		{"truncated escape in query", "warp://h/cb?x=%0", "invalid percent-escape"},
		{"double percent in query", "warp://h/cb?x=%%", "invalid percent-escape"},
		{"encoded CR in query", "warp://h/cb?x=%0D", "percent-encoded control characters"},
		{"ms-access", "ms-access://x/cb", `scheme "ms-access" is not allowed`},
		{"ms-visio", "ms-visio://x/cb", `scheme "ms-visio" is not allowed`},
		{"ms-project", "ms-project://x/cb", `scheme "ms-project" is not allowed`},
		{"ms-publisher", "ms-publisher://x/cb", `scheme "ms-publisher" is not allowed`},
		{"ms-spd", "ms-spd://x/cb", `scheme "ms-spd" is not allowed`},
		{"ms-infopath", "ms-infopath://x/cb", `scheme "ms-infopath" is not allowed`},
		{"onenote", "onenote://x/cb", `scheme "onenote" is not allowed`},
		{"microsoft-edge", "microsoft-edge://x/cb", `scheme "microsoft-edge" is not allowed`},
		{"ie.http", "ie.http://x/cb", `scheme "ie.http" is not allowed`},
		{"jnlp", "jnlp://x/cb", `scheme "jnlp" is not allowed`},
		{"jnlps", "jnlps://x/cb", `scheme "jnlps" is not allowed`},
		{"ms-search", "ms-search://x/cb", `scheme "ms-search" is not allowed`},
		{"ms-help", "ms-help://x/cb", `scheme "ms-help" is not allowed`},
		{"ldap", "ldap://x/cb", `scheme "ldap" is not allowed`},
		{"ms-quick-assist", "ms-quick-assist://x/cb", `scheme "ms-quick-assist" is not allowed`},
		{"ms-browser-extension", "ms-browser-extension://x/cb", `scheme "ms-browser-extension" is not allowed`},
		{"x-apple.systempreferences", "x-apple.systempreferences://x/cb", `scheme "x-apple.systempreferences" is not allowed`},
		{"ms-cxh", "ms-cxh://x/cb", `scheme "ms-cxh" is not allowed`},
		{"ms-cxh-full", "ms-cxh-full://x/cb", `scheme "ms-cxh-full" is not allowed`},
		{"ms-appinstaller wildcard", "ms-appinstaller://*", `scheme "ms-appinstaller" is not allowed`},
		{"its", "its://x/cb", `scheme "its" is not allowed`},
		{"ms-its", "ms-its://x/cb", `scheme "ms-its" is not allowed`},
		{"mk", "mk://x/cb", `scheme "mk" is not allowed`},
		{"hcp", "hcp://x/cb", `scheme "hcp" is not allowed`},
		{"res", "res://x/cb", `scheme "res" is not allowed`},
		{"shell wildcard", "SHELL://*", `scheme "shell" is not allowed`},
		{"smb", "smb://x/cb", `scheme "smb" is not allowed`},
		{"no host no path", "myapp://", "must include a host or a path"},
		{"bare scheme", "myapp:", "must include a host or a path"},
		{"space in path", "warp://x/c b", "must not contain unencoded spaces"},
		{"quote in path", `warp://x/c"b`, "must not contain unencoded spaces"},
		{"lt in path", "warp://x/c<b", "must not contain unencoded spaces"},
		{"gt in path", "warp://x/c>b", "must not contain unencoded spaces"},
		{"non-canonical pipe", "warp://x/a|b", "must be in canonical form"},
		{"javascript", "javascript://x", `scheme "javascript" is not allowed`},
		{"javascript wildcard", "JavaScript://*", `scheme "javascript" is not allowed`},
		{"data", "data:text/html;base64", `scheme "data" is not allowed`},
		{"file", "file:///etc/passwd", `scheme "file" is not allowed`},
		{"vbscript", "vbscript:msgbox", `scheme "vbscript" is not allowed`},
		{"blob", "blob:https://x/uuid", `scheme "blob" is not allowed`},
		{"about", "about:blank", `scheme "about" is not allowed`},
		{"fragment", "warp://x/cb#frag", "must not contain a fragment"},
		{"trailing bare #", "warp://x/cb#", "must not contain a fragment"},
		{"userinfo", "warp://user@x/cb", "must not contain userinfo"},
		{"opaque", "warp:foo", "opaque URI"},
		{"empty scheme", "://x", "invalid URI"},
		{"no scheme", "dev.warp.Warp-Stable/cb", "missing or invalid scheme"},
		{"garbage", "warp://x/%zz", "invalid URI"},
		{"513 bytes, 261 characters", "warp://x/" + strings.Repeat("é", 252), "exceeds 512 bytes"},
	} {
		t.Run("rejects "+bad.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("REDIRECT_URIS_EXTRA", "warp://ok/cb,"+bad.val)
			_, err := Load()
			if err == nil {
				t.Fatalf("Load() unexpectedly succeeded for %q", bad.val)
			}
			if !strings.HasPrefix(err.Error(), "REDIRECT_URIS_EXTRA: ") || !strings.Contains(err.Error(), bad.wantErr) {
				t.Errorf("error = %q, want REDIRECT_URIS_EXTRA prefix and %q", err, bad.wantErr)
			}
		})
	}
}

// TestRedirectAllowlist_NeverAllowsHTTP pins the defense-in-depth guard
// in Check: http(s) keep their own rules even if a map entry leaks in.
func TestRedirectAllowlist_NeverAllowsHTTP(t *testing.T) {
	a := RedirectAllowlist{
		exact:   map[string]bool{"https://x/cb": true, "http://x/cb": true},
		schemes: map[string]bool{"https": true, "http": true},
	}
	for _, raw := range []string{"https://x/cb", "http://x/cb", "HTTPS://x/cb"} {
		if a.Check(raw) == nil {
			t.Errorf("Check(%q) = nil, want an error", raw)
		}
	}
}

// TestLoad_RedirectURIsAllowlist pins the REDIRECT_URIS_ALLOWLIST
// contract: exact http(s) URIs that /register would accept on their own,
// everything else fails startup with a reason-specific error.
func TestLoad_RedirectURIsAllowlist(t *testing.T) {
	exact := func(requested, entry string) bool { return requested == entry }

	t.Run("unset yields no restriction", func(t *testing.T) {
		setAllRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.RedirectURIsAllowlist.Entries()) != 0 || !cfg.RedirectURIsAllowlist.Allows("https://any.example/cb", exact) {
			t.Errorf("Entries = %v; want empty and every URI allowed", cfg.RedirectURIsAllowlist.Entries())
		}
	})

	t.Run("blank-only value yields no restriction", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("REDIRECT_URIS_ALLOWLIST", " , ,")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.RedirectURIsAllowlist.Entries()) != 0 {
			t.Errorf("Entries = %v for a blank-only value, want empty", cfg.RedirectURIsAllowlist.Entries())
		}
	})

	t.Run("accepts https and loopback http entries", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("REDIRECT_URIS_ALLOWLIST", " https://app.example.com/oauth/callback , , http://127.0.0.1/cb , http://localhost/cb?x=1 , http://[::1]/cb , http://localhost./cb , HTTPS://App.Example.com/cb , https://app.example.com/oauth/callback , https://App.Example.com/cb , https://app.example.com:8443/cb , https://x/"+strings.Repeat("a", 502))
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		// Scheme lower-cased, host case kept; duplicates (after lower-casing)
		// dropped; a non-loopback port stays; 512 chars is the inclusive cap.
		want := []string{"https://app.example.com/oauth/callback", "http://127.0.0.1/cb", "http://localhost/cb?x=1", "http://[::1]/cb", "http://localhost./cb", "https://App.Example.com/cb", "https://app.example.com:8443/cb", "https://x/" + strings.Repeat("a", 502)}
		if !slices.Equal(cfg.RedirectURIsAllowlist.Entries(), want) {
			t.Errorf("Entries = %v, want %v", cfg.RedirectURIsAllowlist.Entries(), want)
		}
	})

	t.Run("accepts one * in the path", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("REDIRECT_URIS_ALLOWLIST", "https://shared.example/redirect/*-0a1b2c3d, HTTPS://app.example.com/*,https://app.example.com/a/*/cb,https://app.example.com:8443/x*y,https://x/*"+strings.Repeat("a", 501))
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"https://shared.example/redirect/*-0a1b2c3d", "https://app.example.com/*", "https://app.example.com/a/*/cb", "https://app.example.com:8443/x*y", "https://x/*" + strings.Repeat("a", 501)}
		if !slices.Equal(cfg.RedirectURIsAllowlist.Entries(), want) {
			t.Errorf("Entries = %v, want %v", cfg.RedirectURIsAllowlist.Entries(), want)
		}
	})

	for _, bad := range []struct {
		name, val, wantErr string
	}{
		{"wildcard host", "https://*.example.com/cb", "* is only supported in the path"},
		{"wildcard host suffix", "https://app.example.com*/cb", "* is only supported in the path"},
		{"wildcard host, no path", "https://app.example.com*", "* is only supported in the path"},
		{"wildcard port", "https://app.example.com:*/cb", "* is only supported in the path"},
		{"wildcard scheme", "http*://app.example.com/cb", "* is only supported in the path"},
		{"wildcard userinfo", "https://*@app.example.com/cb", "* is only supported in the path"},
		{"bare wildcard", "*", "missing or invalid scheme"},
		{"two wildcards", "https://app.example.com/*/*", "only one * is supported per entry"},
		{"double wildcard", "https://app.example.com/**", "only one * is supported per entry"},
		{"wildcard on loopback", "http://127.0.0.1/*", "* is not supported in a loopback entry"},
		{"wildcard on https localhost", "https://localhost/cb/*", "* is not supported in a loopback entry"},
		{"wildcard in query", "https://app.example.com/cb?x=*", "* is not supported in an entry with a query"},
		{"wildcard before query", "https://app.example.com/*?x=1", "* is not supported in an entry with a query"},
		{"wildcard before bare ?", "https://app.example.com/*?", "* is not supported in an entry with a query"},
		{"wildcard before fragment", "https://app.example.com/*#f", "must not contain a fragment"},
		{"wildcard ending a percent-escape", "https://app.example.com/%2*", "malformed URI"},
		{"wildcard inside a percent-escape", "https://app.example.com/%*e", "malformed URI"},
		{"wildcard custom scheme", "warp://host/*", `scheme "warp" is not http or https`},
		{"wildcard http non-loopback", "http://app.example.com/*", "must use HTTPS for non-loopback addresses"},
		{"custom scheme", "warp://dev.warp.Warp-Stable/mcp/callback", `scheme "warp" is not http or https; list custom-scheme URIs in REDIRECT_URIS_EXTRA`},
		{"no scheme", "app.example.com/cb", "missing or invalid scheme"},
		{"empty scheme", "://app.example.com/cb", "malformed URI"},
		{"loopback with port", "http://127.0.0.1:8080/cb", "loopback entries match any port; drop the port"},
		{"ipv6 loopback with port", "http://[::1]:1/cb", "loopback entries match any port; drop the port"},
		{"https loopback with port", "https://localhost:8443/cb", "loopback entries match any port; drop the port"},
		{"opaque", "https:app.example.com", "must not be opaque"},
		{"no host", "https:///cb", "must include a host"},
		{"fragment", "https://app.example.com/cb#frag", "must not contain a fragment"},
		{"trailing bare #", "https://app.example.com/cb#", "must not contain a fragment"},
		{"userinfo", "https://user@app.example.com/cb", "must not contain userinfo"},
		{"http non-loopback", "http://app.example.com/cb", "must use HTTPS for non-loopback addresses"},
		{"http lookalike loopback", "http://localhost.evil.example/cb", "must use HTTPS for non-loopback addresses"},
		{"garbage", "https://app.example.com/%zz", "malformed URI"},
		{"513 chars", "https://x/" + strings.Repeat("a", 503), "exceeds maximum length"},
	} {
		t.Run("rejects "+bad.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("REDIRECT_URIS_ALLOWLIST", "https://ok.example/cb,"+bad.val)
			_, err := Load()
			if err == nil {
				t.Fatalf("Load() unexpectedly succeeded for %q", bad.val)
			}
			if !strings.HasPrefix(err.Error(), "REDIRECT_URIS_ALLOWLIST: ") || !strings.Contains(err.Error(), bad.wantErr) {
				t.Errorf("error = %q, want REDIRECT_URIS_ALLOWLIST prefix and %q", err, bad.wantErr)
			}
		})
	}
}

// TestWebRedirectAllowlist_Allows pins the matching contract: an empty
// list admits everything (even an unparsable URI), the scheme is
// case-insensitive, and the loopback rule runs for loopback URIs only.
func TestWebRedirectAllowlist_Allows(t *testing.T) {
	var empty WebRedirectAllowlist
	never := func(string, string) bool { t.Fatal("loopback rule called on an empty list"); return false }
	if !empty.Allows("https://app.example.com/%zz", never) {
		t.Error("empty list refused an unparsable URI")
	}

	a, err := ParseWebRedirectAllowlist("https://allowed.example/cb,http://127.0.0.1/cb")
	if err != nil {
		t.Fatal(err)
	}
	var loopbackCalls []string
	relaxed := func(requested, entry string) bool {
		loopbackCalls = append(loopbackCalls, requested, entry)
		return entry == "http://127.0.0.1/cb" && requested == "http://127.0.0.1:5000/cb"
	}
	for raw, want := range map[string]bool{
		"https://allowed.example/cb":  true,
		"HTTPS://allowed.example/cb":  true,
		"https://ALLOWED.example/cb":  false,
		"https://allowed.example/cbx": false,
		"https://other.example/cb":    false,
		"https://allowed.example/%zz": false,
		"HTTP://127.0.0.1:5000/cb":    true,
		"http://127.0.0.1:6000/cb":    false,
	} {
		if got := a.Allows(raw, relaxed); got != want {
			t.Errorf("Allows(%q) = %v, want %v", raw, got, want)
		}
	}
	// Requests and entries alike: the rule runs on loopback pairs only.
	for _, uri := range loopbackCalls {
		if !strings.HasPrefix(uri, "http://127.0.0.1") {
			t.Errorf("loopback rule called with non-loopback %q", uri)
		}
	}
}

// TestWebRedirectAllowlist_Glob pins what a `*` entry admits: one or
// more unreserved characters inside its path segment, on the entry's
// exact origin, and nothing a browser would resolve elsewhere.
func TestWebRedirectAllowlist_Glob(t *testing.T) {
	const shared = "https://shared.example/redirect/"
	a, err := ParseWebRedirectAllowlist(shared + "*-0a1b2c3d,https://app.example.com/cb/*,https://mid.example/a/*/cb,https://dot.example/x/.*,https://enc.example/%2e*,https://enc.example/t/*%2E,https://exact.example/cb")
	if err != nil {
		t.Fatal(err)
	}
	never := func(string, string) bool { t.Error("loopback rule called without a loopback entry"); return false }
	for raw, want := range map[string]bool{
		shared + "app-demo-tenant-0a1b2c3d":          true,
		shared + "a-0a1b2c3d":                        true,
		"HTTPS://shared.example/redirect/a-0a1b2c3d": true,
		"https://app.example.com/cb/A-z_0.9~":        true,
		"https://mid.example/a/tenant1/cb":           true,
		"https://dot.example/x/.well-known":          true,
		"https://enc.example/%2ex":                   true,
		"https://exact.example/cb":                   true,

		// The `*` stands for at least one character, and is never literal.
		shared + "-0a1b2c3d":          false,
		shared + "*-0a1b2c3d":         false,
		"https://app.example.com/cb/": false,
		"https://mid.example/a//cb":   false,
		// The literal parts are exact.
		shared + "a-0a1b2c3e":                         false,
		shared + "a-0a1b2c3dx":                        false,
		shared + "a-0A1B2C3D":                         false,
		"https://shared.example/redirectx/a-0a1b2c3d": false,
		// It stays in its segment.
		shared + "a/b-0a1b2c3d":            false,
		shared + "a%2Fb-0a1b2c3d":          false,
		shared + "a%2fb-0a1b2c3d":          false,
		shared + "a%5Cb-0a1b2c3d":          false,
		shared + `a\b-0a1b2c3d`:            false,
		"https://app.example.com/cb/a/b":   false,
		"https://app.example.com/cb/a/":    false,
		"https://mid.example/a/x/y/cb":     false,
		"https://app.example.com/cb/a%20b": false,
		"https://app.example.com/cb/a;b":   false,
		"https://app.example.com/cb/a:b":   false,
		"https://app.example.com/cb/a@b":   false,
		"https://app.example.com/cb/a b":   false,
		"https://app.example.com/cb/é":     false,
		// It cannot make a dot segment, however the dot is spelled: dots
		// alone are refused, even next to other characters of the entry.
		"https://app.example.com/cb/.":      false,
		"https://app.example.com/cb/..":     false,
		"https://app.example.com/cb/%2e%2e": false,
		"https://mid.example/a/../cb":       false,
		"https://mid.example/a/./cb":        false,
		"https://dot.example/x/..":          false,
		"https://enc.example/%2e.":          false,
		"https://enc.example/t/.%2E":        false,
		"https://enc.example/t/..%2E":       false,
		"https://dot.example/x/...":         false,
		"https://dot.example/x/..a":         true,
		"https://app.example.com/cb/...":    true,
		"https://app.example.com/cb/.a":     true,
		// No query, no fragment.
		shared + "a-0a1b2c3d?x=1":          false,
		shared + "a-0a1b2c3d?":             false,
		shared + "a?x=-0a1b2c3d":           false,
		shared + "a#-0a1b2c3d":             false,
		"https://app.example.com/cb/a?x=1": false,
		// Same origin, byte for byte.
		"https://shared.example.evil.example/redirect/a-0a1b2c3d":         false,
		"https://xshared.example/redirect/a-0a1b2c3d":                     false,
		"https://evil.example/redirect/a-0a1b2c3d":                        false,
		"https://shared.example@evil.example/redirect/a-0a1b2c3d":         false,
		"https://user@shared.example/redirect/a-0a1b2c3d":                 false,
		"https://shared.example:8443/redirect/a-0a1b2c3d":                 false,
		"https://SHARED.example/redirect/a-0a1b2c3d":                      false,
		"https://shared.example./redirect/a-0a1b2c3d":                     false,
		"http://shared.example/redirect/a-0a1b2c3d":                       false,
		"https://evil.example/https://shared.example/redirect/a-0a1b2c3d": false,
	} {
		if got := a.Allows(raw, never); got != want {
			t.Errorf("Allows(%q) = %v, want %v", raw, got, want)
		}
	}
}

// TestDocs_DeniedRedirectSchemesEnumerated keeps the denylist in the
// REDIRECT_URIS_EXTRA rows equal to the one an operator would hit blind.
func TestDocs_DeniedRedirectSchemesEnumerated(t *testing.T) {
	for _, rel := range []string{filepath.Join("..", "docs", "configuration.md"), filepath.Join("..", "specs.md")} {
		got := documentedDeniedSchemes(t, redirectURIsExtraRow(t, rel))
		want := slices.Sorted(maps.Keys(deniedRedirectSchemes))
		if !slices.Equal(got, want) {
			t.Errorf("%s REDIRECT_URIS_EXTRA denied schemes = %v, want %v", rel, got, want)
		}
	}
}

// documentedDeniedSchemes returns the sorted backticked tokens of the
// "denied schemes `a`, `b`, …" list in row.
func documentedDeniedSchemes(t *testing.T, row string) []string {
	t.Helper()
	m := regexp.MustCompile("denied schemes ((?:`[^`]+`(?:, )?)+)").FindStringSubmatch(row)
	if m == nil {
		t.Fatalf("no \"denied schemes\" list in row: %s", row)
	}
	var out []string
	for _, tok := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(m[1], -1) {
		if !IsWebScheme(tok[1]) {
			out = append(out, tok[1])
		}
	}
	slices.Sort(out)
	return out
}

// redirectURIsExtraRow returns the env-table row documenting
// REDIRECT_URIS_EXTRA in the file at rel.
func redirectURIsExtraRow(t *testing.T, rel string) string {
	t.Helper()
	body, err := os.ReadFile(rel)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	for line := range strings.Lines(string(body)) {
		if strings.HasPrefix(line, "| `REDIRECT_URIS_EXTRA` |") {
			return line
		}
	}
	t.Fatalf("%s has no REDIRECT_URIS_EXTRA table row", rel)
	return ""
}

// MAP-002-AC7
func TestLoad_CIMDAllowedHosts(t *testing.T) {
	t.Run("accepts hostnames and suffix globs", func(t *testing.T) {
		setAllRequired(t)
		t.Setenv("CIMD_ALLOWED_HOSTS", " app.example.com , , *.Example.com ,APP.Other.example,")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		// Lower-cased, trimmed, blank items skipped; globs listed after exacts.
		want := []string{"app.example.com", "app.other.example", "*.example.com"}
		if !slices.Equal(cfg.CIMDAllowedHosts.Entries(), want) {
			t.Errorf("Entries = %v, want %v", cfg.CIMDAllowedHosts.Entries(), want)
		}
	})

	for _, bad := range []struct{ name, val, wantErr string }{
		{"scheme", "https://x", "a hostname, not a URL"},
		{"path", "x/y", "a hostname, not a URL"},
		{"port", "x:443", "a hostname, without a port"},
		{"bare wildcard", "*", "a wildcard is allowed only as a leading `*.`"},
		{"wildcard without a name", "*.", "empty label"},
		{"wildcard glued to a label", "*x.com", "a wildcard is allowed only as a leading `*.`"},
		{"wildcard inside", "a.*.com", "a wildcard is allowed only as a leading `*.`"},
		{"leading dot", ".example.com", "empty label"},
		{"space", "exa mple.com", `invalid character ' '`},
		{"64-char label", "*." + strings.Repeat("a", 64) + ".com", "label longer than 63 characters"},
		{"leading hyphen", "-x.example.com", "label starts or ends with a hyphen"},
		{"trailing hyphen", "x-.example.com", "label starts or ends with a hyphen"},
	} {
		t.Run("rejects "+bad.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("CIMD_ALLOWED_HOSTS", "ok.example,"+bad.val)
			_, err := Load()
			if err == nil {
				t.Fatalf("Load() unexpectedly succeeded for %q", bad.val)
			}
			if !strings.HasPrefix(err.Error(), "CIMD_ALLOWED_HOSTS: ") || !strings.Contains(err.Error(), bad.wantErr) {
				t.Errorf("error = %q, want CIMD_ALLOWED_HOSTS prefix and %q", err, bad.wantErr)
			}
		})
	}
}

// MAP-002-AC7: an empty list admits every host; an exact entry is
// case-insensitive; a glob needs at least one label before the suffix
// and never matches the apex.
func TestCIMDHostAllowlist_Allows(t *testing.T) {
	var empty CIMDHostAllowlist
	if !empty.Allows("anything.example") {
		t.Error("empty list refused a host")
	}
	a, err := ParseCIMDHostAllowlist("app.example.com,*.example.org")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"app.example.com":      true,
		"APP.Example.com":      true,
		"example.com":          false,
		"x.app.example.com":    false,
		"app.example.org":      true,
		"a.b.example.org":      true,
		"A.B.Example.ORG":      true,
		"example.org":          false,
		"notexample.org":       false,
		"app.example.org.evil": false,
		"":                     false,
	} {
		if got := a.Allows(host); got != want {
			t.Errorf("Allows(%q) = %v, want %v", host, got, want)
		}
	}
}

// RTL-004-AC1, RTL-004-AC3: REFRESH_TOKEN_TTL parse, floor and cap.
func TestLoad_RefreshTokenTTL(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		want    time.Duration
		wantErr bool
	}{
		{raw: "", want: 168 * time.Hour},
		{raw: "1h", want: time.Hour},
		{raw: "1440h", want: 1440 * time.Hour},
		{raw: "2160h", want: 2160 * time.Hour},
		{raw: "59m", wantErr: true},
		{raw: "2161h", wantErr: true},
		{raw: "0", wantErr: true},
		{raw: "-1h", wantErr: true},
		{raw: "7d", wantErr: true},
		{raw: "garbage", wantErr: true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("REFRESH_TOKEN_TTL", tc.raw)
			cfg, err := Load()
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "REFRESH_TOKEN_TTL") {
					t.Fatalf("Load = %v, want an error naming REFRESH_TOKEN_TTL", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.RefreshTokenTTL != tc.want {
				t.Errorf("RefreshTokenTTL = %s, want %s", cfg.RefreshTokenTTL, tc.want)
			}
		})
	}
}

// RTL-004-AC6: a TTL above 168h is refused on the bounded in-memory replay store.
func TestLoad_RefreshTokenTTL_InMemoryReplayStore(t *testing.T) {
	for _, tc := range []struct {
		name, ttl, forward, redis string
		wantErr                   bool
	}{
		{name: "in_memory_169h", ttl: "169h", forward: "true", wantErr: true},
		{name: "in_memory_1440h", ttl: "1440h", forward: "true", wantErr: true},
		{name: "in_memory_168h", ttl: "168h", forward: "true"},
		{name: "in_memory_default", ttl: "", forward: "true"},
		{name: "redis_1440h", ttl: "1440h", forward: "true", redis: "redis://localhost:6379/0"},
		{name: "stateless_1440h", ttl: "1440h", forward: "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("PROD_MODE", "false")
			t.Setenv("REDIS_REQUIRED", "false")
			t.Setenv("REDIS_URL", tc.redis)
			t.Setenv("UPSTREAM_FORWARD_IDP_TOKEN", tc.forward)
			t.Setenv("REFRESH_TOKEN_TTL", tc.ttl)
			_, err := Load()
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "REFRESH_TOKEN_TTL") || !strings.Contains(err.Error(), "REDIS_URL") {
					t.Fatalf("Load = %v, want an error naming REFRESH_TOKEN_TTL and REDIS_URL", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
		})
	}
}

// RTL-004-AC5: warn when a non-zero CLIENT_REGISTRATION_TTL is shorter
// than an explicitly set REFRESH_TOKEN_TTL.
func TestRefreshTTLWarnings(t *testing.T) {
	const event = "refresh_token_ttl_exceeds_client_registration_ttl"
	for _, tc := range []struct {
		name, ttl, crt string
		wantWarn       bool
	}{
		{name: "crt_unset_counts_as_168h", ttl: "1440h", wantWarn: true},
		{name: "crt_shorter", ttl: "1440h", crt: "24h", wantWarn: true},
		// RTL-004-AC5: an explicit value equal to the default still opts in.
		{name: "ttl_explicit_default_crt_24h", ttl: "168h", crt: "24h", wantWarn: true},
		{name: "crt_zero_never_expires", ttl: "1440h", crt: "0"},
		{name: "crt_equal", ttl: "1440h", crt: "1440h"},
		{name: "crt_longer", ttl: "1440h", crt: "2160h"},
		{name: "ttl_at_crt_default", ttl: "168h"},
		{name: "ttl_unset_crt_24h", crt: "24h"},
		{name: "both_unset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("REFRESH_TOKEN_TTL", tc.ttl)
			t.Setenv("CLIENT_REGISTRATION_TTL", tc.crt)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			got := cfg.RefreshTTLWarnings()
			if !tc.wantWarn {
				if len(got) != 0 {
					t.Fatalf("RefreshTTLWarnings() = %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0].Event != event ||
				!strings.Contains(got[0].Reason, "REFRESH_TOKEN_TTL="+cfg.RefreshTokenTTL.String()) ||
				!strings.Contains(got[0].Reason, "CLIENT_REGISTRATION_TTL="+cfg.ClientRegistrationTTL.String()) {
				t.Fatalf("RefreshTTLWarnings() = %+v, want one %s naming both values", got, event)
			}
		})
	}
}

// RTL-004-AC8, RTL-004-AC10: REFRESH_FAMILY_MAX_AGE parse, disable forms
// and floor at the effective REFRESH_TOKEN_TTL.
func TestLoad_RefreshFamilyMaxAge(t *testing.T) {
	for _, tc := range []struct {
		name, raw, ttl string
		want           time.Duration
		wantErr        bool
	}{
		{name: "unset_or_empty", raw: ""},
		{name: "zero", raw: "0"},
		{name: "zero_s", raw: "0s"},
		{name: "equal_default_ttl", raw: "168h", want: 168 * time.Hour},
		{name: "above_ttl", raw: "2160h", ttl: "1440h", want: 2160 * time.Hour},
		{name: "equal_explicit_ttl", raw: "1440h", ttl: "1440h", want: 1440 * time.Hour},
		{name: "below_default_ttl", raw: "167h", wantErr: true},
		{name: "below_explicit_ttl", raw: "1439h", ttl: "1440h", wantErr: true},
		{name: "negative", raw: "-1h", wantErr: true},
		{name: "days_suffix", raw: "90d", wantErr: true},
		{name: "garbage", raw: "garbage", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("REFRESH_TOKEN_TTL", tc.ttl)
			t.Setenv("REFRESH_FAMILY_MAX_AGE", tc.raw)
			cfg, err := Load()
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "REFRESH_FAMILY_MAX_AGE") {
					t.Fatalf("Load = %v, want an error naming REFRESH_FAMILY_MAX_AGE", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.RefreshFamilyMaxAge != tc.want {
				t.Errorf("RefreshFamilyMaxAge = %s, want %s", cfg.RefreshFamilyMaxAge, tc.want)
			}
		})
	}
}

// RTL-004-AC10: warn when a non-zero REFRESH_FAMILY_MAX_AGE exceeds a
// non-zero CLIENT_REGISTRATION_TTL (unset counts as 168h).
func TestRefreshTTLWarnings_FamilyMaxAge(t *testing.T) {
	const event = "refresh_family_max_age_exceeds_client_registration_ttl"
	for _, tc := range []struct {
		name, maxAge, crt string
		wantWarn          bool
	}{
		{name: "crt_unset_counts_as_168h", maxAge: "2160h", wantWarn: true},
		{name: "crt_shorter", maxAge: "2160h", crt: "720h", wantWarn: true},
		{name: "crt_zero_never_expires", maxAge: "2160h", crt: "0"},
		{name: "crt_equal", maxAge: "2160h", crt: "2160h"},
		{name: "max_age_at_crt_default", maxAge: "168h"},
		{name: "max_age_zero", maxAge: "0", crt: "24h"},
		{name: "max_age_unset", crt: "24h"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setAllRequired(t)
			t.Setenv("REFRESH_FAMILY_MAX_AGE", tc.maxAge)
			t.Setenv("CLIENT_REGISTRATION_TTL", tc.crt)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			var got []Warning
			for _, w := range cfg.RefreshTTLWarnings() {
				if w.Event == event {
					got = append(got, w)
				}
			}
			if !tc.wantWarn {
				if len(got) != 0 {
					t.Fatalf("RefreshTTLWarnings() = %+v, want no %s", got, event)
				}
				return
			}
			if len(got) != 1 ||
				!strings.Contains(got[0].Reason, "REFRESH_FAMILY_MAX_AGE="+cfg.RefreshFamilyMaxAge.String()) ||
				!strings.Contains(got[0].Reason, "CLIENT_REGISTRATION_TTL="+cfg.ClientRegistrationTTL.String()) {
				t.Fatalf("RefreshTTLWarnings() = %+v, want one %s naming both values", got, event)
			}
		})
	}
}

func TestIsLoopbackHost_CaseInsensitive(t *testing.T) {
	cases := map[string]bool{
		"localhost":   true,
		"LOCALHOST":   true,
		"LocalHost.":  true,
		"127.0.0.1":   true,
		"::1":         true,
		"example.com": false,
		"":            false,
	}
	for host, want := range cases {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestLoad_OIDCIssuerURL_LoopbackCaseInsensitive(t *testing.T) {
	setAllRequired(t)
	t.Setenv("OIDC_ISSUER_URL", "http://LOCALHOST:8080/realms/test")
	if _, err := Load(); err != nil {
		t.Fatalf("Load rejected uppercase localhost OIDC_ISSUER_URL: %v", err)
	}
}
