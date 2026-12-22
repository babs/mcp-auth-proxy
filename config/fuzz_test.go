package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var unreservedOnly = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

func isSingleDotSegment(seg string) bool {
	return seg == "." || strings.EqualFold(seg, "%2e")
}

func isDoubleDotSegment(seg string) bool {
	return seg == ".." || strings.EqualFold(seg, ".%2e") ||
		strings.EqualFold(seg, "%2e.") || strings.EqualFold(seg, "%2e%2e")
}

// rawURLPath extracts the path substring directly from raw without
// net/url re-escaping valid percent-escapes when another byte in the
// path is non-canonical (such as non-ASCII or '{').
func rawURLPath(t *testing.T, raw string) string {
	t.Helper()
	if _, err := url.Parse(raw); err != nil {
		t.Fatalf("admitted URI %q does not parse: %v", raw, err)
	}
	s := raw
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			return rest[j:]
		}
	}
	return ""
}

func escapeNonASCII(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			fmt.Fprintf(&b, "%%%02X", s[i])
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// browserPath resolves single- and double-dot path segments per WHATWG
// URL on the raw path, preserving empty segments, trailing slashes, and
// ordinary percent-escapes such as %2ex and %2F.
func browserPath(t *testing.T, raw string) string {
	t.Helper()
	p := escapeNonASCII(rawURLPath(t, raw))
	if p == "" {
		return "/"
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	var out []string
	for i, seg := range parts {
		last := i == len(parts)-1
		switch {
		case isDoubleDotSegment(seg):
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		case isSingleDotSegment(seg):
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, seg)
		}
	}
	return "/" + strings.Join(out, "/")
}

// FuzzWebRedirectGlob checks every URI a `*` entry admits against what a
// browser does with it: the entry's origin, no query or fragment, and
// the entry's own path with the `*` filled in.
func FuzzWebRedirectGlob(f *testing.F) {
	for _, seed := range [][2]string{
		{"https://shared.example/redirect/*-0a1b2c3d", "app1"},
		{"https://shared.example/redirect/*-0a1b2c3d", "a/b"},
		{"https://app.example.com/cb/*", ".."},
		{"https://app.example.com/cb/.*", "."},
		{"https://app.example.com/%2e*", "."},
		{"https://app.example.com/*%2E/x", "."},
		{"https://app.example.com/cb/*", "a%2Fb"},
		{"https://app.example.com/cb/*", "a?b"},
		{"https://app.example.com/cb/*", "a#b"},
		{"https://app.example.com/cb/*", `a\b`},
		{"https://app.example.com/*", "/evil.example"},
		{"https://app.example.com/*/cb", "x/../.."},
		{"https://app.example.com/a*", "@evil.example"},
		{"HTTPS://App.Example.com:8443/a/*/b", "x"},
		{"https://app.example/a/zzMARK*", "click"},
		{"https://app.example/a//*/", "click"},
		{"https://app.example/a/%2ex/*", "click"},
		{"https://app.example/%7e{/*", "click"},
		{"https://app.example/%7E/é/*", "click"},
		{"https://app.example/%7e\\/*", "click"},
	} {
		f.Add(seed[0], seed[1])
	}
	const marker = "~"
	f.Fuzz(func(t *testing.T, entry, mid string) {
		a, err := ParseWebRedirectAllowlist(entry)
		if err != nil || len(a.Entries()) != 1 || strings.Count(a.Entries()[0], "*") != 1 || strings.Contains(entry, marker) {
			return
		}
		entry = a.Entries()[0]
		raw := strings.Replace(entry, "*", mid, 1)
		if !a.Allows(raw, func(string, string) bool { return false }) {
			return
		}
		if !unreservedOnly.MatchString(mid) {
			t.Fatalf("entry %q admitted %q: the * took %q", entry, raw, mid)
		}
		wantRaw := strings.Replace(entry, "*", marker, 1)
		want, err := url.Parse(wantRaw)
		if err != nil {
			t.Fatalf("entry %q does not parse: %v", entry, err)
		}
		got, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("entry %q admitted unparsable %q: %v", entry, raw, err)
		}
		if got.Scheme != want.Scheme || got.Host != want.Host || got.User != nil || got.RawQuery != "" || got.ForceQuery || strings.ContainsAny(raw, "?#") {
			t.Fatalf("entry %q admitted %q: origin or query differs", entry, raw)
		}
		if strings.Count(rawURLPath(t, raw), "/") != strings.Count(rawURLPath(t, wantRaw), "/") {
			t.Fatalf("entry %q admitted %q: the * left its segment", entry, raw)
		}
		if g, w := browserPath(t, raw), strings.Replace(browserPath(t, wantRaw), marker, mid, 1); g != w {
			t.Fatalf("entry %q admitted %q: a browser requests %q, want %q", entry, raw, g, w)
		}
	})
}

func TestBrowserPath(t *testing.T) {
	for raw, want := range map[string]string{
		"https://app.example/a//click/":       "/a//click/",
		"https://app.example/a/%2ex/click":    "/a/%2ex/click",
		"https://app.example/a/%2ex/é":        "/a/%2ex/%C3%A9",
		"https://app.example/a/%2F/é":         "/a/%2F/%C3%A9",
		"https://app.example/%7E{/%2ex/click": "/%7E{/%2ex/click",
		"https://app.example/a/b/..":          "/a/",
		"https://app.example/a/b/.":           "/a/b/",
		"https://app.example/..":              "/",
		"https://app.example/a/b/%2e%2e/c":    "/a/c",
		"https://app.example/a/b/%2E/c":       "/a/b/c",
		"https://app.example":                 "/",
	} {
		if got := browserPath(t, raw); got != want {
			t.Errorf("browserPath(%q) = %q, want %q", raw, got, want)
		}
	}
}
