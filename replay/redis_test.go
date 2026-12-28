package replay

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// Every Redis test starts a fresh miniredis instance and closes it on
// defer. miniredis is an in-process Redis reimplementation — no network
// I/O, fast enough to run in unit tests.
func newTestRedis(t *testing.T, prefix string) (*RedisStore, *miniredis.Miniredis) {
	t.Helper()

	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis.Run: %v", err)
	}
	t.Cleanup(mr.Close)

	s, err := NewRedisStore("redis://"+mr.Addr(), prefix)
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	return s, mr
}

func TestRedisStore_ClaimOnce_AppliesPrefix(t *testing.T) {
	s, mr := newTestRedis(t, "proxy-a:")

	if err := s.ClaimOnce(context.Background(), "authz_code:abc", time.Minute); err != nil {
		t.Fatalf("first claim: %v", err)
	}

	// Namespaced form must exist; bare form must not.
	if !mr.Exists("proxy-a:authz_code:abc") {
		t.Errorf("expected key proxy-a:authz_code:abc, keys=%v", mr.Keys())
	}
	if mr.Exists("authz_code:abc") {
		t.Errorf("bare key should not exist under prefix, keys=%v", mr.Keys())
	}
}

func TestRedisStore_ClaimOnce_SecondAttemptRejected(t *testing.T) {
	s, _ := newTestRedis(t, "t:")

	if err := s.ClaimOnce(context.Background(), "k", time.Minute); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if err := s.ClaimOnce(context.Background(), "k", time.Minute); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("second claim: want ErrAlreadyClaimed, got %v", err)
	}
}

// TestRedisStore_DifferentPrefixes_Isolate verifies that two proxies
// sharing one Redis DB but using different REDIS_KEY_PREFIX values do
// not see each other's claims — the whole point of the prefix.
func TestRedisStore_DifferentPrefixes_Isolate(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	defer mr.Close()

	a, err := NewRedisStore("redis://"+mr.Addr(), "deployment-a:")
	if err != nil {
		t.Fatalf("NewRedisStore a: %v", err)
	}
	defer func() { _ = a.Close() }()

	b, err := NewRedisStore("redis://"+mr.Addr(), "deployment-b:")
	if err != nil {
		t.Fatalf("NewRedisStore b: %v", err)
	}
	defer func() { _ = b.Close() }()

	ctx := context.Background()
	if err := a.ClaimOnce(ctx, "k", time.Minute); err != nil {
		t.Fatalf("a claim: %v", err)
	}
	// Same logical key but in the other deployment's namespace: must succeed.
	if err := b.ClaimOnce(ctx, "k", time.Minute); err != nil {
		t.Fatalf("b claim should not collide with a: %v", err)
	}
}

func TestRedisStore_Mark_Then_Exists(t *testing.T) {
	s, _ := newTestRedis(t, "")

	ctx := context.Background()
	ok, err := s.Exists(ctx, "family:1")
	if err != nil {
		t.Fatalf("Exists: %v", err)
	}
	if ok {
		t.Fatal("Exists should be false before Mark")
	}

	if err := s.Mark(ctx, "family:1", time.Minute); err != nil {
		t.Fatalf("Mark: %v", err)
	}

	ok, err = s.Exists(ctx, "family:1")
	if err != nil {
		t.Fatalf("Exists post-Mark: %v", err)
	}
	if !ok {
		t.Fatal("Exists should be true after Mark")
	}
}

func TestRedisStore_Mark_IsIdempotent(t *testing.T) {
	s, _ := newTestRedis(t, "")
	ctx := context.Background()

	for i := range 3 {
		if err := s.Mark(ctx, "k", time.Minute); err != nil {
			t.Fatalf("Mark iteration %d: %v", i, err)
		}
	}
}

func TestRedisStore_TTLIsApplied(t *testing.T) {
	s, mr := newTestRedis(t, "p:")

	if err := s.ClaimOnce(context.Background(), "k", 42*time.Second); err != nil {
		t.Fatalf("ClaimOnce: %v", err)
	}

	ttl := mr.TTL("p:k")
	if ttl <= 0 || ttl > 42*time.Second {
		t.Errorf("expected TTL in (0, 42s], got %v", ttl)
	}
}

func TestRedisStore_ClaimOnce_AfterExpiry(t *testing.T) {
	s, mr := newTestRedis(t, "")
	ctx := context.Background()

	if err := s.ClaimOnce(ctx, "k", time.Minute); err != nil {
		t.Fatalf("first claim: %v", err)
	}

	// FastForward past the TTL so miniredis expires the key.
	mr.FastForward(2 * time.Minute)

	if err := s.ClaimOnce(ctx, "k", time.Minute); err != nil {
		t.Fatalf("reclaim after expiry should succeed: %v", err)
	}
}

func TestNewRedisStore_BadURL(t *testing.T) {
	if _, err := NewRedisStore("not a url", ""); err == nil {
		t.Fatal("expected error for malformed REDIS_URL")
	}
}

// --- M4 — ClaimOrCheckFamily collapses revoked-check + single-use into one round trip ---

func TestRedisStore_ClaimOrCheckFamily_FreshClaim(t *testing.T) {
	s, mr := newTestRedis(t, "p:")
	ctx := context.Background()

	revoked, racing, claimed, err := s.ClaimOrCheckFamily(ctx, "fam:1", "tid:A", time.Minute, 7*24*time.Hour, 0)
	if err != nil {
		t.Fatalf("ClaimOrCheckFamily: %v", err)
	}
	if revoked || racing || claimed {
		t.Fatalf("fresh claim: revoked=%v racing=%v claimed=%v (want all false)", revoked, racing, claimed)
	}
	if !mr.Exists("p:tid:A") {
		t.Errorf("expected claim key present, keys=%v", mr.Keys())
	}
}

func TestRedisStore_ClaimOrCheckFamily_AlreadyClaimed(t *testing.T) {
	s, _ := newTestRedis(t, "")
	ctx := context.Background()

	if _, _, _, err := s.ClaimOrCheckFamily(ctx, "fam:1", "tid:A", time.Minute, 7*24*time.Hour, 0); err != nil {
		t.Fatalf("first claim: %v", err)
	}

	// graceWindow=0 (strict) — every collision flags alreadyClaimed.
	revoked, racing, claimed, err := s.ClaimOrCheckFamily(ctx, "fam:1", "tid:A", time.Minute, 7*24*time.Hour, 0)
	if err != nil {
		t.Fatalf("second claim: %v", err)
	}
	if revoked || racing {
		t.Errorf("second claim (no grace): want only claimed=true, got revoked=%v racing=%v", revoked, racing)
	}
	if !claimed {
		t.Errorf("second claim must flag alreadyClaimed")
	}
}

func TestRedisStore_ClaimOrCheckFamily_FamilyRevoked(t *testing.T) {
	s, mr := newTestRedis(t, "")
	ctx := context.Background()

	if err := s.Mark(ctx, "fam:1", time.Minute); err != nil {
		t.Fatalf("Mark: %v", err)
	}

	revoked, racing, claimed, err := s.ClaimOrCheckFamily(ctx, "fam:1", "tid:A", time.Minute, 7*24*time.Hour, 0)
	if err != nil {
		t.Fatalf("ClaimOrCheckFamily: %v", err)
	}
	if !revoked {
		t.Errorf("expected familyRevoked=true")
	}
	if claimed || racing {
		t.Errorf("revoked family must not also report racing/alreadyClaimed: racing=%v claimed=%v", racing, claimed)
	}
	// Critical: the claim MUST NOT happen when the family is revoked —
	// otherwise a leaked tid silently consumes a claim slot for a
	// lineage the server has already declared dead.
	if mr.Exists("tid:A") {
		t.Errorf("revoked family must not claim tid, keys=%v", mr.Keys())
	}
}

func TestRedisStore_ClaimOrCheckFamily_AppliesPrefix(t *testing.T) {
	s, mr := newTestRedis(t, "proxy-a:")
	ctx := context.Background()

	if _, _, _, err := s.ClaimOrCheckFamily(ctx, "fam:1", "tid:A", time.Minute, 7*24*time.Hour, 0); err != nil {
		t.Fatalf("ClaimOrCheckFamily: %v", err)
	}
	if !mr.Exists("proxy-a:tid:A") {
		t.Errorf("expected prefixed claim key, keys=%v", mr.Keys())
	}
	if mr.Exists("tid:A") {
		t.Errorf("bare key must not exist under prefix, keys=%v", mr.Keys())
	}
}

// TestRedisStore_ClaimOrCheckFamily_RacingWithinGrace pins T2.3:
// a second claim within graceWindow returns racing=true and does
// NOT mark the family revoked.
func TestRedisStore_ClaimOrCheckFamily_RacingWithinGrace(t *testing.T) {
	s, mr := newTestRedis(t, "")
	ctx := context.Background()

	grace := 5 * time.Second

	if _, _, _, err := s.ClaimOrCheckFamily(ctx, "fam:1", "tid:A", time.Minute, 7*24*time.Hour, grace); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	revoked, racing, claimed, err := s.ClaimOrCheckFamily(ctx, "fam:1", "tid:A", time.Minute, 7*24*time.Hour, grace)
	if err != nil {
		t.Fatalf("racing claim: %v", err)
	}
	if !racing {
		t.Errorf("want racing=true, got revoked=%v racing=%v claimed=%v", revoked, racing, claimed)
	}
	if revoked || claimed {
		t.Errorf("racing must not co-flag with revoked/claimed")
	}
	if mr.Exists("fam:1") {
		t.Error("racing collision must not write the family-revoked marker")
	}
}

// TestRedisStore_ClaimOrCheckFamily_PastGraceRevokes pins that
// past-grace collisions fall back to the strict reuse path. Uses
// a small grace + sleep across the boundary; miniredis advances
// real wall clock so this works without FastForward. Margins are
// generous enough to stay stable on a slow CI runner under -race.
func TestRedisStore_ClaimOrCheckFamily_PastGraceRevokes(t *testing.T) {
	s, mr := newTestRedis(t, "")
	ctx := context.Background()

	grace := 200 * time.Millisecond

	if _, _, _, err := s.ClaimOrCheckFamily(ctx, "fam:1", "tid:A", time.Minute, 7*24*time.Hour, grace); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	time.Sleep(grace + 100*time.Millisecond)
	revoked, racing, claimed, err := s.ClaimOrCheckFamily(ctx, "fam:1", "tid:A", time.Minute, 7*24*time.Hour, grace)
	if err != nil {
		t.Fatalf("post-grace claim: %v", err)
	}
	if !claimed || racing || revoked {
		t.Fatalf("post-grace: want only claimed=true, got revoked=%v racing=%v claimed=%v", revoked, racing, claimed)
	}
	if !mr.Exists("fam:1") {
		t.Error("post-grace reuse must atomically write the family-revoked marker")
	}
}

func TestRedisStore_Release_ReopensClaim(t *testing.T) {
	s, mr := newTestRedis(t, "proxy-a:")
	ctx := context.Background()

	if _, _, _, err := s.ClaimOrCheckFamily(ctx, "fam:1", "refresh:A", time.Minute, time.Hour, 0); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if err := s.Release(ctx, "refresh:A"); err != nil {
		t.Fatalf("release: %v", err)
	}
	if mr.Exists("proxy-a:refresh:A") {
		t.Errorf("prefixed claim key still present after release, keys=%v", mr.Keys())
	}
	revoked, racing, claimed, err := s.ClaimOrCheckFamily(ctx, "fam:1", "refresh:A", time.Minute, time.Hour, 0)
	if err != nil || revoked || racing || claimed {
		t.Fatalf("re-claim after release = (revoked=%v racing=%v claimed=%v err=%v), want a fresh claim", revoked, racing, claimed, err)
	}
	if mr.Exists("proxy-a:fam:1") {
		t.Error("release must not revoke the family")
	}
	if err := s.Release(ctx, "never-claimed"); err != nil {
		t.Errorf("releasing an absent key: %v, want nil", err)
	}
}

func TestRedisStore_Release_BackendError(t *testing.T) {
	s, mr := newTestRedis(t, "")
	mr.Close()
	if err := s.Release(context.Background(), "refresh:A"); err == nil {
		t.Fatal("release against a dead Redis must return an error")
	}
}

func TestRedisStore_ClaimOrCheckFamily_ClockSkewBeyondGraceRevokes(t *testing.T) {
	s, mr := newTestRedis(t, "")
	ctx := context.Background()

	// Prior claim stamped 30s ahead of this pod's wall clock (skew > 5s grace).
	futureMs := time.Now().Add(30 * time.Second).UnixMilli()
	if err := mr.Set("tid:skew", strconv.FormatInt(futureMs, 10)); err != nil {
		t.Fatalf("miniredis Set: %v", err)
	}

	revoked, racing, claimed, err := s.ClaimOrCheckFamily(ctx, "fam:skew", "tid:skew", time.Minute, time.Hour, 5*time.Second)
	if err != nil {
		t.Fatalf("ClaimOrCheckFamily: %v", err)
	}
	if racing || !claimed || revoked {
		t.Fatalf("skew beyond grace: got revoked=%v racing=%v claimed=%v, want claimed=true only", revoked, racing, claimed)
	}
	if !mr.Exists("fam:skew") {
		t.Error("skew beyond grace must revoke the family")
	}
}

func TestNewRedisStore_ParseErrorRedactsCredentials(t *testing.T) {
	const secret = "s3cr3t-redis-pass-never-log"
	cases := []struct {
		name   string
		rawURL string
	}{
		{"invalid_port", "rediss://mcpauth:" + secret + "@redis.internal:notaport/0"},
		{"unencoded_slash", "redis://mcpauth:" + secret + "/tail@redis.internal:6379/0"},
		{"unencoded_hash", "redis://mcpauth:" + secret + "#frag@redis.internal:6379/0"},
		{"unencoded_question", "redis://mcpauth:" + secret + "?q=1@redis.internal:6379/0"},
		{"invalid_escape", "redis://mcpauth:" + secret + "%zz@redis.internal:6379/0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewRedisStore(tc.rawURL, "p:")
			if err == nil {
				t.Fatal("expected parse error for malformed REDIS_URL")
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "mcpauth") {
				t.Errorf("NewRedisStore parse error leaked credentials: %q", err.Error())
			}
		})
	}
}
