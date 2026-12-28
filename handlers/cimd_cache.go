package handlers

import (
	"container/list"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/babs/mcp-auth-proxy/v2/metrics"
)

const (
	// cimdCacheMaxEntries bounds memory against a caller minting URLs: an
	// entry holds up to 5 KiB of document strings plus the key, about 6 MB
	// at cap.
	cimdCacheMaxEntries = 1000
	// cimdCacheMaxPerHost caps cached entries per exact hostname (wildcard
	// subdomains are distinct hostnames; restrict via CIMD_ALLOWED_HOSTS).
	cimdCacheMaxPerHost = 64
	cimdCacheDefaultTTL = 5 * time.Minute
	// Clamp on a fresh lifetime: a hostile max-age cannot pin a document
	// past a day. Opting out (no-store, max-age=0, stale) refetches from
	// the publisher's own host only.
	cimdCacheMinTTL = 60 * time.Second
	cimdCacheMaxTTL = 24 * time.Hour
)

// cimdCacheResult labels metrics.CIMDCache.
type cimdCacheResult string

const (
	cimdCacheHit     cimdCacheResult = "hit"
	cimdCacheMiss    cimdCacheResult = "miss"
	cimdCacheExpired cimdCacheResult = "expired"
)

type cimdCacheEntry struct {
	key     string
	host    string
	client  *sealedClient
	expires time.Time
}

// cimdCache is a bounded LRU of validated documents (draft -02 §5.2).
// Only a document that passed parseCIMDDocument is stored; errors and
// invalid documents never are. The cache stores and returns copies, so
// no caller holds the cached struct; the RedirectURIs backing array stays
// shared and has no in-place writers.
type cimdCache struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	byHost  map[string]int
	// Front is the most recently used entry.
	order *list.List
	now   func() time.Time
}

func newCIMDCache(now func() time.Time) *cimdCache {
	if now == nil {
		now = time.Now
	}
	return &cimdCache{
		entries: make(map[string]*list.Element),
		byHost:  make(map[string]int),
		order:   list.New(),
		now:     now,
	}
}

// get returns the cached client; an expired entry is dropped and reported
// as expired so the caller refetches.
func (c *cimdCache) get(key string) (*sealedClient, cimdCacheResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return nil, cimdCacheMiss
	}
	e := el.Value.(*cimdCacheEntry)
	if !c.now().Before(e.expires) {
		c.remove(el)
		return nil, cimdCacheExpired
	}
	c.order.MoveToFront(el)
	cp := *e.client
	return &cp, cimdCacheHit
}

func cimdCacheHost(key string) string {
	u, err := url.Parse(key)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// put stores or replaces key at the front and evicts per-host overflow
// before global least-recently-used entries.
func (c *cimdCache) put(key string, client *sealedClient, ttl time.Duration) {
	// Detach cached strings from the inbound HTTP request buffer so a long
	// query line cannot stay pinned in memory across 1 000 entries.
	key = strings.Clone(key)
	cp := *client
	cp.ID = strings.Clone(cp.ID)
	cp.ClientName = strings.Clone(cp.ClientName)
	if len(client.RedirectURIs) > 0 {
		cp.RedirectURIs = make([]string, len(client.RedirectURIs))
		for i, u := range client.RedirectURIs {
			cp.RedirectURIs[i] = strings.Clone(u)
		}
	}
	host := strings.Clone(cimdCacheHost(key))
	c.mu.Lock()
	defer c.mu.Unlock()
	e := &cimdCacheEntry{key: key, host: host, client: &cp, expires: c.now().Add(ttl)}
	if el, ok := c.entries[key]; ok {
		old := el.Value.(*cimdCacheEntry)
		if old.host != host {
			c.decHost(old.host)
			if host != "" {
				c.byHost[host]++
			}
		}
		el.Value = e
		c.order.MoveToFront(el)
	} else {
		c.entries[key] = c.order.PushFront(e)
		if host != "" {
			c.byHost[host]++
		}
	}
	if host != "" {
		for c.byHost[host] > cimdCacheMaxPerHost {
			evicted := false
			for el := c.order.Back(); el != nil; el = el.Prev() {
				if el.Value.(*cimdCacheEntry).host == host {
					c.remove(el)
					evicted = true
					break
				}
			}
			if !evicted {
				break
			}
		}
	}
	for c.order.Len() > cimdCacheMaxEntries {
		c.remove(c.order.Back())
	}
	metrics.CIMDCacheEntries.Set(float64(c.order.Len()))
}

func (c *cimdCache) decHost(host string) {
	if host == "" {
		return
	}
	if c.byHost[host] <= 1 {
		delete(c.byHost, host)
	} else {
		c.byHost[host]--
	}
}

// remove runs under c.mu.
func (c *cimdCache) remove(el *list.Element) {
	e := el.Value.(*cimdCacheEntry)
	delete(c.entries, e.key)
	c.decHost(e.host)
	c.order.Remove(el)
	metrics.CIMDCacheEntries.Set(float64(c.order.Len()))
}

// Hoisted out of the function: TestNoStore_IsTheOnlyCacheHeaderWriter
// forbids the literal in any writer, and this is the one reader.
const cimdCacheControlHeader = "Cache-Control"

// cimdCacheTTL derives the remaining cache lifetime from the response
// (RFC 9111 §4.2): 0 for no-store, no-cache or private (the proxy is a
// shared cache from the publisher's point of view, §5.2.2.7); else
// s-maxage, max-age, then Expires minus Date, less the response's current
// age, 0 once stale; the default when none is given.
// A positive result is clamped to [cimdCacheMinTTL, cimdCacheMaxTTL].
func cimdCacheTTL(h http.Header, now time.Time) time.Duration {
	var maxAge, sMaxAge time.Duration
	var hasMaxAge, hasSMaxAge bool
	for _, v := range h.Values(cimdCacheControlHeader) {
		for d := range strings.SplitSeq(v, ",") {
			name, val, _ := strings.Cut(strings.TrimSpace(d), "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "no-cache", "private":
				return 0
			case "max-age":
				maxAge, hasMaxAge = cimdDeltaSeconds(val)
			case "s-maxage":
				sMaxAge, hasSMaxAge = cimdDeltaSeconds(val)
			}
		}
	}
	date, dateErr := http.ParseTime(h.Get("Date"))
	var ttl time.Duration
	switch {
	case hasSMaxAge:
		ttl = sMaxAge
	case hasMaxAge:
		ttl = maxAge
	case len(h.Values("Expires")) > 0:
		exp, err := http.ParseTime(h.Get("Expires"))
		if err != nil {
			// §5.3: an invalid Expires, "0" included, is already expired.
			return 0
		}
		base := now
		if dateErr == nil {
			base = date
		}
		ttl = exp.Sub(base)
	default:
		// Heuristic lifetime is the proxy's own, so the upstream Age does not apply.
		return cimdCacheDefaultTTL
	}
	// §4.2.3: current age is the larger of Age and the time since Date.
	age, _ := cimdDeltaSeconds(h.Get("Age"))
	if dateErr == nil {
		age = max(age, now.Sub(date))
	}
	// Compared, not subtracted: Sub saturates, so ttl-age could wrap.
	if ttl <= 0 || age >= ttl {
		return 0
	}
	return max(min(ttl-age, cimdCacheMaxTTL), cimdCacheMinTTL)
}

// cimdDeltaSeconds parses an RFC 9111 delta-seconds value, capped at the
// largest Duration.
func cimdDeltaSeconds(val string) (time.Duration, bool) {
	n, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(val), `"`), 10, 64)
	// RFC 9111 §1.2.2: a value too large to represent is the largest one.
	if n < 0 || (err != nil && !errors.Is(err, strconv.ErrRange)) {
		return 0, false
	}
	return time.Duration(min(n, int64(math.MaxInt64/time.Second))) * time.Second, true
}
