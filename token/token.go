package token

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/babs/mcp-auth-proxy/v2/metrics"
)

// ErrTokenExpired is returned by Validate when the bearer's
// ExpiresAt has already passed. Sentinel — separate from the
// generic "validation failed" surface so the middleware can bucket
// expired-token traffic under a dedicated metric reason. Without
// this, operators can't tell "clients walked away / forgot to
// refresh" (benign, expected) from "attacker probing with forged
// tokens" (attack signal): both look like invalid_token spikes.
var ErrTokenExpired = errors.New("token expired")

// sealRotationThreshold is the point at which the caller should rotate the
// signing secret. AES-GCM with random 96-bit nonces is safe up to roughly
// 2^32 messages under a single key before collision risk becomes
// non-negligible; 2^28 is one hop below the safe margin, chosen so a
// one-shot zap.Warn leaves ample headroom for an operator to roll the
// secret without hitting a cryptographic cliff.
const sealRotationThreshold uint64 = 1 << 28

// maxSealedLen caps the base64-encoded length open() will accept.
// 16 KiB accommodates the default sealedClient worst case (20×512-byte
// unescaped redirect URIs + 512-byte client_name JSON-marshalled and
// AES-GCM-sealed lands around 14.4 KiB); POST /register also checks
// FitsOpenCap so higher MAX_REDIRECT_URIS values or heavy JSON escaping
// cannot mint a client_id open() would later refuse. The bound exists so
// a caller cannot force open() into seconds of base64-decode + AEAD-
// authenticate work on a multi-megabyte input — production HTTP
// handlers cap request bodies / headers separately, but the fuzz
// harness has no such limit and was tripping its per-iteration
// timeout on grown inputs.
const maxSealedLen = 16 * 1024

// ForwardingMaxSealedLen is the 64 KiB open() cap for codes, access
// tokens, and refresh tokens in all modes. A large groups claim (up to
// GROUPS_CLAIM_MAX_BYTES) or forwarded IdP tokens push those sealed
// blobs past the 16 KiB base cap. Pinned to the 64 KB header block
// (MaxHeaderBytes in main.go): an access token longer than that cannot
// reach the proxy in an Authorization header at all, so a higher cap
// would only widen the decode work an attacker can force without
// admitting any legitimate token.
const ForwardingMaxSealedLen = 64 << 10

// idpTokenExpirySkew is taken off the IdP access token's expiry when
// deriving the proxy access token's lifetime, so the client refreshes
// while the forwarded token still has a minute left in flight.
const idpTokenExpirySkew = 60 * time.Second

// minForwardingLifetime is the shortest proxy access token
// IssueWithIdPToken mints. Anything shorter would have the client
// refreshing in a tight loop (expires_in rounds down to 0).
const minForwardingLifetime = 60 * time.Second

// errIdPTokenLifetime is returned by IssueWithIdPToken when the IdP
// access token would leave the proxy token less than
// minForwardingLifetime once idpTokenExpirySkew is taken off — i.e.
// when the IdP issues access tokens that live under two minutes.
var errIdPTokenLifetime = errors.New("idp access token expires too soon")

// ErrSealedTooLarge is returned by Issue and IssueWithIdPToken (and
// callers checking FitsOpenCap) when a sealed token would exceed its
// open() cap — the token would be minted and then refused on open.
var ErrSealedTooLarge = errors.New("sealed token exceeds the open() cap")

// Purpose constants bind every sealed payload to a specific role via AEAD
// additional-data (AAD). A ciphertext minted with one purpose cannot be
// opened as any other, which closes the sealed-type confusion family
// without relying on JSON typ discriminators
// alone. The Typ field on each sealed struct is a belt-and-braces check
// layered on top of the AAD binding.
const (
	PurposeClient  = "client"
	PurposeSession = "session"
	PurposeCode    = "code"
	PurposeAccess  = "access"
	PurposeRefresh = "refresh"
	// PurposeConsent guards the short-lived blob that carries
	// validated /authorize parameters across the consent-page POST.
	// Distinct from PurposeSession so a sealed session cannot be
	// replayed as a consent token (or vice versa) — the AAD tag
	// enforces it.
	PurposeConsent = "consent"
)

// Claims represents the internal access token payload.
//
// Audience binds the token to the proxy base URL that issued it
// (cross-instance replay defense — two deployments sharing the same
// TOKEN_SIGNING_SECRET cannot honour each other's tokens).
//
// Resource is the RFC 8707 resource indicator this token was minted
// for — for the single-mount proxy this is always
// {baseURL}{mountPath}. Sealed and validated separately from
// Audience so a future multi-mount or multi-tenant deployment that
// shares an origin cannot honour a token minted for another mount
// (RFC 8707 §2.2). Empty on tokens minted before this field
// existed; treated as "unknown" by the middleware (rejected only
// when the middleware was constructed with a non-empty expected
// resource — back-compat for callers that haven't opted in).
type Claims struct {
	TokenID   string    `json:"tid"`
	Typ       string    `json:"typ"`
	Audience  string    `json:"aud"`
	Resource  string    `json:"res,omitempty"`
	Subject   string    `json:"sub"`
	Email     string    `json:"email"`
	Groups    []string  `json:"grp,omitempty"`
	ClientID  string    `json:"cid"`
	IssuedAt  time.Time `json:"iat"`
	ExpiresAt time.Time `json:"exp"`
	// IdPAccessToken is the user's IdP access token, forwarded upstream
	// as `Authorization: Bearer` in upstream IdP token forwarding mode.
	// Empty outside that mode; omitempty keeps default-mode payloads
	// byte-identical to tokens minted before the field existed.
	IdPAccessToken string `json:"idp_at,omitempty"`
}

// IdPToken is the IdP access token sealed into a proxy access token in
// forwarding mode. A zero ExpiresAt means the IdP did not state one.
type IdPToken struct {
	AccessToken string
	ExpiresAt   time.Time
}

// DefaultGroupsMaxBytes bounds the groups claim carried inside an
// access token when the operator sets no explicit budget. The token
// travels in an Authorization header, and the server's MaxHeaderBytes
// (main.go) caps the whole header block at 64 KB — a group-heavy user
// would otherwise mint a token their own requests cannot carry, failing
// with a 431 that net/http answers before any middleware runs, so it
// appears in no access log and no metric. Capping at mint time turns an
// invisible per-user outage into a bounded token plus a WARN line.
//
// The budget is bytes, not a count, so how many groups survive depends
// entirely on the directory's naming scheme — which is why operators
// tune it with GROUPS_CLAIM_MAX_BYTES rather than inheriting a number
// picked for someone else's. The per-shape counts live in the Limits
// table of docs/configuration.md; deliberately not repeated here, since
// two copies of a measured figure drift the moment the budget moves.
const DefaultGroupsMaxBytes = 32 << 10

// capGroups truncates the groups claim to maxBytes, preserving
// order.
//
// Truncation is authorization-visible, not merely cosmetic: the proxy
// forwards this claim to the upstream MCP server as X-User-Groups
// (proxy/proxy.go), and ALLOWED_GROUPS was already evaluated against
// the FULL list at /callback — so a truncated user passes this proxy's
// own gate and can still be refused upstream. Hence the subject in the
// log line: without it an operator sees that someone was truncated but
// not who to ask about.
func capGroups(groups []string, logger *zap.Logger, subject string, maxBytes int) []string {
	if maxBytes <= 0 {
		maxBytes = DefaultGroupsMaxBytes
	}
	return truncateGroups(groups, logger, subject, maxBytes)
}

// truncateGroups is capGroups without the zero-means-default rule:
// maxBytes 0 keeps no group at all. The forwarding path needs that when
// the IdP access token alone consumes the whole budget.
func truncateGroups(groups []string, logger *zap.Logger, subject string, maxBytes int) []string {
	total := 0
	for i, g := range groups {
		total += len(g) + 1
		if total <= maxBytes {
			continue
		}
		metrics.GroupsClaimTruncated.Inc()
		if logger != nil {
			logger.Warn("groups_claim_truncated",
				zap.String("subject", subject),
				zap.Int("kept", i),
				zap.Int("dropped", len(groups)-i),
				zap.Int("max_bytes", maxBytes),
			)
		}
		return groups[:i]
	}
	return groups
}

// Manager handles AES-GCM encryption for all stateless tokens and sealed payloads.
// All instances sharing the same secret can seal/open each other's payloads,
// enabling horizontal scaling without shared storage.
//
// Multi-key rotation (G4.1): Manager supports one primary key (used
// for every Seal) and zero or more secondary keys (tried in order on
// Open, after the primary fails). A rolling key rotation looks like:
//
//  1. Steady state: primary=A, secondaries=[].
//  2. Rotation prepared: primary=B, secondaries=[A]. Tokens minted
//     going forward are sealed with B; tokens minted before the
//     rotation still decrypt because A remains in the try list.
//  3. Bleed-in wait: at least one access-token TTL + the longest
//     REFRESH_TOKEN_TTL any live refresh was minted under (default
//     168h) pass, so every in-flight A-sealed token either expires or
//     rotates to a B-sealed one.
//  4. Rotation complete: primary=B, secondaries=[]. A is safe to
//     destroy.
//
// Without this, a key rotation was a flag day — every existing session
// broke on the cutover.
type Manager struct {
	// primary is the AEAD used for every Seal.
	primary cipher.AEAD
	// openKeys is the ordered try-list used by Open: primary first,
	// then each secondary. Secondary AEADs accept but never produce
	// new ciphertexts.
	openKeys []cipher.AEAD
	// sealCount is incremented on every successful seal. AES-GCM safety
	// bounds apply per-key; the caller is warned once the count crosses
	// sealRotationThreshold so the operator has a runway to rotate.
	// The count is per-primary; a rotation resets it by instantiating
	// a new Manager with a new primary.
	sealCount atomic.Uint64
	// warnedOnce ensures the rotation warning fires only on the first
	// crossing — the counter will keep climbing, but flooding logs does
	// not add information for the operator.
	warnedOnce atomic.Bool
	// groupsMaxBytes is the groups-claim budget; zero means
	// DefaultGroupsMaxBytes. Set via SetGroupsMaxBytes.
	groupsMaxBytes int
	// logger is optional; when nil no warning is emitted (tests). Set via
	// SetLogger after construction so existing callers stay ABI-compatible.
	logger *zap.Logger
	// sealMetric is an optional per-seal observer used to feed the
	// Prometheus mcp_auth_token_seals_total counter. Stored as a
	// callback (rather than a *prometheus.CounterVec) so the token
	// package keeps zero dependency on the metrics package — the
	// startup wiring in main.go provides the closure.
	sealMetric func(purpose string)
	// sealedCaps overrides maxSealedLen per purpose. Written only during
	// startup (SetMaxSealedLen), read-only afterwards, so open() reads it
	// without a lock.
	sealedCaps map[string]int
}

// NewManager creates a token manager from a single signing secret
// (min 32 bytes). Equivalent to NewManagerWithRotation(secret) — kept
// for callers that do not need key rotation.
func NewManager(secret []byte) (*Manager, error) {
	return NewManagerWithRotation(secret)
}

// NewManagerWithRotation creates a token manager with one primary
// signing secret and zero or more secondary secrets. New payloads are
// always sealed with primary; Open tries primary first, then each
// secondary in the order given. Every secret must be at least 32
// bytes. Duplicate secrets are allowed but wasted.
func NewManagerWithRotation(primary []byte, secondaries ...[]byte) (*Manager, error) {
	primaryAEAD, err := buildAEAD(primary)
	if err != nil {
		return nil, fmt.Errorf("primary secret: %w", err)
	}
	openKeys := []cipher.AEAD{primaryAEAD}
	for i, s := range secondaries {
		a, err := buildAEAD(s)
		if err != nil {
			return nil, fmt.Errorf("secondary secret %d: %w", i, err)
		}
		openKeys = append(openKeys, a)
	}
	return &Manager{primary: primaryAEAD, openKeys: openKeys}, nil
}

// buildAEAD derives an AES-256-GCM AEAD from the given secret. Secrets
// may be longer than 32 bytes; SHA-256 normalizes to the AES-256 key
// size so operators can paste hex-encoded secrets of any length ≥32.
func buildAEAD(secret []byte) (cipher.AEAD, error) {
	if len(secret) < 32 {
		return nil, fmt.Errorf("secret must be at least 32 bytes")
	}
	key := sha256.Sum256(secret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cipher.NewGCM: %w", err)
	}
	return aead, nil
}

// SetGroupsMaxBytes sets the groups-claim budget (GROUPS_CLAIM_MAX_BYTES).
// Zero leaves DefaultGroupsMaxBytes in force, so a Manager built without
// it still caps rather than minting an unbounded token.
func (m *Manager) SetGroupsMaxBytes(n int) {
	m.groupsMaxBytes = n
}

// SetMaxSealedLen sets the open() length cap for one purpose; n <= 0
// restores the purpose's built-in default (ForwardingMaxSealedLen for
// PurposeAccess, maxSealedLen for other purposes). Startup raises code,
// access, and refresh caps to ForwardingMaxSealedLen in all modes. Call
// during startup only: the map is read without a lock afterwards.
func (m *Manager) SetMaxSealedLen(purpose string, n int) {
	if n <= 0 {
		delete(m.sealedCaps, purpose)
		return
	}
	if m.sealedCaps == nil {
		m.sealedCaps = map[string]int{}
	}
	m.sealedCaps[purpose] = n
}

// FitsOpenCap reports whether sealed passes the open() length cap for
// purpose. Handlers check codes and refresh tokens with it right after
// sealing, so an oversized payload is refused at mint time instead of
// being handed out and failing to open later.
func (m *Manager) FitsOpenCap(sealed, purpose string) bool {
	return len(sealed) <= m.maxSealedLenFor(purpose)
}

// maxSealedLenFor returns the open() cap for purpose.
// PurposeAccess defaults to ForwardingMaxSealedLen because DefaultGroupsMaxBytes
// (32 KiB) produces base64url tokens above the 16 KiB base cap even outside
// forwarding mode.
func (m *Manager) maxSealedLenFor(purpose string) int {
	if n, ok := m.sealedCaps[purpose]; ok {
		return n
	}
	if purpose == PurposeAccess {
		return ForwardingMaxSealedLen
	}
	return maxSealedLen
}

// SetLogger attaches a zap logger for the one-shot seal-rotation warning.
// Safe to call before any seals happen; passing nil disables the warning.
func (m *Manager) SetLogger(l *zap.Logger) {
	m.logger = l
}

// SetSealMetric attaches a per-seal observer (typically a Prometheus
// CounterVec.WithLabelValues call) that the Manager invokes on every
// successful seal, labelled by purpose. Decouples the token package
// from the metrics package; main.go wires the actual counter at
// startup. Passing nil disables observation (tests).
func (m *Manager) SetSealMetric(fn func(purpose string)) {
	m.sealMetric = fn
}

// SealCount returns the current number of successful seals. Exposed for
// tests and operator introspection; not part of the OAuth flow.
func (m *Manager) SealCount() uint64 {
	return m.sealCount.Load()
}

// seal encrypts raw bytes with purpose bound as AEAD additional-data, so a
// ciphertext minted for one purpose fails to open as any other. Always
// uses the primary key — secondary keys are accept-only.
func (m *Manager) seal(data []byte, purpose string) (string, error) {
	nonce := make([]byte, m.primary.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext := m.primary.Seal(nonce, nonce, data, []byte(purpose))

	// L6: count successful seals per Manager. When the in-process count
	// crosses the rotation threshold we fire a single warning — AES-GCM
	// with 96-bit random nonces starts to accumulate nontrivial collision
	// risk in the 2^32 range; 2^28 gives the operator headroom to rotate
	// before the bound is approached.
	//
	// The in-process counter is per-replica and resets on restart, so a
	// pod that rolls frequently never reaches the warning even when
	// fleet-wide cumulative seals would. The mcp_auth_token_seals_total
	// Prometheus counter (labelled by purpose) fixes that gap: scraped
	// across replicas, it gives the operator a true cumulative-per-key
	// view via increase(metric[window]). The in-process warning stays
	// as a belt-and-braces signal for single-replica or unscraped
	// deployments.
	// `>=` rather than `==`: under concurrent seals, two Add(1) calls
	// can return n=threshold-1 and n=threshold+1 with no goroutine
	// observing the exact value. The CompareAndSwap on warnedOnce
	// still keeps the warning one-shot — this just guarantees the
	// first crossing always trips it.
	if n := m.sealCount.Add(1); n >= sealRotationThreshold {
		if m.logger != nil && m.warnedOnce.CompareAndSwap(false, true) {
			m.logger.Warn("token_seal_rotation_threshold",
				zap.Uint64("seal_count", n),
				zap.Uint64("threshold", sealRotationThreshold),
				zap.String("hint", "rotate TOKEN_SIGNING_SECRET; AES-GCM nonce safety bound approaches"),
			)
		}
	}
	if m.sealMetric != nil {
		m.sealMetric(purpose)
	}
	return base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

// open decrypts a base64url-encoded sealed string; purpose must match the
// value used at seal time (AAD tag fails otherwise). Tries the primary
// key first, then each secondary in the order given to
// NewManagerWithRotation. Returns the plaintext from the first AEAD
// that accepts the ciphertext. If none accept, returns the error from
// the primary (most-useful diagnostic — if the payload is genuinely
// corrupt or the purpose mismatched, that's what the operator sees).
func (m *Manager) open(sealed, purpose string) ([]byte, error) {
	// Reject oversized inputs BEFORE base64 decode + AEAD.Open so a
	// caller cannot force seconds of work on a multi-megabyte string.
	// HTTP handlers already cap header / body sizes in production, but
	// every defensive layer that protects the AEAD path adds margin.
	if limit := m.maxSealedLenFor(purpose); len(sealed) > limit {
		return nil, fmt.Errorf("sealed data exceeds %d-byte cap", limit)
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	nonceSize := m.primary.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("sealed data too short")
	}
	nonce, ct := ciphertext[:nonceSize], ciphertext[nonceSize:]
	var primaryErr error
	for i, aead := range m.openKeys {
		plaintext, openErr := aead.Open(nil, nonce, ct, []byte(purpose))
		if openErr == nil {
			return plaintext, nil
		}
		if i == 0 {
			primaryErr = openErr
		}
	}
	return nil, primaryErr
}

// SealJSON encrypts a JSON-serializable value with the given purpose AAD.
func (m *Manager) SealJSON(v any, purpose string) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("marshal: %w", err)
	}
	return m.seal(data, purpose)
}

// OpenJSON decrypts a sealed string and unmarshals the JSON payload into v.
// purpose must match the value passed to SealJSON.
func (m *Manager) OpenJSON(sealed string, v any, purpose string) error {
	data, err := m.open(sealed, purpose)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// Issue creates a new opaque access token.
//
// audience binds the token to a specific proxy deployment so it
// cannot be replayed against a sibling instance that happens to
// share the same signing secret.
//
// resource is the RFC 8707 resource indicator this token was minted
// for. Sealed alongside audience so a future multi-mount deployment
// sharing the proxy origin cannot accept a token minted for a
// different mount (RFC 8707 §2.2). Pass "" when the caller does not
// participate in the resource binding (legacy / non-MCP callers).
func (m *Manager) Issue(audience, subject, email, clientID string, groups []string, ttl time.Duration, resource string) (string, *Claims, error) {
	groups = capGroups(groups, m.logger, subject, m.groupsMaxBytes)
	now := time.Now()
	encoded, claims, err := m.issue(&Claims{
		TokenID:   uuid.New().String(),
		Typ:       PurposeAccess,
		Audience:  audience,
		Resource:  resource,
		Subject:   subject,
		Email:     email,
		Groups:    groups,
		ClientID:  clientID,
		IssuedAt:  now,
		ExpiresAt: now.Add(ttl),
	})
	if err != nil {
		return "", nil, err
	}
	if len(encoded) > m.maxSealedLenFor(PurposeAccess) {
		return "", nil, ErrSealedTooLarge
	}
	return encoded, claims, nil
}

// IssueWithIdPToken is Issue for forwarding mode: it also seals
// idp.AccessToken into the claims. The token expires at
// min(now+ttl, idp.ExpiresAt-60s), so it never outlives the IdP token,
// and the IdP token's length comes off the groups budget. Returns
// errIdPTokenLifetime when the IdP token is about to expire and
// ErrSealedTooLarge when the result would not pass the open() cap.
func (m *Manager) IssueWithIdPToken(audience, subject, email, clientID string, groups []string, ttl time.Duration, resource string, idp IdPToken) (string, *Claims, error) {
	if idp.AccessToken == "" {
		return "", nil, errors.New("idp access token empty")
	}
	now := time.Now()
	exp := now.Add(ttl)
	if !idp.ExpiresAt.IsZero() {
		if limit := idp.ExpiresAt.Add(-idpTokenExpirySkew); limit.Before(exp) {
			exp = limit
		}
		if exp.Sub(now) < minForwardingLifetime {
			return "", nil, errIdPTokenLifetime
		}
	}
	budget := m.groupsMaxBytes
	if budget <= 0 {
		budget = DefaultGroupsMaxBytes
	}
	groups = truncateGroups(groups, m.logger, subject, max(budget-len(idp.AccessToken), 0))
	encoded, claims, err := m.issue(&Claims{
		TokenID:        uuid.New().String(),
		Typ:            PurposeAccess,
		Audience:       audience,
		Resource:       resource,
		Subject:        subject,
		Email:          email,
		Groups:         groups,
		ClientID:       clientID,
		IssuedAt:       now,
		ExpiresAt:      exp,
		IdPAccessToken: idp.AccessToken,
	})
	if err != nil {
		return "", nil, err
	}
	if len(encoded) > m.maxSealedLenFor(PurposeAccess) {
		return "", nil, ErrSealedTooLarge
	}
	return encoded, claims, nil
}

// issue marshals and seals claims as an access token.
func (m *Manager) issue(claims *Claims) (string, *Claims, error) {
	plaintext, err := json.Marshal(claims)
	if err != nil {
		return "", nil, fmt.Errorf("marshal claims: %w", err)
	}

	encoded, err := m.seal(plaintext, PurposeAccess)
	if err != nil {
		return "", nil, err
	}
	return encoded, claims, nil
}

// Validate decodes and validates an opaque access token, returning its claims.
// Enforces AAD purpose=access + belt-and-braces typ check + non-empty
// subject/audience + non-zero issued-at, so a decode regression in any single
// layer doesn't collapse the defense.
func (m *Manager) Validate(tokenStr string) (*Claims, error) {
	plaintext, err := m.open(tokenStr, PurposeAccess)
	if err != nil {
		return nil, err
	}

	var claims Claims
	if err := json.Unmarshal(plaintext, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal claims: %w", err)
	}

	if claims.Typ != PurposeAccess {
		return nil, fmt.Errorf("token type mismatch")
	}
	if claims.Subject == "" {
		return nil, fmt.Errorf("subject empty")
	}
	if claims.Audience == "" {
		return nil, fmt.Errorf("audience empty")
	}
	if claims.IssuedAt.IsZero() {
		return nil, fmt.Errorf("issued_at zero")
	}
	if time.Now().After(claims.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	return &claims, nil
}
