// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package federation

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"snai.pe/athens"
)

// Defaults for the Resolver fields of the same name.
const (
	DefaultFetchTimeout = 10 * time.Second

	// Real statements are a few kilobytes of keys and metadata, and trust
	// marks can add a fair bit more, so we leave some room.
	DefaultMaxStatementSize = 256 << 10

	// The cache is keyed by issuer, and the issuer comes from whatever
	// token a client sent us, so it has to be bounded.
	DefaultMaxCacheEntries = 1024
)

// Bounds on the chain walk. Real federations rarely nest more than three
// or four levels deep, and an entity rarely lists more than a couple of
// superiors, so anything past these is most likely an attacker making us
// do work. We also budget the fetches for the whole walk, because the
// hints multiply at every level (four hints over ten levels would be a
// million fetches).
const (
	maxChainDepth     = 10
	maxAuthorityHints = 4
	maxFetchesPerWalk = 32
	maxRedirects      = 3
)

// walk holds the state of one resolution: how many fetches we have left,
// and which entities are on the path so far (to detect cycles).
type walk struct {
	fetches int
	onPath  map[string]bool
}

func (w *walk) spend() error {
	if w.fetches <= 0 {
		return errors.New("trust chain walk exceeded its fetch budget")
	}
	w.fetches--
	return nil
}

// Resolver resolves trust chains from a leaf entity up to a configured
// trust anchor. It fetches entity configurations and subordinate
// statements, validates signatures, and caches results. The zero value
// is usable once Anchors is set.
//
// Note that the entity identifiers we resolve come out of tokens that
// clients send us, which means that resolving one makes us fetch a URL
// the client chose. We only ever fetch https URLs (redirects included),
// we bound every body and the cache, and we ask Allow before fetching
// anything. Allow is where an application should restrict us to the
// federations it actually belongs to.
type Resolver struct {
	// Anchors are the roots of trust.
	Anchors []TrustAnchor

	// Client is used to fetch statements. If nil, we use a client with
	// DefaultFetchTimeout that checks every redirect against the same
	// rules as the first request.
	//
	// NOTE: a Client you supply yourself must do the same, or not follow
	// redirects at all. Otherwise a 302 is all it takes to make us fetch
	// anything.
	Client *http.Client

	// Allow, if set, is called with every URL we are about to fetch, and
	// returning false refuses it. If nil, we allow any https URL.
	Allow func(entityID string) bool

	// AllowInsecure permits http:// entity identifiers and endpoints. This
	// is only meant for local development, because without TLS anybody on
	// the path can substitute a statement.
	AllowInsecure bool

	// MaxStatementSize bounds the size of a statement body in bytes.
	// Defaults to DefaultMaxStatementSize.
	MaxStatementSize int64

	// MaxCacheEntries bounds the configuration cache. Defaults to
	// DefaultMaxCacheEntries.
	MaxCacheEntries int

	mu    sync.Mutex
	cache map[string]*cacheEntry
}

type cacheEntry struct {
	statement *EntityStatement
	fetchedAt time.Time
	expiresAt time.Time
}

// NewResolver returns a Resolver trusting the specified anchors.
func NewResolver(anchors []TrustAnchor) *Resolver {
	return &Resolver{Anchors: anchors}
}

func (r *Resolver) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	return &http.Client{
		Timeout: DefaultFetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			return r.checkURL(req.URL.String())
		},
	}
}

func (r *Resolver) maxStatementSize() int64 {
	if r.MaxStatementSize != 0 {
		return r.MaxStatementSize
	}
	return DefaultMaxStatementSize
}

func (r *Resolver) maxCacheEntries() int {
	if r.MaxCacheEntries != 0 {
		return r.MaxCacheEntries
	}
	return DefaultMaxCacheEntries
}

func (r *Resolver) anchor(entityID string) *TrustAnchor {
	for i := range r.Anchors {
		if r.Anchors[i].EntityID == entityID {
			return &r.Anchors[i]
		}
	}
	return nil
}

// Resolve builds and validates a trust chain for the given entity.
// Returns the chain if a path to a trusted anchor is found.
//
// Note that the anchor's own entity configuration is fetched like any
// other, and must be signed with the keys we were configured with.
func (r *Resolver) Resolve(ctx context.Context, entityID string) (*TrustChain, error) {
	w := &walk{fetches: maxFetchesPerWalk, onPath: map[string]bool{}}
	config, err := r.fetchEntityConfig(ctx, w, entityID)
	if err != nil {
		return nil, fmt.Errorf("fetching entity config for %s: %w", entityID, err)
	}
	chain, err := r.buildChain(ctx, w, config, nil, maxChainDepth)
	if err != nil {
		return nil, err
	}
	if err := r.verifyChain(chain); err != nil {
		return nil, err
	}
	return chain, nil
}

// ResolveKeys resolves a trust chain and returns the keys that the entity
// signs its tokens with. This is what you need to validate tokens from
// that entity.
//
// These come from the openid_provider metadata of the resolved entity
// configuration (its jwks, or the document at its jwks_uri). The keys in
// the entity statements themselves are federation keys, and only sign
// statements; see EntityKeys for those.
func (r *Resolver) ResolveKeys(ctx context.Context, entityID string) ([]crypto.PublicKey, error) {
	chain, err := r.Resolve(ctx, entityID)
	if err != nil {
		return nil, err
	}
	leaf := chain.Statements[0]
	if leaf.Metadata == nil || len(leaf.Metadata.OpenIDProvider) == 0 {
		return nil, fmt.Errorf("entity %s publishes no openid_provider metadata", entityID)
	}
	var op struct {
		JWKS    json.RawMessage `json:"jwks"`
		JWKSURI string          `json:"jwks_uri"`
	}
	if err := json.Unmarshal(leaf.Metadata.OpenIDProvider, &op); err != nil {
		return nil, fmt.Errorf("openid_provider metadata of %s: %w", entityID, err)
	}
	switch {
	case len(op.JWKS) > 0:
		return athens.ParseJWKS(op.JWKS)
	case op.JWKSURI != "":
		w := &walk{fetches: 1}
		body, err := r.fetch(ctx, w, op.JWKSURI, "application/json")
		if err != nil {
			return nil, fmt.Errorf("jwks_uri of %s: %w", entityID, err)
		}
		return athens.ParseJWKS(body)
	default:
		return nil, fmt.Errorf("openid_provider metadata of %s has neither jwks nor jwks_uri", entityID)
	}
}

// EntityKeys resolves a trust chain and returns the federation keys of
// the entity, i.e. the keys its superior vouched for in the subordinate
// statement about it (or the configured keys, for an anchor). These
// verify entity statements, not tokens.
func (r *Resolver) EntityKeys(ctx context.Context, entityID string) ([]crypto.PublicKey, error) {
	if anchor := r.anchor(entityID); anchor != nil {
		return anchor.Keys, nil
	}
	chain, err := r.Resolve(ctx, entityID)
	if err != nil {
		return nil, err
	}
	return athens.ParseJWKS(chain.Statements[1].JWKS)
}

// buildChain walks up from current through its authority hints until we
// reach an anchor, collecting configurations and subordinate statements
// on the way.
//
// We check each subordinate statement against the superior's own keys
// here, but only to abandon a dead branch early. The actual trust is
// established by verifyChain, from the top down.
func (r *Resolver) buildChain(ctx context.Context, w *walk, current *EntityStatement, chain []*EntityStatement, depth int) (*TrustChain, error) {
	if depth <= 0 {
		return nil, errors.New("max trust chain depth exceeded")
	}
	if w.onPath[current.Subject] {
		return nil, fmt.Errorf("trust chain loops back to %s", current.Subject)
	}
	w.onPath[current.Subject] = true
	defer delete(w.onPath, current.Subject)

	chain = append(chain, current)

	// Check if we've reached a trust anchor
	if anchor := r.anchor(current.Issuer); anchor != nil {
		return &TrustChain{Anchor: anchor, Statements: chain}, nil
	}

	// Not an anchor; walk up via authority_hints
	if len(current.AuthorityHints) == 0 {
		return nil, fmt.Errorf("no authority_hints and not a trust anchor: %s", current.Subject)
	}
	hints := current.AuthorityHints
	if len(hints) > maxAuthorityHints {
		hints = hints[:maxAuthorityHints]
	}

	var errs []error
	for _, hint := range hints {
		// Fetch the superior's entity config, then the subordinate
		// statement it issued about the current entity
		superior, err := r.fetchEntityConfig(ctx, w, hint)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		subStmt, err := r.fetchSubordinateStatement(ctx, w, superior, current.Subject)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		superiorKeys, err := r.keysOf(superior)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := verifyStatement(subStmt, superiorKeys); err != nil {
			errs = append(errs, fmt.Errorf("subordinate statement from %s: %w", hint, err))
			continue
		}
		result, err := r.buildChain(ctx, w, superior, append(chain, subStmt), depth-1)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		return result, nil
	}
	return nil, fmt.Errorf("no valid trust path found for %s: %w", current.Subject, errors.Join(errs...))
}

// verifyChain establishes trust from the anchor down, as described in
// OpenID Federation 1.0 §10.2. The anchor's configuration must be signed
// with the configured keys, each subordinate statement with the keys its
// issuer was vouched for, and each configuration with the keys in the
// subordinate statement about it.
//
// In other words, below the anchor, an entity's own claim about its keys
// never counts for anything.
func (r *Resolver) verifyChain(chain *TrustChain) error {
	stmts := chain.Statements
	if len(stmts)%2 != 1 {
		return errors.New("malformed trust chain")
	}
	top := len(stmts) - 1
	if err := verifyStatement(stmts[top], chain.Anchor.Keys); err != nil {
		return fmt.Errorf("anchor %s configuration not signed by its pinned keys: %w", chain.Anchor.EntityID, err)
	}
	keys := chain.Anchor.Keys
	for i := top - 1; i > 0; i -= 2 {
		sub, cfg := stmts[i], stmts[i-1]
		if err := verifyStatement(sub, keys); err != nil {
			return fmt.Errorf("subordinate statement about %s not signed by keys vouched for %s: %w", sub.Subject, sub.Issuer, err)
		}
		if sub.Constraints != nil && sub.Constraints.MaxPathLength != nil {
			// Every two statements in the chain are one level, so this is
			// the number of intermediates below this subordinate.
			if below := (i - 1) / 2; below > *sub.Constraints.MaxPathLength {
				return fmt.Errorf("%s allows %d intermediates below %s, chain has %d", sub.Issuer, *sub.Constraints.MaxPathLength, sub.Subject, below)
			}
		}
		vouched, err := athens.ParseJWKS(sub.JWKS)
		if err != nil {
			return fmt.Errorf("subordinate statement about %s: %w", sub.Subject, err)
		}
		if err := verifyStatement(cfg, vouched); err != nil {
			return fmt.Errorf("configuration of %s not signed by keys vouched for by %s: %w", cfg.Subject, sub.Issuer, err)
		}
		keys = vouched
	}
	return nil
}

func (r *Resolver) keysOf(stmt *EntityStatement) ([]crypto.PublicKey, error) {
	if anchor := r.anchor(stmt.Issuer); anchor != nil {
		return anchor.Keys, nil
	}
	return athens.ParseJWKS(stmt.JWKS)
}

// checkURL is called on every URL we are about to fetch, redirect
// targets included.
func (r *Resolver) checkURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !r.AllowInsecure {
			return fmt.Errorf("refusing to fetch %s: https required", rawURL)
		}
	default:
		return fmt.Errorf("refusing to fetch %s: unsupported scheme", rawURL)
	}
	if u.Host == "" {
		return fmt.Errorf("refusing to fetch %s: no host", rawURL)
	}
	if r.Allow != nil && !r.Allow(rawURL) {
		return fmt.Errorf("refusing to fetch %s: not allowed", rawURL)
	}
	return nil
}

func (r *Resolver) fetchEntityConfig(ctx context.Context, w *walk, entityID string) (*EntityStatement, error) {
	if err := r.checkURL(entityID); err != nil {
		return nil, err
	}
	if stmt := r.cached(entityID); stmt != nil {
		return stmt, nil
	}

	stmt, err := r.fetchAndParseStatement(ctx, w, entityID+"/.well-known/openid-federation")
	if err != nil {
		return nil, err
	}
	if !stmt.IsConfiguration() || stmt.Subject != entityID {
		return nil, fmt.Errorf("entity config for %s has iss %q and sub %q", entityID, stmt.Issuer, stmt.Subject)
	}
	// Verify self-signed (iss == sub for entity configs). Note that this
	// only proves that the statement is consistent with itself; whose
	// keys actually vouch for it is decided in verifyChain.
	keys, err := athens.ParseJWKS(stmt.JWKS)
	if err != nil {
		return nil, fmt.Errorf("parsing JWKS for %s: %w", entityID, err)
	}
	if err := verifyStatement(stmt, keys); err != nil {
		return nil, fmt.Errorf("entity config for %s: %w", entityID, err)
	}

	r.store(entityID, stmt)
	return stmt, nil
}

func (r *Resolver) cached(entityID string) *EntityStatement {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.cache[entityID]
	if !ok || !time.Now().Before(entry.expiresAt) {
		return nil
	}
	return entry.statement
}

// store caches stmt. If the cache is full, we drop expired entries first,
// then the least recently fetched ones.
func (r *Resolver) store(entityID string, stmt *EntityStatement) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache = make(map[string]*cacheEntry)
	}
	now := time.Now()
	limit := r.maxCacheEntries()
	if _, present := r.cache[entityID]; !present && len(r.cache) >= limit {
		for id, entry := range r.cache {
			if !now.Before(entry.expiresAt) {
				delete(r.cache, id)
			}
		}
		for len(r.cache) >= limit {
			var oldestID string
			var oldest time.Time
			for id, entry := range r.cache {
				if oldestID == "" || entry.fetchedAt.Before(oldest) {
					oldestID, oldest = id, entry.fetchedAt
				}
			}
			delete(r.cache, oldestID)
		}
	}
	r.cache[entityID] = &cacheEntry{
		statement: stmt,
		fetchedAt: now,
		expiresAt: time.Unix(stmt.ExpiresAt, 0),
	}
}

func (r *Resolver) fetchSubordinateStatement(ctx context.Context, w *walk, superior *EntityStatement, subordinateID string) (*EntityStatement, error) {
	if superior.Metadata == nil || superior.Metadata.FederationEntity == nil {
		return nil, fmt.Errorf("superior %s has no federation entity metadata", superior.Subject)
	}
	fetchEndpoint := superior.Metadata.FederationEntity.FederationFetchEndpoint
	if fetchEndpoint == "" {
		return nil, fmt.Errorf("superior %s has no fetch endpoint", superior.Subject)
	}
	u, err := url.Parse(fetchEndpoint)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("sub", subordinateID)
	u.RawQuery = q.Encode()

	stmt, err := r.fetchAndParseStatement(ctx, w, u.String())
	if err != nil {
		return nil, err
	}
	if stmt.Issuer != superior.Subject || stmt.Subject != subordinateID {
		return nil, fmt.Errorf("subordinate statement from %s is about %q by %q", superior.Subject, stmt.Subject, stmt.Issuer)
	}
	return stmt, nil
}

const entityStatementType = "application/entity-statement+jwt"

func (r *Resolver) fetchAndParseStatement(ctx context.Context, w *walk, rawURL string) (*EntityStatement, error) {
	body, err := r.fetch(ctx, w, rawURL, entityStatementType)
	if err != nil {
		return nil, err
	}
	stmt, err := parseStatement(string(body))
	if err != nil {
		return nil, fmt.Errorf("statement from %s: %w", rawURL, err)
	}
	if stmt.IsExpired() {
		return nil, fmt.Errorf("statement from %s is expired", rawURL)
	}
	return stmt, nil
}

// fetch performs one GET, bounded in size and counted against the walk's
// budget.
func (r *Resolver) fetch(ctx context.Context, w *walk, rawURL string, accept string) ([]byte, error) {
	if err := r.checkURL(rawURL); err != nil {
		return nil, err
	}
	if err := w.spend(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)

	resp, err := r.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}

	limit := r.maxStatementSize()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("document from %s exceeds %d bytes", rawURL, limit)
	}
	return body, nil
}

// parseStatement extracts claims from a JWT without verifying the signature.
// Signature verification is done separately once we have the appropriate keys.
func parseStatement(tokenStr string) (*EntityStatement, error) {
	token, _, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("parsing JWT: %w", err)
	}
	// The typ header should be entity-statement+jwt (OpenID Federation 1.0
	// §3), but older implementations omit it or leave their JWT library's
	// default "JWT" in. We tolerate those, and refuse anything else.
	switch typ, _ := token.Header["typ"].(string); typ {
	case "", "JWT", "entity-statement+jwt":
	default:
		return nil, fmt.Errorf("JWT typ %q is not an entity statement", typ)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("unexpected claims type")
	}
	data, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	var stmt EntityStatement
	if err := json.Unmarshal(data, &stmt); err != nil {
		return nil, err
	}
	// Store the raw token for signature verification
	stmt.rawToken = tokenStr
	return &stmt, nil
}

// verifyStatement checks that the statement JWT was signed by one of
// the provided keys.
func verifyStatement(stmt *EntityStatement, keys []crypto.PublicKey) error {
	if stmt.rawToken == "" {
		return errors.New("no raw token to verify")
	}
	_, err := verifyJWT(stmt.rawToken, keys)
	return err
}
