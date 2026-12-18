// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Defaults for the TrustedIssuer fields of the same name.
const (
	DefaultKeyCacheTTL     = time.Hour
	DefaultMaxDocumentSize = 1 << 20 // a JWKS of a few keys is under 4 KiB
	DefaultFetchTimeout    = 10 * time.Second
)

// TrustedIssuer validates tokens from a trusted OIDC issuer by fetching
// their JWKS via standard OIDC discovery. No federation required; just
// standard /.well-known/openid-configuration -> jwks_uri -> keys.
//
// It implements SubjectTokenValidator. Issuer is required; the other
// fields have defaults.
type TrustedIssuer struct {
	// Issuer is the issuer URL. We compare it to the token's iss claim
	// before making any network request.
	Issuer string

	// Client performs the discovery and JWKS requests. If nil, we use a
	// client with DefaultFetchTimeout.
	Client *http.Client

	// CacheTTL is how long a fetched key set is reused. Defaults to
	// DefaultKeyCacheTTL.
	CacheTTL time.Duration

	// MaxDocumentSize bounds the discovery and JWKS documents. Defaults
	// to DefaultMaxDocumentSize.
	MaxDocumentSize int64

	// Audiences, if set, are the aud values a subject token must carry.
	//
	// NOTE: if empty, we accept any audience, which means that every token
	// the issuer ever issued to any of its clients can be exchanged here.
	// That is only right if the issuer exists for this server. Set this,
	// or check GrantRequest.SubjectClaims in a Policy.
	Audiences []string

	mu        sync.Mutex
	keys      []crypto.PublicKey
	fetchedAt time.Time
	refreshed bool // one forced refresh per cache window, on a key the set lacks
}

// NewTrustedIssuer creates a validator that trusts tokens from the given
// OIDC issuer. Keys are fetched lazily and cached.
func NewTrustedIssuer(issuer string) *TrustedIssuer {
	return &TrustedIssuer{Issuer: issuer}
}

// client returns Client, or a default one that only follows redirects to
// https. Note that a Client the caller supplied gets to decide its own
// redirect policy.
func (t *TrustedIssuer) client() *http.Client {
	if t.Client != nil {
		return t.Client
	}
	return &http.Client{
		Timeout: DefaultFetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect to %s: https required", req.URL)
			}
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

func (t *TrustedIssuer) cacheTTL() time.Duration {
	if t.CacheTTL != 0 {
		return t.CacheTTL
	}
	return DefaultKeyCacheTTL
}

func (t *TrustedIssuer) maxDocumentSize() int64 {
	if t.MaxDocumentSize != 0 {
		return t.MaxDocumentSize
	}
	return DefaultMaxDocumentSize
}

// ValidateSubjectToken implements SubjectTokenValidator.
func (t *TrustedIssuer) ValidateSubjectToken(ctx context.Context, token string) (map[string]any, error) {
	// Parse without verification to check that the issuer matches. This
	// way, a token for another issuer costs us no network round trip. We
	// read the claims again after the signature check.
	unverified, _, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("parsing token: %w", err)
	}
	iss, _ := unverified.Claims.(jwt.MapClaims)["iss"].(string)
	if iss != t.Issuer {
		return nil, fmt.Errorf("issuer mismatch: got %q, want %q", iss, t.Issuer)
	}

	keys, err := t.cachedKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching keys for %s: %w", t.Issuer, err)
	}
	opts := []jwt.ParserOption{jwt.WithIssuer(t.Issuer)}
	for _, aud := range t.Audiences {
		opts = append(opts, jwt.WithAudience(aud))
	}
	claims, err := verifyJWT(token, keys, opts...)
	if err == nil {
		return claims, nil
	}

	// Key rotation: force refresh and retry, but only once per cache window
	keys, refreshed, rerr := t.refreshKeys(ctx)
	if rerr != nil {
		return nil, fmt.Errorf("refreshing keys for %s: %w", t.Issuer, rerr)
	}
	if !refreshed {
		return nil, err
	}
	return verifyJWT(token, keys, opts...)
}

func (t *TrustedIssuer) cachedKeys(ctx context.Context) ([]crypto.PublicKey, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.keys != nil && time.Since(t.fetchedAt) < t.cacheTTL() {
		return t.keys, nil
	}
	keys, err := t.fetchKeys(ctx)
	if err != nil {
		return nil, err
	}
	t.keys, t.fetchedAt, t.refreshed = keys, time.Now(), false
	return keys, nil
}

// refreshKeys forces a fetch, unless we already forced one in this cache
// window. This is what keeps a flood of bad tokens from turning into a
// flood of fetches.
func (t *TrustedIssuer) refreshKeys(ctx context.Context) ([]crypto.PublicKey, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.refreshed {
		return t.keys, false, nil
	}
	keys, err := t.fetchKeys(ctx)
	if err != nil {
		return nil, false, err
	}
	t.keys, t.fetchedAt, t.refreshed = keys, time.Now(), true
	return keys, true, nil
}

func (t *TrustedIssuer) fetchKeys(ctx context.Context) ([]crypto.PublicKey, error) {
	disco, err := t.fetch(ctx, t.Issuer+"/.well-known/openid-configuration")
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(disco, &doc); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	if doc.Issuer != t.Issuer {
		// The document must name the issuer it was fetched for (OpenID
		// Connect Discovery §4.3).
		return nil, fmt.Errorf("discovery: document issuer %q is not %q", doc.Issuer, t.Issuer)
	}
	if doc.JWKSURI == "" {
		return nil, errors.New("discovery: no jwks_uri")
	}
	body, err := t.fetch(ctx, doc.JWKSURI)
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	return ParseJWKS(body)
}

func (t *TrustedIssuer) fetch(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := t.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %d", url, resp.StatusCode)
	}
	limit := t.maxDocumentSize()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%s: document exceeds %d bytes", url, limit)
	}
	return body, nil
}

var errNoKeys = errors.New("no public keys")

// verifyJWT verifies the token against each key in turn. We pin the
// signing method to the key's type, so that a token can't choose its own
// algorithm.
func verifyJWT(token string, keys []crypto.PublicKey, opts ...jwt.ParserOption) (map[string]any, error) {
	if len(keys) == 0 {
		return nil, errNoKeys
	}
	var errs []error
	for _, key := range keys {
		method, err := signingMethodFor(key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		keyOpts := append([]jwt.ParserOption{jwt.WithValidMethods([]string{method}), jwt.WithExpirationRequired()}, opts...)
		parsed, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return key, nil }, keyOpts...)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		claims, ok := parsed.Claims.(jwt.MapClaims)
		if !ok {
			errs = append(errs, errors.New("unexpected claims type"))
			continue
		}
		return map[string]any(claims), nil
	}
	return nil, fmt.Errorf("no key verified the token: %w", errors.Join(errs...))
}
