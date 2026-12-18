// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

// Package opaque mints random tokens whose claims live in the
// application's store. This is the usual choice for refresh tokens, since
// those must be revocable at the source.
package opaque

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"
)

// DefaultTTL is the token lifetime when Config.TTL is zero.
const DefaultTTL = time.Hour

// TokenTypeURI is the RFC 8693 token type of the tokens this minter
// issues: an opaque access token.
const TokenTypeURI = "urn:ietf:params:oauth:token-type:access_token"

// Store persists opaque token claims. The consumer implements this
// on the same backing store used for the rest of their application.
type Store interface {
	// SaveToken records the claims under token until expiresAt.
	SaveToken(ctx context.Context, token string, claims map[string]any, expiresAt time.Time) error
	// GetToken returns the claims recorded for token. If there is no such
	// token, or if it has expired, the error must be one that
	// athens.IsUnknownToken recognises (athens.UnknownToken builds one).
	//
	// Note that enforcing the expiry is the store's job. Stores with a
	// native notion of expiry (e.g. a Redis TTL) get this for free; the
	// others check the time they were given in SaveToken.
	GetToken(ctx context.Context, token string) (map[string]any, error)
	// DeleteToken removes the record. If there is none, the error must be
	// one that athens.IsUnknownToken recognises.
	DeleteToken(ctx context.Context, token string) error
}

// Config configures a Minter.
type Config struct {
	// Store is required.
	Store Store

	// TTL is the token lifetime. Defaults to DefaultTTL.
	TTL time.Duration
}

// Minter mints, validates and revokes opaque tokens.
type Minter struct {
	store Store
	ttl   time.Duration
}

// New returns a Minter for cfg. It panics if cfg.Store is nil or if the
// TTL ends up negative or zero; these are programming errors, and they
// show at startup.
func New(cfg Config) *Minter {
	if cfg.Store == nil {
		panic("opaque: Config.Store is required")
	}
	if cfg.TTL == 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.TTL <= 0 {
		panic("opaque: Config.TTL must be positive")
	}
	return &Minter{store: cfg.Store, ttl: cfg.TTL}
}

// TokenTypeURI reports TokenTypeURI.
func (m *Minter) TokenTypeURI() string { return TokenTypeURI }

// Mint stores the claims under a fresh random token, with iat and exp
// added.
func (m *Minter) Mint(ctx context.Context, _ string, _ crypto.Signer, _ string, claims map[string]any) (string, time.Duration, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", 0, fmt.Errorf("generating token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(b)

	// Record when the token was issued and when it expires along with the
	// claims, so that introspection can report them like it does for JWTs.
	now := time.Now()
	stored := make(map[string]any, len(claims)+2)
	for k, v := range claims {
		stored[k] = v
	}
	stored["iat"] = now.Unix()
	stored["exp"] = now.Add(m.ttl).Unix()
	if err := m.store.SaveToken(ctx, token, stored, now.Add(m.ttl)); err != nil {
		return "", 0, fmt.Errorf("saving token: %w", err)
	}
	return token, m.ttl, nil
}

// Validate looks the token up in the store.
func (m *Minter) Validate(ctx context.Context, _ map[string]crypto.PublicKey, token string) (map[string]any, error) {
	claims, err := m.store.GetToken(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("looking up token: %w", err)
	}
	return claims, nil
}

// Revoke deletes the token's record. It implements athens.TokenRevoker.
func (m *Minter) Revoke(ctx context.Context, token string) error {
	return m.store.DeleteToken(ctx, token)
}
