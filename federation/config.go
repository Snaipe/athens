// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package federation

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"snai.pe/athens"
)

// DefaultConfigTTL is the entity configuration lifetime when
// Entity.ConfigTTL is zero.
const DefaultConfigTTL = 24 * time.Hour

// Entity represents this Athens instance as a federation entity.
// It serves the entity configuration at /.well-known/openid-federation
// and provides the resolver for validating foreign tokens.
type Entity struct {
	// EntityID is this entity's identifier (the issuer URL).
	EntityID string

	// Key is the federation signing key (used to sign entity configs).
	// It is not the key that signs tokens; that one is published in
	// Metadata.
	Key crypto.Signer

	// AuthorityHints are the entity IDs of our immediate superiors.
	AuthorityHints []string

	// Metadata is protocol-role metadata to include in the entity config.
	Metadata *EntityMetadata

	// Resolver resolves trust chains to validate foreign entities.
	Resolver *Resolver

	// ConfigTTL is how long the entity config is valid. Defaults to
	// DefaultConfigTTL.
	ConfigTTL time.Duration
}

// ServeEntityConfig handles GET /.well-known/openid-federation.
func (e *Entity) ServeEntityConfig(resp http.ResponseWriter, req *http.Request) {
	signed, err := e.entityConfig()
	if err != nil {
		http.Error(resp, "internal error", http.StatusInternalServerError)
		return
	}
	resp.Header().Set("Content-Type", "application/entity-statement+jwt")
	if _, err := resp.Write([]byte(signed)); err != nil {
		// The client went away while we were writing. There's nothing left
		// to tell it.
		return
	}
}

func (e *Entity) entityConfig() (string, error) {
	ttl := e.ConfigTTL
	if ttl == 0 {
		ttl = DefaultConfigTTL
	}
	if e.Key == nil {
		return "", errors.New("federation: Entity.Key is required")
	}

	kid, err := keyID(e.Key.Public())
	if err != nil {
		return "", err
	}
	jwk, err := athens.MarshalJWK(athens.PublicKey{KID: kid, Key: e.Key.Public()})
	if err != nil {
		return "", err
	}

	now := time.Now()
	claims := jwt.MapClaims{
		"iss":  e.EntityID,
		"sub":  e.EntityID,
		"iat":  now.Unix(),
		"exp":  now.Add(ttl).Unix(),
		"jwks": athens.JWKSet{Keys: []athens.JWK{jwk}},
	}
	if len(e.AuthorityHints) > 0 {
		claims["authority_hints"] = e.AuthorityHints
	}
	if e.Metadata != nil {
		claims["metadata"] = e.Metadata
	}

	method, err := signingMethod(e.Key.Public())
	if err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = kid
	token.Header["typ"] = "entity-statement+jwt"
	signed, err := token.SignedString(e.Key)
	if err != nil {
		return "", fmt.Errorf("signing entity configuration: %w", err)
	}
	return signed, nil
}

// keyID derives a stable identifier from the public key's DER encoding.
func keyID(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("encoding public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:16]), nil
}

// ValidateEntityToken validates a token from a foreign entity by
// resolving their trust chain and verifying the token signature with the
// keys published in their openid_provider metadata.
//
// Note that we check the issuer and the expiry, but not the audience. This
// is because which audiences are acceptable is a policy decision, and the
// Policy gets the claims to make it.
func (e *Entity) ValidateEntityToken(ctx context.Context, issuerID string, token string) (map[string]any, error) {
	if e.Resolver == nil {
		return nil, errors.New("no resolver configured")
	}
	keys, err := e.Resolver.ResolveKeys(ctx, issuerID)
	if err != nil {
		return nil, fmt.Errorf("resolving trust chain for %s: %w", issuerID, err)
	}
	return verifyJWT(token, keys, jwt.WithIssuer(issuerID))
}
