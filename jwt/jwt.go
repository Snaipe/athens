// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

// Package jwt mints and validates JSON Web Tokens (RFC 7519) signed with
// the server's current key. It uses only standard library types in its
// API so that it can serve as a model for minters in other modules.
package jwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"snai.pe/athens"
)

// DefaultTTL is the token lifetime when Config.TTL is zero.
const DefaultTTL = time.Hour

// TokenTypeURI is the RFC 8693 token type of the tokens this minter
// issues.
const TokenTypeURI = "urn:ietf:params:oauth:token-type:jwt"

// Config configures a Minter.
type Config struct {
	// Issuer is written as the iss claim and required of every token
	// validated.
	Issuer string
	// TTL is the token lifetime. Defaults to DefaultTTL.
	TTL time.Duration
}

// Minter mints and validates JWTs.
type Minter struct {
	cfg Config
}

// New returns a Minter for cfg.
func New(cfg Config) *Minter {
	if cfg.TTL == 0 {
		cfg.TTL = DefaultTTL
	}
	return &Minter{cfg: cfg}
}

// TokenTypeURI reports TokenTypeURI.
func (m *Minter) TokenTypeURI() string { return TokenTypeURI }

// Mint signs claims with key, adding iss, iat and exp and the kid header.
// The caller's claims cannot override those three.
func (m *Minter) Mint(_ context.Context, kid string, key crypto.Signer, _ string, claims map[string]any) (string, time.Duration, error) {
	now := time.Now()
	jwtClaims := make(gojwt.MapClaims, len(claims)+3)
	for k, v := range claims {
		jwtClaims[k] = v
	}
	jwtClaims["iss"] = m.cfg.Issuer
	jwtClaims["iat"] = now.Unix()
	jwtClaims["exp"] = now.Add(m.cfg.TTL).Unix()

	method, err := signingMethod(key.Public())
	if err != nil {
		return "", 0, err
	}
	token := gojwt.NewWithClaims(method, jwtClaims)
	if kid != "" {
		token.Header["kid"] = kid
	}
	signed, err := token.SignedString(key)
	if err != nil {
		return "", 0, fmt.Errorf("signing token: %w", err)
	}
	return signed, m.cfg.TTL, nil
}

// Validate verifies the token with the key its kid header names, or with
// each key in turn when it names none, requiring the configured issuer,
// an expiry, and the signing algorithm of the key.
func (m *Minter) Validate(_ context.Context, keys map[string]crypto.PublicKey, token string) (map[string]any, error) {
	unverified, _, err := gojwt.NewParser().ParseUnverified(token, gojwt.MapClaims{})
	if err != nil {
		// Not a JWT at all: another format's token, not a bad one of ours.
		return nil, athens.UnknownToken(err)
	}
	if len(keys) == 0 {
		return nil, errors.New("no public keys")
	}
	candidates := keys
	if kid, ok := unverified.Header["kid"].(string); ok {
		if key, ok := keys[kid]; ok {
			candidates = map[string]crypto.PublicKey{kid: key}
		}
	}
	kids := make([]string, 0, len(candidates))
	for kid := range candidates {
		kids = append(kids, kid)
	}
	slices.Sort(kids) // deterministic attempts and error text
	var errs []error
	for _, kid := range kids {
		key := candidates[kid]
		method, err := signingMethod(key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		parsed, err := gojwt.Parse(token, func(*gojwt.Token) (any, error) { return key, nil },
			gojwt.WithValidMethods([]string{method.Alg()}),
			gojwt.WithIssuer(m.cfg.Issuer),
			gojwt.WithExpirationRequired(),
		)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		claims, ok := parsed.Claims.(gojwt.MapClaims)
		if !ok {
			errs = append(errs, errors.New("unexpected claims type"))
			continue
		}
		return map[string]any(claims), nil
	}
	return nil, errors.Join(errs...)
}

func signingMethod(key crypto.PublicKey) (gojwt.SigningMethod, error) {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return gojwt.SigningMethodES256, nil
		case elliptic.P384():
			return gojwt.SigningMethodES384, nil
		case elliptic.P521():
			return gojwt.SigningMethodES512, nil
		}
		return nil, fmt.Errorf("unsupported EC curve %s", k.Curve.Params().Name)
	case *rsa.PublicKey:
		return gojwt.SigningMethodRS256, nil
	case ed25519.PublicKey:
		return gojwt.SigningMethodEdDSA, nil
	default:
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
}
