// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package federation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// signingMethod returns the JWS algorithm for the specified key. We always
// derive it from the key rather than reading it off the token, so that a
// token can't pick its own algorithm.
func signingMethod(key crypto.PublicKey) (jwt.SigningMethod, error) {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return jwt.SigningMethodES256, nil
		case elliptic.P384():
			return jwt.SigningMethodES384, nil
		case elliptic.P521():
			return jwt.SigningMethodES512, nil
		}
		return nil, fmt.Errorf("unsupported EC curve %s", k.Curve.Params().Name)
	case *rsa.PublicKey:
		return jwt.SigningMethodRS256, nil
	case ed25519.PublicKey:
		return jwt.SigningMethodEdDSA, nil
	default:
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
}

// verifyJWT verifies the token against each key in turn and returns its
// claims. Tokens without an expiry are refused.
func verifyJWT(token string, keys []crypto.PublicKey, opts ...jwt.ParserOption) (map[string]any, error) {
	if len(keys) == 0 {
		return nil, errors.New("no keys to verify with")
	}
	var errs []error
	for _, key := range keys {
		method, err := signingMethod(key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		keyOpts := append([]jwt.ParserOption{jwt.WithValidMethods([]string{method.Alg()}), jwt.WithExpirationRequired()}, opts...)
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
