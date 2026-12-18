// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package federation

import (
	"context"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// Validator implements token validation by resolving the issuer's
// trust chain and verifying the token with the issuer's keys.
// It implements athens.SubjectTokenValidator.
type Validator struct {
	Entity *Entity
}

// ValidateSubjectToken parses the token, extracts the issuer, resolves
// their trust chain, and verifies the signature. Returns the claims map on
// success.
//
// Note that the issuer comes straight out of a token a client sent us, and
// resolving it means fetching URLs. The Resolver decides whether we fetch
// anything at all.
func (v *Validator) ValidateSubjectToken(ctx context.Context, token string) (map[string]any, error) {
	// First, parse without verification to get the issuer
	unverified, _, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("parsing token: %w", err)
	}
	claims, ok := unverified.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("unexpected claims type")
	}
	issuer, _ := claims["iss"].(string)
	if issuer == "" {
		return nil, errors.New("token has no issuer")
	}
	// If the issuer is ourselves, this isn't a federation token at all
	// (Athens' own validator handles those, not us)
	if issuer == v.Entity.EntityID {
		return nil, errors.New("token issued by this entity; use the local validator")
	}
	// Resolve the issuer's trust chain and validate
	return v.Entity.ValidateEntityToken(ctx, issuer, token)
}
