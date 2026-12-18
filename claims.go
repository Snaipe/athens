// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens

import "strings"

// scopeClaims maps the standard OpenID Connect scopes to the claims they
// release (OpenID Connect Core 1.0 §5.4).
var scopeClaims = map[string][]string{
	"profile": {"name", "family_name", "given_name", "middle_name", "nickname", "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at"},
	"email":   {"email", "email_verified"},
	"phone":   {"phone_number", "phone_number_verified"},
	"address": {"address"},
}

// filterClaims keeps the claims that the scope releases. This is also
// what keeps an upstream provider's iss, sub, aud and exp out of our own
// tokens, since only the names in scopeClaims pass.
func filterClaims(claims map[string]any, scopes []string) map[string]any {
	result := map[string]any{}
	for _, scope := range scopes {
		for _, key := range scopeClaims[scope] {
			if v, ok := claims[key]; ok {
				result[key] = v
			}
		}
	}
	return result
}

// reservedClaims are set by us or by the minter, and never taken from a
// client's request.
var reservedClaims = map[string]bool{
	"jti": true, "sub": true, "aud": true, "iss": true, "exp": true, "iat": true,
	"nbf": true, "scope": true, "nonce": true, "client_id": true, ClaimTokenUse: true,
}

// tokenInfo is what we read back out of a validated token.
type tokenInfo struct {
	TokenID  string
	Subject  string
	Audience string
	ClientID string
	Scope    []string
	Use      string
}

func extractTokenInfo(claims map[string]any) tokenInfo {
	t := tokenInfo{}
	t.TokenID, _ = claims["jti"].(string)
	t.Subject, _ = claims["sub"].(string)
	t.Use, _ = claims[ClaimTokenUse].(string)
	t.ClientID, _ = claims["client_id"].(string)
	t.Scope = extractScope(claims["scope"])
	switch aud := claims["aud"].(type) {
	case string:
		t.Audience = aud
	case []any:
		// Foreign tokens often carry aud as an array. We only handle the
		// single-element case, which is the common one and the only one
		// with a single answer.
		if len(aud) == 1 {
			t.Audience, _ = aud[0].(string)
		}
	case []string:
		if len(aud) == 1 {
			t.Audience = aud[0]
		}
	}
	return t
}

// splitScope parses a scope parameter. Unlike strings.Split, an empty
// parameter yields nil rather than [""].
func splitScope(s string) []string {
	return strings.Fields(s)
}

func joinScope(v any) string {
	return strings.Join(extractScope(v), " ")
}

// extractScope reads a scope claim in any of the shapes a minter may
// round-trip it in (a string slice, a JSON array, or a space-separated
// string).
func extractScope(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		result := make([]string, 0, len(s))
		for _, v := range s {
			if str, ok := v.(string); ok {
				result = append(result, str)
			}
		}
		return result
	case string:
		return splitScope(s)
	default:
		return nil
	}
}

func subsetOf(requested, granted []string) (string, bool) {
	for _, s := range requested {
		if !containsScope(granted, s) {
			return s, false
		}
	}
	return "", true
}

func containsScope(scopes []string, target string) bool {
	for _, s := range scopes {
		if s == target {
			return true
		}
	}
	return false
}
