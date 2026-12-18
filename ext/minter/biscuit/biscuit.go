// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

// Package biscuit mints and validates Biscuit tokens
// (https://www.biscuitsec.org/), i.e. capability tokens that holders can
// attenuate offline. It uses only basic types in its API and does not
// import Athens.
package biscuit

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/biscuit-auth/biscuit-go/v2"
	"github.com/biscuit-auth/biscuit-go/v2/parser"
)

// notABiscuit is the error we return for tokens that aren't biscuits at
// all. Athens recognises the TokenUnknown method, and moves on to the
// next validator.
type notABiscuit struct{ err error }

func (e notABiscuit) Error() string      { return "not a biscuit: " + e.err.Error() }
func (e notABiscuit) Unwrap() error      { return e.err }
func (e notABiscuit) TokenUnknown() bool { return true }

// DefaultTTL is the token lifetime when Config.TTL is zero.
const DefaultTTL = time.Hour

// NoExpiry, as Config.TTL, mints tokens with no time check at all. They
// only stop being valid when one of their other checks fails. The value
// is the same as athens.NoExpiry, which is what Mint then returns.
const NoExpiry = time.Duration(1<<63 - 1)

// TokenTypeURI is what we report as issued_token_type. There is no
// IANA-registered token type for biscuits, so this URN is our own.
const TokenTypeURI = "urn:snai.pe:athens:token-type:biscuit"

// Fact maps a claim key to a biscuit fact predicate. When the claim is
// present, the fact is added to the authority block.
type Fact struct {
	// Predicate is the fact name, e.g. "build_id" generates build_id({value}).
	Predicate string

	// ClaimKey is the key in the claims map.
	ClaimKey string
}

// Check is a biscuit check template added to the authority block.
// Placeholders like {claim_key} are substituted from the claims map.
type Check struct {
	// Template is the check source, e.g. "check if build_active({build_id})".
	Template string
}

// Config configures a Minter.
type Config struct {
	// TTL is the token lifetime. Defaults to DefaultTTL; NoExpiry mints
	// tokens with no time check at all.
	TTL time.Duration

	// Facts are additional claims to embed as facts.
	Facts []Fact

	// Checks are additional checks to embed in the authority block.
	Checks []Check

	// AmbientFacts is called every time we validate a token. The facts it
	// returns are added to the authorizer before the token's checks run.
	//
	// This is because some checks depend on the world rather than on the
	// token itself (e.g. `check if build_active({build_id})`). The
	// resource server knows these facts when it authorizes the token, but
	// we don't when we validate it for introspection, refresh or exchange,
	// so without this hook such checks always fail.
	AmbientFacts func(ctx context.Context) ([]biscuit.Fact, error)
}

// Minter mints and validates biscuit tokens. Keys must be Ed25519.
type Minter struct {
	cfg Config
}

// New returns a Minter for cfg. It panics if the TTL ends up negative or
// zero, which is a programming error that shows at startup.
func New(cfg Config) *Minter {
	if cfg.TTL == 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.TTL <= 0 {
		panic("biscuit: Config.TTL must be positive")
	}
	return &Minter{cfg: cfg}
}

// TokenTypeURI reports TokenTypeURI.
func (m *Minter) TokenTypeURI() string { return TokenTypeURI }

// The standard claims, and the facts that carry them.
var standardFacts = []Fact{
	{Predicate: "user", ClaimKey: "sub"},
	{Predicate: "audience", ClaimKey: "aud"},
	{Predicate: "token_id", ClaimKey: "jti"},
	{Predicate: "nonce", ClaimKey: "nonce"},
	{Predicate: "token_use", ClaimKey: "token_use"},
}

// Mint builds an authority block from the claims and signs it with key.
// The key must be an ed25519.PrivateKey.
func (m *Minter) Mint(_ context.Context, _ string, key crypto.Signer, _ string, claims map[string]any) (string, time.Duration, error) {
	privKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return "", 0, fmt.Errorf("biscuit requires ed25519 key, got %T", key)
	}

	var lines []string
	params := map[string]biscuit.Term{}

	// Standard claims -> facts
	for _, f := range standardFacts {
		if s, ok := claims[f.ClaimKey].(string); ok && s != "" {
			params[f.ClaimKey] = biscuit.String(s)
			lines = append(lines, fmt.Sprintf(`%s({%s})`, f.Predicate, f.ClaimKey))
		}
	}
	for i, s := range extractScopes(claims["scope"]) {
		k := fmt.Sprintf("scope%d", i)
		params[k] = biscuit.String(s)
		lines = append(lines, fmt.Sprintf(`scope({%s})`, k))
	}

	// User-configured facts from claims
	for _, f := range m.cfg.Facts {
		val, ok := claims[f.ClaimKey]
		if !ok {
			continue
		}
		paramKey := "fact_" + f.ClaimKey
		params[paramKey] = claimToTerm(val)
		lines = append(lines, fmt.Sprintf(`%s({%s})`, f.Predicate, paramKey))
	}

	// Expiry check (only if the token expires by time at all)
	if m.cfg.TTL != NoExpiry {
		params["expiry"] = biscuit.Date(time.Now().Add(m.cfg.TTL))
		lines = append(lines, `check if time($t), $t < {expiry}`)
	}

	// User-configured checks with claim substitution
	for _, c := range m.cfg.Checks {
		tmpl := c.Template
		for k, v := range claims {
			if s, ok := v.(string); ok {
				paramKey := "check_" + k
				params[paramKey] = biscuit.String(s)
				tmpl = strings.ReplaceAll(tmpl, "{"+k+"}", "{"+paramKey+"}")
			}
		}
		lines = append(lines, tmpl)
	}

	blockStr := strings.Join(lines, ";\n") + ";"
	block, err := parser.FromStringBlockWithParams(blockStr, params)
	if err != nil {
		return "", 0, fmt.Errorf("parsing authority block: %w", err)
	}

	builder := biscuit.NewBuilder(privKey)
	builder.AddBlock(block)
	b, err := builder.Build()
	if err != nil {
		return "", 0, fmt.Errorf("building biscuit: %w", err)
	}
	raw, err := b.Serialize()
	if err != nil {
		return "", 0, fmt.Errorf("serializing biscuit: %w", err)
	}
	return base64.URLEncoding.EncodeToString(raw), m.cfg.TTL, nil
}

// Validate verifies the token against each Ed25519 key in keys and runs
// its checks against the current time. The claims are read back from the
// facts.
func (m *Minter) Validate(ctx context.Context, keys map[string]crypto.PublicKey, tokenStr string) (map[string]any, error) {
	// If this isn't a biscuit at all, it's another minter's token rather
	// than a bad one of ours.
	raw, err := base64.URLEncoding.DecodeString(tokenStr)
	if err != nil {
		return nil, notABiscuit{fmt.Errorf("decoding token: %w", err)}
	}
	b, err := biscuit.Unmarshal(raw)
	if err != nil {
		return nil, notABiscuit{fmt.Errorf("unmarshaling biscuit: %w", err)}
	}

	var errs []error
	for kid, key := range keys {
		pubKey, ok := key.(ed25519.PublicKey)
		if !ok {
			errs = append(errs, fmt.Errorf("key %s: biscuit requires ed25519 key, got %T", kid, key))
			continue
		}
		claims, err := m.authorize(ctx, b, pubKey)
		if err == nil {
			return claims, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return nil, errors.New("no public keys")
	}
	return nil, errors.Join(errs...)
}

func (m *Minter) authorize(ctx context.Context, b *biscuit.Biscuit, pubKey ed25519.PublicKey) (map[string]any, error) {
	authorizer, err := b.Authorizer(pubKey)
	if err != nil {
		return nil, fmt.Errorf("verifying biscuit: %w", err)
	}

	if m.cfg.AmbientFacts != nil {
		facts, err := m.cfg.AmbientFacts(ctx)
		if err != nil {
			return nil, fmt.Errorf("gathering ambient facts: %w", err)
		}
		for _, f := range facts {
			authorizer.AddFact(f)
		}
	}

	now, err := parser.FromStringFactWithParams(
		`time({now})`,
		map[string]biscuit.Term{"now": biscuit.Date(time.Now())},
	)
	if err != nil {
		return nil, fmt.Errorf("building time fact: %w", err)
	}
	authorizer.AddFact(now)

	policy, err := parser.FromStringPolicy(`allow if true`)
	if err != nil {
		return nil, fmt.Errorf("building policy: %w", err)
	}
	authorizer.AddPolicy(policy)

	if err := authorizer.Authorize(); err != nil {
		return nil, fmt.Errorf("authorization failed: %w", err)
	}

	claims := map[string]any{}

	// If a fact can't be queried, we treat it as absent and the claim is
	// simply missing. The token already authorized at this point, and a
	// missing claim fails closed at the consumer (Athens requires
	// token_use).
	queryString := func(name, predicate string) {
		rule, err := parser.FromStringRule(fmt.Sprintf(`data($x) <- %s($x)`, predicate))
		if err != nil {
			return
		}
		facts, err := authorizer.Query(rule)
		if err != nil || len(facts) == 0 {
			return
		}
		if s, ok := facts[0].Predicate.IDs[0].(biscuit.String); ok {
			claims[name] = string(s)
		}
	}
	// Extract standard facts
	for _, f := range standardFacts {
		queryString(f.ClaimKey, f.Predicate)
	}
	// Extract user-configured facts
	for _, f := range m.cfg.Facts {
		queryString(f.ClaimKey, f.Predicate)
	}

	// Extract scopes
	rule, err := parser.FromStringRule(`data($x) <- scope($x)`)
	if err == nil {
		facts, err := authorizer.Query(rule)
		if err == nil {
			var scopes []string
			for _, f := range facts {
				if s, ok := f.Predicate.IDs[0].(biscuit.String); ok {
					scopes = append(scopes, string(s))
				}
			}
			if len(scopes) > 0 {
				claims["scope"] = scopes
			}
		}
	}

	return claims, nil
}

// CanExchange refuses attenuated tokens. Only a token exactly as we issued
// it may be exchanged for another.
func (m *Minter) CanExchange(_ context.Context, tokenStr string, requestedScope []string, grantedScope []string) error {
	raw, err := base64.URLEncoding.DecodeString(tokenStr)
	if err != nil {
		return fmt.Errorf("decoding token: %w", err)
	}
	b, err := biscuit.Unmarshal(raw)
	if err != nil {
		return fmt.Errorf("unmarshaling biscuit: %w", err)
	}
	if b.BlockCount() > 0 {
		return errors.New("attenuated tokens cannot be exchanged")
	}
	return nil
}

func claimToTerm(v any) biscuit.Term {
	switch val := v.(type) {
	case string:
		return biscuit.String(val)
	case int:
		return biscuit.Integer(val)
	case int64:
		return biscuit.Integer(val)
	case float64:
		// JSON numbers decode as float64. If the value is integral, it's an
		// integer that went through JSON; anything else must not be
		// truncated.
		if val == math.Trunc(val) && math.Abs(val) < 1<<53 {
			return biscuit.Integer(int64(val))
		}
		return biscuit.String(fmt.Sprint(val))
	case bool:
		return biscuit.Bool(val)
	default:
		return biscuit.String(fmt.Sprint(val))
	}
}

func extractScopes(v any) []string {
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
		return strings.Fields(s)
	default:
		return nil
	}
}
