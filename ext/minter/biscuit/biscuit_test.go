// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package biscuit

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"reflect"
	"testing"

	"github.com/biscuit-auth/biscuit-go/v2"
	"github.com/biscuit-auth/biscuit-go/v2/parser"
)

func TestMintValidateRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := New(Config{Facts: []Fact{{Predicate: "build_id", ClaimKey: "build_id"}}})

	claims := map[string]any{
		"sub":       "user-1",
		"aud":       "client-1",
		"jti":       "tok-1",
		"scope":     []string{"openid", "email"},
		"token_use": "access",
		"build_id":  "b-42",
	}
	token, ttl, err := m.Mint(context.Background(), "k1", priv, "", claims)
	if err != nil {
		t.Fatal(err)
	}
	if ttl != DefaultTTL {
		t.Errorf("ttl = %v, want %v", ttl, DefaultTTL)
	}

	got, err := m.Validate(context.Background(), map[string]crypto.PublicKey{"k1": pub}, token)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"sub", "aud", "jti", "token_use", "build_id"} {
		if got[k] != claims[k] {
			t.Errorf("claim %s = %v, want %v", k, got[k], claims[k])
		}
	}
	if !reflect.DeepEqual(got["scope"], []string{"openid", "email"}) {
		t.Errorf("scope = %v", got["scope"])
	}

	if err := m.CanExchange(context.Background(), token, nil, nil); err != nil {
		t.Errorf("unattenuated token refused for exchange: %v", err)
	}
}

func TestAttenuatedTokenCannotBeExchanged(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	m := New(Config{})
	token, _, err := m.Mint(context.Background(), "k1", priv, "", map[string]any{"sub": "u", "token_use": "access"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.URLEncoding.DecodeString(token)
	b, err := biscuit.Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	block, err := parser.FromStringBlock(`check if true;`)
	if err != nil {
		t.Fatal(err)
	}
	builder := b.CreateBlock()
	if err := builder.AddBlock(block); err != nil {
		t.Fatal(err)
	}
	attenuated, err := b.Append(rand.Reader, builder.Build())
	if err != nil {
		t.Fatal(err)
	}
	out, err := attenuated.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.CanExchange(context.Background(), base64.URLEncoding.EncodeToString(out), nil, nil); err == nil {
		t.Error("attenuated token accepted for exchange")
	}
}

func TestValidateRefusesNonEd25519Key(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	m := New(Config{})
	token, _, err := m.Mint(context.Background(), "k1", priv, "", map[string]any{"sub": "u", "token_use": "access"})
	if err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := m.Validate(context.Background(), map[string]crypto.PublicKey{"ec": ec.Public()}, token); err == nil {
		t.Error("validation with an ECDSA key succeeded")
	}
	if _, err := m.Validate(context.Background(), nil, token); err == nil {
		t.Error("validation with no keys succeeded")
	}
	if _, _, err := m.Mint(context.Background(), "k1", ec, "", nil); err == nil {
		t.Error("minting with an ECDSA key succeeded")
	}
}

// Tokens tied to a resource rather than to the clock have no time check,
// and we can only validate them if the application tells us about the
// resource.
func TestResourceBoundToken(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	alive := true
	m := New(Config{
		TTL:    NoExpiry,
		Facts:  []Fact{{Predicate: "build_id", ClaimKey: "build_id"}},
		Checks: []Check{{Template: "check if build_active({build_id})"}},
		AmbientFacts: func(context.Context) ([]biscuit.Fact, error) {
			if !alive {
				return nil, nil
			}
			f, err := parser.FromStringFact(`build_active("b-42")`)
			if err != nil {
				return nil, err
			}
			return []biscuit.Fact{f}, nil
		},
	})
	token, ttl, err := m.Mint(context.Background(), "k1", priv, "", map[string]any{"sub": "u", "token_use": "access", "build_id": "b-42"})
	if err != nil {
		t.Fatal(err)
	}
	if ttl != NoExpiry {
		t.Errorf("ttl = %v, want NoExpiry", ttl)
	}

	keys := map[string]crypto.PublicKey{"k1": pub}
	if _, err := m.Validate(context.Background(), keys, token); err != nil {
		t.Fatalf("live resource: %v", err)
	}
	alive = false
	if _, err := m.Validate(context.Background(), keys, token); err == nil {
		t.Fatal("token accepted after its resource went away")
	}

	// Without the hook, we know nothing about the world, so the check
	// can't pass.
	bare := New(Config{TTL: NoExpiry, Checks: []Check{{Template: "check if build_active({build_id})"}}})
	if _, err := bare.Validate(context.Background(), keys, token); err == nil {
		t.Fatal("resource check passed with no ambient facts")
	}
}
