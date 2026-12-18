// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package federation

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"snai.pe/athens"
)

// testEntity is one federation participant served by an httptest server:
// its entity configuration at the well-known path and the subordinate
// statements it issues at /fetch.
type testEntity struct {
	t        *testing.T
	srv      *httptest.Server
	key      ed25519.PrivateKey // federation key: signs statements
	protoKey ed25519.PrivateKey // protocol key: signs tokens
	hints    []string
	redirect string            // when set, the configuration answers 302 here
	subs     map[string]string // subordinate ID -> signed statement
	requests atomic.Int64
	// configKey, when set, signs the configuration instead of key, and
	// configJWKS publishes it: a lying or mismatched configuration.
	configKey ed25519.PrivateKey
	body      string // when set, served verbatim as the configuration
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func jwksOf(t *testing.T, pub crypto.PublicKey) athens.JWKSet {
	t.Helper()
	jwk, err := athens.MarshalJWK(athens.PublicKey{Key: pub})
	if err != nil {
		t.Fatal(err)
	}
	return athens.JWKSet{Keys: []athens.JWK{jwk}}
}

func sign(t *testing.T, key ed25519.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func newTestEntity(t *testing.T) *testEntity {
	t.Helper()
	e := &testEntity{t: t, key: newKey(t), protoKey: newKey(t), subs: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-federation", func(w http.ResponseWriter, r *http.Request) {
		e.requests.Add(1)
		if e.redirect != "" {
			http.Redirect(w, r, e.redirect, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/entity-statement+jwt")
		if e.body != "" {
			_, _ = w.Write([]byte(e.body))
			return
		}
		_, _ = w.Write([]byte(e.config()))
	})
	mux.HandleFunc("GET /fetch", func(w http.ResponseWriter, r *http.Request) {
		e.requests.Add(1)
		stmt, ok := e.subs[r.URL.Query().Get("sub")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(stmt))
	})
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *testEntity) id() string { return e.srv.URL }

func (e *testEntity) config() string {
	signer := e.key
	if e.configKey != nil {
		signer = e.configKey
	}
	now := time.Now()
	claims := jwt.MapClaims{
		"iss":  e.id(),
		"sub":  e.id(),
		"iat":  now.Unix(),
		"exp":  now.Add(time.Hour).Unix(),
		"jwks": jwksOf(e.t, signer.Public()),
		"metadata": EntityMetadata{
			FederationEntity: &FederationEntityMetadata{FederationFetchEndpoint: e.id() + "/fetch"},
			OpenIDProvider:   mustJSON(e.t, map[string]any{"issuer": e.id(), "jwks": jwksOf(e.t, e.protoKey.Public())}),
		},
	}
	if len(e.hints) > 0 {
		claims["authority_hints"] = e.hints
	}
	return sign(e.t, signer, claims)
}

// vouch issues a subordinate statement about sub holding pub.
func (e *testEntity) vouch(sub *testEntity, pub crypto.PublicKey) {
	now := time.Now()
	e.subs[sub.id()] = sign(e.t, e.key, jwt.MapClaims{
		"iss":  e.id(),
		"sub":  sub.id(),
		"iat":  now.Unix(),
		"exp":  now.Add(time.Hour).Unix(),
		"jwks": jwksOf(e.t, pub),
	})
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (e *testEntity) anchor() TrustAnchor {
	return TrustAnchor{EntityID: e.id(), Keys: []crypto.PublicKey{e.key.Public()}}
}

func TestResolveKeys(t *testing.T) {
	anchor := newTestEntity(t)
	leaf := newTestEntity(t)
	leaf.hints = []string{anchor.id()}
	anchor.vouch(leaf, leaf.key.Public())

	r := &Resolver{Anchors: []TrustAnchor{anchor.anchor()}, AllowInsecure: true}
	keys, err := r.ResolveKeys(context.Background(), leaf.id())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || !keys[0].(ed25519.PublicKey).Equal(leaf.protoKey.Public()) {
		t.Fatalf("got keys %v, want the leaf's protocol key from its openid_provider metadata", keys)
	}
	entityKeys, err := r.EntityKeys(context.Background(), leaf.id())
	if err != nil || len(entityKeys) != 1 || !entityKeys[0].(ed25519.PublicKey).Equal(leaf.key.Public()) {
		t.Fatalf("entity keys %v %v, want the federation key the anchor vouched for", entityKeys, err)
	}

	// Configurations are cached: a second resolution fetches only the
	// subordinate statement.
	before := anchor.requests.Load() + leaf.requests.Load()
	if _, err := r.ResolveKeys(context.Background(), leaf.id()); err != nil {
		t.Fatal(err)
	}
	after := anchor.requests.Load() + leaf.requests.Load()
	if after-before != 1 {
		t.Errorf("second resolution made %d requests, want 1", after-before)
	}

	// Tokens signed with the protocol key verify; the federation key is
	// not a token key.
	ent := &Entity{EntityID: "https://self.example", Resolver: r}
	token := sign(t, leaf.protoKey, jwt.MapClaims{"iss": leaf.id(), "sub": "alice", "exp": time.Now().Add(time.Minute).Unix()})
	claims, err := ent.ValidateEntityToken(context.Background(), leaf.id(), token)
	if err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "alice" {
		t.Errorf("sub = %v, want alice", claims["sub"])
	}
	fedSigned := sign(t, leaf.key, jwt.MapClaims{"iss": leaf.id(), "sub": "alice", "exp": time.Now().Add(time.Minute).Unix()})
	if _, err := ent.ValidateEntityToken(context.Background(), leaf.id(), fedSigned); err == nil {
		t.Error("token signed with the federation key was accepted as a protocol token")
	}

	// We verify the anchor's own tokens the same way, by fetching its
	// configuration and checking it against the configured key.
	anchorKeys, err := r.ResolveKeys(context.Background(), anchor.id())
	if err != nil || len(anchorKeys) != 1 || !anchorKeys[0].(ed25519.PublicKey).Equal(anchor.protoKey.Public()) {
		t.Fatalf("anchor protocol keys %v %v", anchorKeys, err)
	}
}

func TestResolveRefusesRedirectsAndCycles(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("internal endpoint %s was fetched", r.URL)
	}))
	t.Cleanup(internal.Close)

	anchor := newTestEntity(t)
	leaf := newTestEntity(t)
	leaf.hints = []string{anchor.id()}
	anchor.vouch(leaf, leaf.key.Public())

	// Redirects have to pass the same rules as the first request.
	r := &Resolver{Anchors: []TrustAnchor{anchor.anchor()}, AllowInsecure: true, Allow: func(u string) bool {
		return strings.HasPrefix(u, anchor.id()) || strings.HasPrefix(u, leaf.id())
	}}
	leaf.redirect = internal.URL + "/admin"
	if _, err := r.ResolveKeys(context.Background(), leaf.id()); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("redirect to an unallowed host: err = %v", err)
	}
	leaf.redirect = ""

	// Two entities hinting at each other end in one error, not a loop.
	a, b := newTestEntity(t), newTestEntity(t)
	a.hints, b.hints = []string{b.id()}, []string{a.id()}
	a.vouch(b, b.key.Public())
	b.vouch(a, a.key.Public())
	r = &Resolver{Anchors: []TrustAnchor{anchor.anchor()}, AllowInsecure: true}
	if _, err := r.ResolveKeys(context.Background(), a.id()); err == nil || !strings.Contains(err.Error(), "loops back") {
		t.Fatalf("cycle: err = %v", err)
	}
}

func TestResolveRejects(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, anchor, leaf *testEntity, r *Resolver)
		want  string
	}{
		{
			name: "anchor configuration not signed by the pinned key",
			setup: func(t *testing.T, anchor, leaf *testEntity, r *Resolver) {
				anchor.configKey = newKey(t)
			},
			want: "not signed by its pinned keys",
		},
		{
			name: "leaf keys differ from those the superior vouches for",
			setup: func(t *testing.T, anchor, leaf *testEntity, r *Resolver) {
				anchor.vouch(leaf, newKey(t).Public())
			},
			want: "not signed by keys vouched for by",
		},
		{
			name: "http entity refused unless AllowInsecure",
			setup: func(t *testing.T, anchor, leaf *testEntity, r *Resolver) {
				r.AllowInsecure = false
			},
			want: "https required",
		},
		{
			name: "Allow hook refuses before any fetch",
			setup: func(t *testing.T, anchor, leaf *testEntity, r *Resolver) {
				r.Allow = func(string) bool { return false }
			},
			want: "not allowed",
		},
		{
			name: "oversized statement",
			setup: func(t *testing.T, anchor, leaf *testEntity, r *Resolver) {
				leaf.body = strings.Repeat("x", int(r.maxStatementSize())+1)
			},
			want: "exceeds",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			anchor := newTestEntity(t)
			leaf := newTestEntity(t)
			leaf.hints = []string{anchor.id()}
			anchor.vouch(leaf, leaf.key.Public())
			r := &Resolver{Anchors: []TrustAnchor{anchor.anchor()}, AllowInsecure: true, MaxStatementSize: 4096}
			tt.setup(t, anchor, leaf, r)

			_, err := r.ResolveKeys(context.Background(), leaf.id())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
			if tt.name == "Allow hook refuses before any fetch" && anchor.requests.Load()+leaf.requests.Load() != 0 {
				t.Errorf("requests were made despite Allow refusing")
			}
			if tt.name == "http entity refused unless AllowInsecure" && anchor.requests.Load()+leaf.requests.Load() != 0 {
				t.Errorf("requests were made to an http entity")
			}
		})
	}
}

func TestServeEntityConfig(t *testing.T) {
	key := newKey(t)
	ent := &Entity{EntityID: "https://self.example", Key: key, AuthorityHints: []string{"https://anchor.example"}}
	rec := httptest.NewRecorder()
	ent.ServeEntityConfig(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openid-federation", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/entity-statement+jwt" {
		t.Fatalf("status %d, content-type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	stmt, err := parseStatement(rec.Body.String())
	if err != nil {
		t.Fatal(err)
	}
	if !stmt.IsConfiguration() || stmt.Issuer != ent.EntityID || len(stmt.AuthorityHints) != 1 {
		t.Errorf("unexpected statement %+v", stmt)
	}
	keys, err := athens.ParseJWKS(stmt.JWKS)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyStatement(stmt, keys); err != nil {
		t.Errorf("served configuration does not verify with its own JWKS: %v", err)
	}
}
