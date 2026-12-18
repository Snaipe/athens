// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

// Command sso runs three servers in one process: an Athens SSO, a second
// Athens instance that trusts it through federation and offers token
// exchange, and a small test client with login buttons. It needs no
// configuration.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"

	"snai.pe/athens"
	"snai.pe/athens/ext/connector/github"
	"snai.pe/athens/ext/connector/oidc"
	"snai.pe/athens/federation"
	jwtminter "snai.pe/athens/jwt"
	"snai.pe/athens/opaque"
)

// The three servers, each named once.
const (
	ssoAddr     = ":8080"
	ssoURL      = "http://localhost:8080"
	clientAddr  = ":8081"
	clientURL   = "http://localhost:8081"
	serviceAddr = ":8082"
	serviceURL  = "http://localhost:8082"
)

func main() {
	ctx := context.Background()

	var connectors []athens.ConnectorConfig

	// Google Cloud SDK's public OAuth client ID. This is embedded in the
	// open-source gcloud CLI and works with localhost redirect URIs.
	// Replace with your own credentials for production use:
	//   https://console.cloud.google.com/apis/credentials
	googleClientID := os.Getenv("GOOGLE_CLIENT_ID")
	if googleClientID == "" {
		googleClientID = "32555940559.apps.googleusercontent.com"
	}
	googleClientSecret := os.Getenv("GOOGLE_CLIENT_SECRET")
	if googleClientSecret == "" {
		googleClientSecret = "ZmssLNjJy2998hD4CTg2ejr2"
	}
	{
		c, err := oidc.New(ctx, oidc.Config{
			Issuer:       "https://accounts.google.com",
			ClientID:     googleClientID,
			ClientSecret: googleClientSecret,
		})
		if err != nil {
			log.Printf("google connector disabled: %v", err)
		} else {
			connectors = append(connectors, athens.ConnectorConfig{ID: "google", Name: "Google", Connector: c})
		}
	}

	if id := os.Getenv("MICROSOFT_CLIENT_ID"); id != "" {
		tenant := os.Getenv("MICROSOFT_TENANT_ID")
		if tenant == "" {
			tenant = "common"
		}
		c, err := oidc.New(ctx, oidc.Config{
			Issuer:       "https://login.microsoftonline.com/" + tenant + "/v2.0",
			ClientID:     id,
			ClientSecret: os.Getenv("MICROSOFT_CLIENT_SECRET"),
		})
		if err != nil {
			log.Fatal(err)
		}
		connectors = append(connectors, athens.ConnectorConfig{ID: "microsoft", Name: "Microsoft", Connector: c})
	}

	if id := os.Getenv("GITHUB_CLIENT_ID"); id != "" {
		connectors = append(connectors, athens.ConnectorConfig{
			ID:        "github",
			Name:      "GitHub",
			Connector: github.New(github.Config{ClientID: id, ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET")}),
		})
	}

	connectors = append(connectors, athens.ConnectorConfig{ID: "test", Name: "Test", Connector: &TestConnector{}})

	if len(connectors) == 1 {
		log.Println("no external connectors configured; using test connector only")
		log.Println("set GOOGLE_CLIENT_ID, MICROSOFT_CLIENT_ID, or GITHUB_CLIENT_ID for real providers")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	// The federation key only signs entity statements. Tokens are signed
	// with the protocol key above, and the entity configuration publishes
	// that one in its openid_provider metadata.
	_, fedKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	issuer := os.Getenv("ISSUER")
	if issuer == "" {
		issuer = ssoURL
	}
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ssoAddr
	}

	store := NewMemoryStore()
	jwt := jwtminter.New(jwtminter.Config{Issuer: issuer})

	srv := &athens.Server{
		Connectors: connectors,
		Clients: &StaticClients{
			Clients: map[string]*athens.Client{
				"example": {
					ID:           "example",
					Secret:       "example-secret",
					RedirectURIs: []string{clientURL + "/callback"},
					GrantTypes:   []string{athens.GrantAuthorizationCode, athens.GrantRefreshToken, athens.GrantDeviceCode},
					Scope:        []string{"openid", "profile", "email", "offline_access"},
				},
			},
		},
		AccessTokens:          jwt,
		IDTokens:              jwt,
		RefreshTokens:         opaque.New(opaque.Config{Store: store}),
		Keys:                  &SingleKey{key: key, kid: "default"},
		Store:                 store,
		DeviceVerificationURI: clientURL + "/verify",
		OpenIDConfig: athens.OpenIDConfiguration{
			Issuer:                            issuer,
			AuthorizationEndpoint:             issuer + "/authorize",
			TokenEndpoint:                     issuer + "/oauth/token",
			JWKSURI:                           issuer + "/oauth/jwks",
			UserInfoEndpoint:                  issuer + "/userinfo",
			ResponseTypesSupported:            []string{"code"},
			SubjectTypesSupported:             []string{"public"},
			IDTokenSigningAlgValuesSupported:  []string{"ES256"},
			ScopesSupported:                   []string{"openid", "profile", "email", "offline_access"},
			TokenEndpointAuthMethodsSupported: []string{"client_secret_post", "client_secret_basic"},
		},
	}

	connectorNames := make([]string, 0, len(connectors))
	for _, c := range connectors {
		connectorNames = append(connectorNames, c.ID)
	}

	// The SSO is a federation entity. Its configuration carries the
	// protocol key that the service verifies exchanged tokens with.
	protocolJWK, err := athens.MarshalJWK(athens.PublicKey{KID: "default", Algorithm: "ES256", Key: key.Public()})
	if err != nil {
		log.Fatal(err)
	}
	opMetadata, err := json.Marshal(map[string]any{
		"issuer": issuer,
		"jwks":   athens.JWKSet{Keys: []athens.JWK{protocolJWK}},
	})
	if err != nil {
		log.Fatal(err)
	}
	ssoEntity := &federation.Entity{
		EntityID: issuer,
		Key:      fedKey,
		Metadata: &federation.EntityMetadata{OpenIDProvider: opMetadata},
	}

	// Start a second Athens instance ("service") that trusts the SSO
	// via federation and accepts token exchange, and the test client that
	// drives both.
	go startService(serviceAddr, serviceURL, issuer, fedKey.Public())
	go startTestClient(clientAddr, issuer, connectorNames, store)

	mux := http.NewServeMux()
	mux.Handle("/", srv.Handler())
	mux.HandleFunc("GET /.well-known/openid-federation", ssoEntity.ServeEntityConfig)

	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("SSO server on %s", addr)
	log.Printf("open %s in your browser", clientURL)
	httpServer := &http.Server{Handler: mux, ReadHeaderTimeout: athens.DefaultReadHeaderTimeout}
	log.Fatal(httpServer.Serve(l))
}

// SingleKey is a KeyManager with one key generated at startup. Use
// athens.RotatingKeyManager with a persistent KeyStore for anything real.
type SingleKey struct {
	key *ecdsa.PrivateKey
	kid string
}

func (k *SingleKey) CurrentKey(_ context.Context) (string, crypto.Signer, error) {
	return k.kid, k.key, nil
}

func (k *SingleKey) PublicKeys(_ context.Context) ([]athens.PublicKey, error) {
	return []athens.PublicKey{{
		KID:       k.kid,
		Algorithm: "ES256",
		Key:       k.key.Public(),
	}}, nil
}
