// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"log"
	"net"
	"net/http"

	"snai.pe/athens"
	"snai.pe/athens/federation"
	jwtminter "snai.pe/athens/jwt"
)

// startService runs a second Athens instance that trusts the SSO server
// via federation. It accepts token exchange requests: present a token
// from the SSO, get back a service-specific token.
func startService(addr, serviceIssuer string, ssoIssuer string, ssoFederationKey crypto.PublicKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	jwt := jwtminter.New(jwtminter.Config{Issuer: serviceIssuer})

	// Trust the SSO as a federation trust anchor. We pin its federation
	// key here; the resolver fetches its entity configuration, verifies it
	// with that key, and reads the protocol key that signed the exchanged
	// token out of the openid_provider metadata.
	resolver := federation.NewResolver([]federation.TrustAnchor{{
		EntityID: ssoIssuer,
		Keys:     []crypto.PublicKey{ssoFederationKey},
	}})
	// Entity IDs are plain http:// on localhost. Real deployments only
	// resolve https:// entities.
	resolver.AllowInsecure = true

	fedEntity := &federation.Entity{
		EntityID:       serviceIssuer,
		Key:            key,
		AuthorityHints: []string{ssoIssuer},
		Resolver:       resolver,
	}

	srv := &athens.Server{
		Clients: &StaticClients{
			Clients: map[string]*athens.Client{
				"service-client": {
					ID:         "service-client",
					Secret:     "service-secret",
					GrantTypes: []string{athens.GrantTokenExchange},
					Scope:      []string{"openid", "profile", "email"},
				},
			},
		},
		AccessTokens:      jwt,
		ExchangeValidator: &federation.Validator{Entity: fedEntity},
		Keys:              &SingleKey{key: key, kid: "service-key"},
		Store:             NewMemoryStore(),
		OpenIDConfig: athens.OpenIDConfiguration{
			Issuer:                           serviceIssuer,
			TokenEndpoint:                    serviceIssuer + "/oauth/token",
			JWKSURI:                          serviceIssuer + "/oauth/jwks",
			ResponseTypesSupported:           []string{"code"},
			SubjectTypesSupported:            []string{"public"},
			IDTokenSigningAlgValuesSupported: []string{"ES256"},
		},
	}

	mux := http.NewServeMux()
	mux.Handle("/", srv.Handler())
	mux.HandleFunc("GET /.well-known/openid-federation", fedEntity.ServeEntityConfig)

	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("service on %s (trusts SSO via federation)", addr)
	httpServer := &http.Server{Handler: mux, ReadHeaderTimeout: athens.DefaultReadHeaderTimeout}
	log.Fatal(httpServer.Serve(l))
}
