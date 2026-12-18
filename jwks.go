// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
)

// JWKSet is a JSON Web Key Set (RFC 7517).
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// JWK is the subset of a JSON Web Key (RFC 7517, RFC 7518) Athens reads
// and writes: RSA, EC and Ed25519 public keys.
type JWK struct {
	KTY string `json:"kty"`
	KID string `json:"kid,omitempty"`
	ALG string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	CRV string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func padLeft(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	padded := make([]byte, size)
	copy(padded[size-len(b):], b)
	return padded
}

// MarshalJWK encodes a public signing key as a JWK.
func MarshalJWK(pub PublicKey) (JWK, error) {
	k := JWK{
		KID: pub.KID,
		ALG: pub.Algorithm,
		Use: "sig",
	}
	switch key := pub.Key.(type) {
	case *rsa.PublicKey:
		k.KTY = "RSA"
		k.N = b64url(key.N.Bytes())
		k.E = b64url(big.NewInt(int64(key.E)).Bytes())
	case *ecdsa.PublicKey:
		k.KTY = "EC"
		byteLen := (key.Curve.Params().BitSize + 7) / 8
		switch key.Curve {
		case elliptic.P256():
			k.CRV = "P-256"
		case elliptic.P384():
			k.CRV = "P-384"
		case elliptic.P521():
			k.CRV = "P-521"
		default:
			return k, errors.New("unsupported EC curve")
		}
		k.X = b64url(padLeft(key.X.Bytes(), byteLen))
		k.Y = b64url(padLeft(key.Y.Bytes(), byteLen))
	case ed25519.PublicKey:
		k.KTY = "OKP"
		k.CRV = "Ed25519"
		k.X = b64url([]byte(key))
	default:
		return k, fmt.Errorf("unsupported key type %T", key)
	}
	return k, nil
}

// ParseJWKS parses a JWK Set and returns the public keys it can use.
// Keys of unsupported types, and keys marked for encryption rather than
// signing, are skipped: a set from another server routinely carries both.
func ParseJWKS(data []byte) ([]crypto.PublicKey, error) {
	var set JWKSet
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("parsing JWKS: %w", err)
	}
	keys := make([]crypto.PublicKey, 0, len(set.Keys))
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := parseJWK(k)
		if err != nil {
			continue
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable keys in JWKS")
	}
	return keys, nil
}

// maxRSAExponentBytes bounds e: real exponents are 3 bytes (65537), and
// an unbounded one would be read through an int64 silently.
const maxRSAExponentBytes = 4

func parseJWK(k JWK) (crypto.PublicKey, error) {
	switch k.KTY {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		if len(eBytes) == 0 || len(eBytes) > maxRSAExponentBytes {
			return nil, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(new(big.Int).SetBytes(eBytes).Int64()),
		}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.CRV {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve: %s", k.CRV)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xBytes), Y: new(big.Int).SetBytes(yBytes)}
		if !curve.IsOnCurve(pub.X, pub.Y) {
			return nil, errors.New("EC point is not on the curve")
		}
		return pub, nil
	case "OKP":
		if k.CRV != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve: %s", k.CRV)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		if len(xBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 key length")
		}
		return ed25519.PublicKey(xBytes), nil
	default:
		return nil, fmt.Errorf("unsupported key type: %s", k.KTY)
	}
}

func (s *Server) getJWKS(resp http.ResponseWriter, req *http.Request) error {
	pubs, err := s.Keys.PublicKeys(req.Context())
	if err != nil {
		return serverError(fmt.Errorf("loading public keys: %w", err))
	}

	set := JWKSet{Keys: make([]JWK, 0, len(pubs))}
	for _, pub := range pubs {
		k, err := MarshalJWK(pub)
		if err != nil {
			return serverError(fmt.Errorf("encoding key %s: %w", pub.KID, err))
		}
		set.Keys = append(set.Keys, k)
	}

	// Clients may cache the set for an hour because a retired key stays
	// published for RetireAfter, far longer than that, after it last signed.
	resp.Header().Set("Cache-Control", "public, max-age=3600")
	return writeJSON(resp, req, http.StatusOK, &set)
}
