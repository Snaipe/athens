// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// Defaults of RotatingKeyConfig.
const (
	DefaultRotateEvery = 24 * time.Hour
	DefaultRetireAfter = 48 * time.Hour
	DefaultAlgorithm   = "EdDSA"
)

// RotatingKeyConfig configures RotatingKeyManager.
type RotatingKeyConfig struct {
	// Algorithm is the signing algorithm: ES256, ES384, RS256 or EdDSA.
	// Defaults to DefaultAlgorithm.
	Algorithm string

	// RotateEvery is how often a new key is generated. Defaults to
	// DefaultRotateEvery.
	RotateEvery time.Duration

	// RetireAfter is how long a key stays in the JWKS after it stopped
	// signing, so tokens signed with it can still be verified. It must
	// exceed the longest token lifetime. Defaults to DefaultRetireAfter.
	//
	// NOTE: this assumes that tokens expire by time. If you issue tokens
	// that don't (e.g. biscuits bound to the lifetime of a resource),
	// retiring a key makes all of them unverifiable, and you need to keep
	// your keys for as long as such tokens may live. Either set this to
	// something very large, or use your own KeyManager.
	RetireAfter time.Duration

	// Store persists keys across restarts. Required.
	Store KeyStore

	// Logger receives rotation failures from Run. Nil means slog.Default.
	Logger *slog.Logger
}

// KeyStore persists key material for the rotating key manager.
type KeyStore interface {
	SaveKey(ctx context.Context, entry *KeyEntry) error
	LoadKeys(ctx context.Context) ([]*KeyEntry, error)
	DeleteKey(ctx context.Context, kid string) error
}

// KeyEntry is a persisted key record.
type KeyEntry struct {
	KID       string
	Algorithm string
	Key       crypto.Signer
	CreatedAt time.Time
	ExpiresAt time.Time
}

// RotatingKeyManager generates a new signing key on a schedule and keeps
// retired keys in the public set until their tokens have expired. It
// implements KeyManager.
//
// Rotation happens in Run, which the application starts in a goroutine;
// without it the manager keeps signing with the key loaded or generated
// at construction.
type RotatingKeyManager struct {
	cfg RotatingKeyConfig

	mu      sync.RWMutex
	keys    []*KeyEntry
	current *KeyEntry
}

// NewRotatingKeyManager loads the stored keys and generates the first one
// when none is current.
func NewRotatingKeyManager(ctx context.Context, cfg RotatingKeyConfig) (*RotatingKeyManager, error) {
	if cfg.Store == nil {
		return nil, errors.New("athens: RotatingKeyConfig.Store is required")
	}
	if cfg.Algorithm == "" {
		cfg.Algorithm = DefaultAlgorithm
	}
	if cfg.RotateEvery == 0 {
		cfg.RotateEvery = DefaultRotateEvery
	}
	if cfg.RetireAfter == 0 {
		cfg.RetireAfter = DefaultRetireAfter
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	m := &RotatingKeyManager{cfg: cfg}

	keys, err := cfg.Store.LoadKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading keys: %w", err)
	}
	m.keys = keys
	for _, k := range keys {
		if m.current == nil || k.CreatedAt.After(m.current.CreatedAt) {
			m.current = k
		}
	}

	if m.current == nil || time.Since(m.current.CreatedAt) > cfg.RotateEvery {
		if err := m.rotate(ctx); err != nil {
			return nil, fmt.Errorf("generating initial key: %w", err)
		}
	}
	return m, nil
}

// Run rotates keys every RotateEvery until ctx is cancelled, and returns
// ctx.Err(). A rotation that fails is logged and retried at the next
// tick; the current key keeps signing meanwhile.
func (m *RotatingKeyManager) Run(ctx context.Context) error {
	ticker := time.NewTicker(m.cfg.RotateEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := m.rotate(ctx); err != nil {
				m.cfg.Logger.ErrorContext(ctx, "key rotation failed", "error", err)
			}
		}
	}
}

// CurrentKey implements KeyManager.
func (m *RotatingKeyManager) CurrentKey(_ context.Context) (string, crypto.Signer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return "", nil, errors.New("no signing key available")
	}
	return m.current.KID, m.current.Key, nil
}

// PublicKeys implements KeyManager. The current key is always included,
// even past its expiry, so that a stalled rotation degrades to a key that
// lives too long rather than to tokens nobody can verify.
func (m *RotatingKeyManager) PublicKeys(_ context.Context) ([]PublicKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	result := make([]PublicKey, 0, len(m.keys))
	for _, k := range m.keys {
		if k != m.current && !k.ExpiresAt.IsZero() && now.After(k.ExpiresAt) {
			continue
		}
		result = append(result, PublicKey{
			KID:       k.KID,
			Algorithm: k.Algorithm,
			Key:       k.Key.Public(),
			ExpiresAt: k.ExpiresAt,
		})
	}
	return result, nil
}

func (m *RotatingKeyManager) rotate(ctx context.Context) error {
	key, err := generateKey(m.cfg.Algorithm)
	if err != nil {
		return err
	}
	kid, err := generateKID()
	if err != nil {
		return err
	}

	now := time.Now()
	entry := &KeyEntry{
		KID:       kid,
		Algorithm: m.cfg.Algorithm,
		Key:       key,
		CreatedAt: now,
		ExpiresAt: now.Add(m.cfg.RotateEvery + m.cfg.RetireAfter),
	}
	if err := m.cfg.Store.SaveKey(ctx, entry); err != nil {
		return fmt.Errorf("saving key %s: %w", kid, err)
	}

	m.mu.Lock()
	m.keys = append(m.keys, entry)
	m.current = entry
	m.mu.Unlock()

	return m.retire(ctx)
}

// retire drops keys past their expiry from the store, then from the set.
// A key the store still has stays verifiable until its delete succeeds at
// a later rotation.
func (m *RotatingKeyManager) retire(ctx context.Context) error {
	now := time.Now()
	m.mu.RLock()
	var expired []*KeyEntry
	for _, k := range m.keys {
		if k != m.current && !k.ExpiresAt.IsZero() && now.After(k.ExpiresAt) {
			expired = append(expired, k)
		}
	}
	m.mu.RUnlock()

	var errs []error
	deleted := map[*KeyEntry]bool{}
	for _, k := range expired {
		if err := m.cfg.Store.DeleteKey(ctx, k.KID); err != nil {
			errs = append(errs, fmt.Errorf("deleting retired key %s: %w", k.KID, err))
			continue
		}
		deleted[k] = true
	}

	m.mu.Lock()
	m.keys = slices.DeleteFunc(m.keys, func(k *KeyEntry) bool { return deleted[k] })
	m.mu.Unlock()
	return errors.Join(errs...)
}

func generateKey(algorithm string) (crypto.Signer, error) {
	switch algorithm {
	case "ES256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ES384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "RS256":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "EdDSA":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", algorithm)
	}
}

func generateKID() (string, error) {
	b := make([]byte, 9) // 72 bits, enough that two keys never collide
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
