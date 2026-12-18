// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"maps"
	"sync"
	"time"

	"snai.pe/athens"
)

// MemoryStore keeps everything in maps. It is the reference
// implementation of the store interfaces, written to be copied, not
// deployed.
type MemoryStore struct {
	mu        sync.Mutex
	codes     map[string]*athens.AuthCode
	tokenRecs map[string]*athens.TokenRecord
	pending   map[string]*athens.PendingAuth
	tokens    map[string]opaqueToken
	devices   map[string]*athens.DeviceAuth
	userCodes map[string]string // user_code -> device_code

	users      map[string]*athens.User // subject -> user
	emailIndex map[string]string       // verified email -> subject
	connIndex  map[connKey]string      // upstream identity -> subject
}

type connKey struct {
	Connection string
	Subject    string
}

type opaqueToken struct {
	claims    map[string]any
	expiresAt time.Time
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		codes:      make(map[string]*athens.AuthCode),
		tokenRecs:  make(map[string]*athens.TokenRecord),
		pending:    make(map[string]*athens.PendingAuth),
		tokens:     make(map[string]opaqueToken),
		devices:    make(map[string]*athens.DeviceAuth),
		userCodes:  make(map[string]string),
		users:      make(map[string]*athens.User),
		emailIndex: make(map[string]string),
		connIndex:  make(map[connKey]string),
	}
}

// snapshot copies a user, so that callers never read a map that we keep
// mutating under our lock.
func snapshot(u *athens.User) *athens.User {
	return &athens.User{
		Subject:     u.Subject,
		Claims:      maps.Clone(u.Claims),
		Connections: maps.Clone(u.Connections),
	}
}

func (s *MemoryStore) GetOrCreateUser(_ context.Context, connection string, upstreamSubject string, claims map[string]any) (*athens.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := connKey{connection, upstreamSubject}

	// check if this connection+subject is already linked
	if subject, ok := s.connIndex[key]; ok {
		user := s.users[subject]
		mergeClaims(user.Claims, claims)
		return snapshot(user), nil
	}

	// try to merge by email. Note that we only do this on a verified
	// email; an unverified one is whatever the user typed at the upstream
	// provider, and merging on it would let anyone claim an existing
	// account.
	email, _ := claims["email"].(string)
	verified, _ := claims["email_verified"].(bool)
	if email != "" && verified {
		if subject, ok := s.emailIndex[email]; ok {
			user := s.users[subject]
			user.Connections[connection] = upstreamSubject
			s.connIndex[key] = subject
			mergeClaims(user.Claims, claims)
			return snapshot(user), nil
		}
	}

	// create new user
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	subject := base64.RawURLEncoding.EncodeToString(b)

	user := &athens.User{
		Subject:     subject,
		Claims:      maps.Clone(claims),
		Connections: map[string]string{connection: upstreamSubject},
	}
	s.users[subject] = user
	s.connIndex[key] = subject
	if email != "" && verified {
		s.emailIndex[email] = subject
	}
	return snapshot(user), nil
}

// mergeClaims updates a user's claims from a fresh login. We never let an
// unverified email replace a verified one, because the verified address
// is what justified merging the accounts in the first place.
func mergeClaims(dst, src map[string]any) {
	verified, _ := dst["email_verified"].(bool)
	incomingVerified, _ := src["email_verified"].(bool)
	for k, v := range src {
		if (k == "email" || k == "email_verified") && verified && !incomingVerified {
			continue
		}
		dst[k] = v
	}
}

func (s *MemoryStore) GetUser(_ context.Context, subject string) (*athens.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.users[subject]
	if !ok {
		return nil, fmt.Errorf("unknown user: %s", subject)
	}
	return snapshot(user), nil
}

func (s *MemoryStore) SaveCode(_ context.Context, code *athens.AuthCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes[code.Code] = code
	return nil
}

func (s *MemoryStore) RedeemCode(_ context.Context, code string) (*athens.AuthCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.codes[code]
	delete(s.codes, code)
	if !ok {
		return nil, fmt.Errorf("unknown code")
	}
	return c, nil
}

func (s *MemoryStore) RegisterToken(_ context.Context, record *athens.TokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenRecs[record.TokenID] = record
	return nil
}

func (s *MemoryStore) RevokeToken(_ context.Context, tokenID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.tokenRecs[tokenID]; ok {
		rec.Revoked = true
	}
	return nil
}

func (s *MemoryStore) IsRevoked(_ context.Context, tokenID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokenRecs[tokenID]
	return ok && rec.Revoked, nil
}

func (s *MemoryStore) SavePendingAuth(_ context.Context, auth *athens.PendingAuth) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[auth.State] = auth
	return nil
}

func (s *MemoryStore) GetPendingAuth(_ context.Context, state string) (*athens.PendingAuth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[state]
	delete(s.pending, state)
	if !ok {
		return nil, fmt.Errorf("unknown session")
	}
	return p, nil
}

func (s *MemoryStore) SaveToken(_ context.Context, token string, claims map[string]any, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token] = opaqueToken{claims: claims, expiresAt: expiresAt}
	return nil
}

func (s *MemoryStore) GetToken(_ context.Context, token string) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[token]
	if !ok {
		return nil, athens.UnknownToken(nil)
	}
	if !t.expiresAt.IsZero() && time.Now().After(t.expiresAt) {
		delete(s.tokens, token)
		return nil, athens.UnknownToken(fmt.Errorf("token expired"))
	}
	return t.claims, nil
}

func (s *MemoryStore) DeleteToken(_ context.Context, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tokens[token]; !ok {
		return athens.UnknownToken(nil)
	}
	delete(s.tokens, token)
	return nil
}

func (s *MemoryStore) SaveDeviceAuth(_ context.Context, auth *athens.DeviceAuth) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dc, ok := s.userCodes[auth.UserCode]; ok && dc != auth.DeviceCode {
		return fmt.Errorf("user code %s already in use", auth.UserCode)
	}
	saved := *auth
	// Polls re-save the copy they read to record LastPolledAt. If an
	// approval landed in between, we must not lose it.
	if cur, ok := s.devices[auth.DeviceCode]; ok && cur.Approved && !saved.Approved {
		saved.Approved, saved.Subject = cur.Approved, cur.Subject
	}
	s.devices[auth.DeviceCode] = &saved
	s.userCodes[auth.UserCode] = auth.DeviceCode
	return nil
}

func (s *MemoryStore) GetDeviceAuth(_ context.Context, deviceCode string) (*athens.DeviceAuth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.devices[deviceCode]
	if !ok {
		return nil, fmt.Errorf("unknown device code")
	}
	// Hand out a copy. The verification page approves the record under
	// this lock while a poll is still reading the value it was handed.
	copy := *a
	return &copy, nil
}

func (s *MemoryStore) GetDeviceAuthByUserCode(_ context.Context, userCode string) (*athens.DeviceAuth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dc, ok := s.userCodes[userCode]
	if !ok {
		return nil, fmt.Errorf("unknown user code")
	}
	copy := *s.devices[dc]
	return &copy, nil
}

func (s *MemoryStore) ApproveDeviceAuth(_ context.Context, userCode string, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dc, ok := s.userCodes[userCode]
	if !ok {
		return fmt.Errorf("unknown user code")
	}
	auth := s.devices[dc]
	auth.Approved = true
	auth.Subject = subject
	return nil
}

func (s *MemoryStore) DeleteDeviceAuth(_ context.Context, deviceCode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if auth, ok := s.devices[deviceCode]; ok {
		delete(s.userCodes, auth.UserCode)
		delete(s.devices, deviceCode)
	}
	return nil
}

// StaticClients is a fixed client list.
type StaticClients struct {
	Clients map[string]*athens.Client
}

func (s *StaticClients) GetClient(_ context.Context, id string) (*athens.Client, error) {
	c, ok := s.Clients[id]
	if !ok {
		return nil, fmt.Errorf("unknown client: %s", id)
	}
	return c, nil
}

func (s *StaticClients) ValidateSecret(_ context.Context, client *athens.Client, secret string) error {
	// Empty secrets never match. Clients registered without one aren't
	// public because of it.
	if client.Secret == "" || subtle.ConstantTimeCompare([]byte(client.Secret), []byte(secret)) != 1 {
		return fmt.Errorf("invalid client secret")
	}
	return nil
}
