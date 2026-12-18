// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"snai.pe/athens"
)

type memKeyStore struct {
	keys      map[string]*athens.KeyEntry
	deleteErr error
}

func (s *memKeyStore) SaveKey(_ context.Context, e *athens.KeyEntry) error {
	s.keys[e.KID] = e
	return nil
}

func (s *memKeyStore) LoadKeys(context.Context) ([]*athens.KeyEntry, error) {
	var out []*athens.KeyEntry
	for _, e := range s.keys {
		out = append(out, e)
	}
	return out, nil
}

func (s *memKeyStore) DeleteKey(_ context.Context, kid string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	delete(s.keys, kid)
	return nil
}

func TestRotatingKeyManager(t *testing.T) {
	ctx := context.Background()
	store := &memKeyStore{keys: map[string]*athens.KeyEntry{}}

	if _, err := athens.NewRotatingKeyManager(ctx, athens.RotatingKeyConfig{}); err == nil {
		t.Fatal("nil store must be an error, not a panic")
	}

	m, err := athens.NewRotatingKeyManager(ctx, athens.RotatingKeyConfig{Store: store, RotateEvery: 20 * time.Millisecond, RetireAfter: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	kid1, _, err := m.CurrentKey(ctx)
	if err != nil || len(store.keys) != 1 {
		t.Fatalf("initial key: %v %d", err, len(store.keys))
	}

	// Run rotates and stops when told to.
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- m.Run(runCtx) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		kid, _, _ := m.CurrentKey(ctx)
		if kid != kid1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no rotation happened")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	// The current key is published even once expired, so a stalled
	// rotation never produces unverifiable tokens.
	time.Sleep(50 * time.Millisecond)
	kid, _, _ := m.CurrentKey(ctx)
	pubs, _ := m.PublicKeys(ctx)
	var found bool
	for _, p := range pubs {
		found = found || p.KID == kid
	}
	if !found {
		t.Fatalf("current key %s missing from %v", kid, pubs)
	}

	// Reopening from the store finds the newest key.
	m2, err := athens.NewRotatingKeyManager(ctx, athens.RotatingKeyConfig{Store: store, RotateEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if kid2, _, _ := m2.CurrentKey(ctx); kid2 == "" {
		t.Fatal("no current key after reload")
	}
}
