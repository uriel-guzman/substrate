// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package csidrivercache

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/ateapi/internal/store"
)

type fakeGetter struct {
	mu      sync.Mutex
	drivers map[string]*ateapi.CsiDriver
	calls   int
}

func (f *fakeGetter) GetCSIDriverByDriverName(_ context.Context, driverName string) (*ateapi.CsiDriver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	d, ok := f.drivers[driverName]
	if !ok {
		return nil, store.ErrNotFound
	}
	return d, nil
}

func TestCache_HitExpiryInvalidateAndNotFound(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	fg := &fakeGetter{
		drivers: map[string]*ateapi.CsiDriver{
			"fusionfs.storage.gke.io": {
				Metadata:   &ateapi.ResourceMetadata{Name: "csi-fusionfs"},
				DriverName: "fusionfs.storage.gke.io",
				ActorToken: &ateapi.CsiDriverActorTokenConfig{Audience: "aud-1"},
			},
		},
	}
	c := New(fg, 30*time.Second, WithClock(func() time.Time { return now }))

	// First lookup hits the store; second lookup is served from cache.
	for range 2 {
		got, err := c.GetByDriverName(t.Context(), "fusionfs.storage.gke.io")
		if err != nil {
			t.Fatalf("GetByDriverName() failed: %v", err)
		}
		if got.GetActorToken().GetAudience() != "aud-1" {
			t.Fatalf("audience = %q, want aud-1", got.GetActorToken().GetAudience())
		}
	}
	if fg.calls != 1 {
		t.Fatalf("store calls = %d, want 1", fg.calls)
	}

	// Missing drivers are not cached so newly registered drivers resolve right away.
	if _, err := c.GetByDriverName(t.Context(), "new.csi.example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing driver err = %v, want ErrNotFound", err)
	}
	fg.drivers["new.csi.example.com"] = &ateapi.CsiDriver{
		Metadata:   &ateapi.ResourceMetadata{Name: "csi-new"},
		DriverName: "new.csi.example.com",
		ActorToken: &ateapi.CsiDriverActorTokenConfig{},
	}
	gotNew, err := c.GetByDriverName(t.Context(), "new.csi.example.com")
	if err != nil || gotNew.GetActorToken() == nil {
		t.Fatalf("newly created driver = (%v, %v), want non-nil actor_token", gotNew, err)
	}

	// Explicit invalidation forces a fresh lookup before TTL expiry.
	fg.drivers["fusionfs.storage.gke.io"] = &ateapi.CsiDriver{
		Metadata:   &ateapi.ResourceMetadata{Name: "csi-fusionfs"},
		DriverName: "fusionfs.storage.gke.io",
		ActorToken: &ateapi.CsiDriverActorTokenConfig{Audience: "aud-2"},
	}
	c.Invalidate("fusionfs.storage.gke.io")
	got, err := c.GetByDriverName(t.Context(), "fusionfs.storage.gke.io")
	if err != nil || got.GetActorToken().GetAudience() != "aud-2" {
		t.Fatalf("after Invalidate = (%v, %v), want aud-2", got, err)
	}

	// After TTL expires, a deletion in another replica is observed and evicted.
	delete(fg.drivers, "fusionfs.storage.gke.io")
	now = now.Add(31 * time.Second)
	if _, err := c.GetByDriverName(t.Context(), "fusionfs.storage.gke.io"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after TTL expiry + delete: err = %v, want ErrNotFound", err)
	}
}
