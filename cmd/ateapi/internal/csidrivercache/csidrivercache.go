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

// Package csidrivercache caches CsiDriver resources by driver_name in memory
// with a bounded TTL so token minting and workload-spec assembly avoid
// repeated PostgreSQL queries while converging across replicas.
package csidrivercache

import (
	"context"
	"errors"
	"sync"
	"time"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/ateapi/internal/store"
	"google.golang.org/protobuf/proto"
)

// DefaultTTL bounds how long a cached CsiDriver may outlive a delete or
// recreate performed by another ate-api-server replica.
const DefaultTTL = 30 * time.Second

// Getter reads a CsiDriver by its CSI driver_name.
type Getter interface {
	GetCSIDriverByDriverName(ctx context.Context, driverName string) (*ateapi.CsiDriver, error)
}

type entry struct {
	driver    *ateapi.CsiDriver
	expiresAt time.Time
}

// Option configures a Cache.
type Option func(*Cache)

// WithClock overrides the clock used for TTL checks.
func WithClock(now func() time.Time) Option {
	return func(c *Cache) {
		if now != nil {
			c.now = now
		}
	}
}

// Cache caches CsiDriver records keyed by driver_name. Returned proto pointers
// are shared read-only copies and must not be mutated by callers.
type Cache struct {
	getter Getter
	ttl    time.Duration
	now    func() time.Time

	mu      sync.RWMutex
	entries map[string]entry
	// invGen increments on every Invalidate call so an in-flight store read
	// started before a local mutation cannot repopulate stale state.
	invGen uint64
}

// New creates a Cache backed by getter. Non-positive ttl uses DefaultTTL.
func New(getter Getter, ttl time.Duration, opts ...Option) *Cache {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	c := &Cache{
		getter:  getter,
		ttl:     ttl,
		now:     time.Now,
		entries: make(map[string]entry),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// GetByDriverName returns the CsiDriver registered for driverName, reading from
// memory while the entry is fresh and refreshing from the backing store on miss
// or expiry. Missing drivers (store.ErrNotFound) are not cached.
func (c *Cache) GetByDriverName(ctx context.Context, driverName string) (*ateapi.CsiDriver, error) {
	now := c.now()
	c.mu.RLock()
	if e, ok := c.entries[driverName]; ok && now.Before(e.expiresAt) {
		c.mu.RUnlock()
		return e.driver, nil
	}
	startGen := c.invGen
	c.mu.RUnlock()

	if c.getter == nil {
		return nil, store.ErrNotFound
	}
	driver, err := c.getter.GetCSIDriverByDriverName(ctx, driverName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.Invalidate(driverName)
		}
		return nil, err
	}

	cloned := proto.CloneOf(driver)
	c.mu.Lock()
	if c.invGen == startGen {
		c.entries[driverName] = entry{
			driver:    cloned,
			expiresAt: c.now().Add(c.ttl),
		}
	}
	c.mu.Unlock()
	return cloned, nil
}

// Invalidate evicts driverName from the cache so the next lookup reads fresh
// state from the store.
func (c *Cache) Invalidate(driverName string) {
	if c == nil || driverName == "" {
		return
	}
	c.mu.Lock()
	c.invGen++
	delete(c.entries, driverName)
	c.mu.Unlock()
}
