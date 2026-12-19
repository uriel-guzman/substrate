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

package main

import (
	"context"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/utils/lru"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/objectstoreplugin/actorauthz"
)

// actorRef identifies the actor a transfer or volume mount is for, as atelet's
// RPCs carry it.
type actorRef struct {
	atespace, name, uid string
}

const (
	// workerActorJWTRefreshMargin is the least remaining life a cached snapshot
	// JWT is used with. The JWT only has to be valid when the node plugin
	// exchanges it, not for the duration of a transfer.
	workerActorJWTRefreshMargin = 5 * time.Minute
	// csiActorJWTMinRemaining is the fallback remaining life for a cached CSI
	// JWT when its lifetime cannot be derived from issuedAt and expiry (25% of
	// the 1h worker-for-actor JWT lifetime).
	csiActorJWTMinRemaining = 15 * time.Minute
	// workerActorJWTCacheSize bounds the cache of (actorUID, scopeKey, audience)
	// entries. A miss costs one mint, never correctness.
	workerActorJWTCacheSize = 10_000
)

type workerActorJWTKey struct {
	actorUID string
	scopeKey string
	audience string
}

type cachedWorkerActorJWT struct {
	jwt      string
	issuedAt time.Time
	expiry   time.Time
}

// workerActorJWTs mints worker-for-actor JWTs through ate-api-server and caches
// them keyed by (actorUID, scopeKey, audience): "objectstore-plugin.ate.dev"
// for snapshot transfers, and the CSI driver name for CSI volume mounts.
// Including audience prevents returning a stale-audience token if a CsiDriver
// is deleted and recreated with a different audience within the cache TTL.
type workerActorJWTs struct {
	workers ateapi.WorkerServiceClient
	now     func() time.Time
	cache   *lru.Cache
}

func newWorkerActorJWTs(workers ateapi.WorkerServiceClient) *workerActorJWTs {
	return &workerActorJWTs{workers: workers, now: time.Now, cache: lru.New(workerActorJWTCacheSize)}
}

// get returns a snapshot JWT for the actor. The cache serves it while more than
// workerActorJWTRefreshMargin remains, otherwise ate-api-server mints a new
// one. A mint failure comes back as a gRPC status with the code a plugin
// failure would carry, so the transfer helpers handle both the same way:
//   - Unavailable: ate-api-server could not be reached. Kept, so the callers
//     that retry a transfer do.
//   - FailedPrecondition: the actor is not this node's to transfer for, which
//     the mint reports as NotFound or Aborted. Renamed because callers read
//     NotFound from a transfer as a missing snapshot object.
//   - Internal: anything else, including an empty JWT in the response.
func (j *workerActorJWTs) get(ctx context.Context, actor actorRef) (string, error) {
	tok, err := j.getScoped(ctx, actor, actorauthz.Audience, actorauthz.Audience, "", func(cachedWorkerActorJWT) time.Duration {
		return workerActorJWTRefreshMargin
	})
	if err != nil {
		return "", err
	}
	return tok.jwt, nil
}

// csiCacheMinRemaining returns 25% of a cached token's lifetime (15m for a 1h
// token), falling back to csiActorJWTMinRemaining if no positive lifetime was
// recorded.
func csiCacheMinRemaining(c cachedWorkerActorJWT) time.Duration {
	if !c.issuedAt.IsZero() {
		if lifetime := c.expiry.Sub(c.issuedAt); lifetime > 0 {
			return lifetime / 4
		}
	}
	return csiActorJWTMinRemaining
}

// getForCSI returns a CSI-scoped JWT for (actor, driverName, audience),
// reusing a cached token while more than 25% of its lifetime remains.
func (j *workerActorJWTs) getForCSI(ctx context.Context, actor actorRef, driverName, audience string) (cachedWorkerActorJWT, error) {
	return j.getScoped(ctx, actor, driverName, audience, driverName, csiCacheMinRemaining)
}

// refreshForCSI mints a fresh CSI-scoped JWT bypassing the cache read and
// stores the new token in the cache.
func (j *workerActorJWTs) refreshForCSI(ctx context.Context, actor actorRef, driverName, audience string) (cachedWorkerActorJWT, error) {
	return j.mintAndCache(ctx, actor, driverName, audience, driverName)
}

func (j *workerActorJWTs) getScoped(ctx context.Context, actor actorRef, scopeKey, audience, csiDriverName string, minRemaining func(cachedWorkerActorJWT) time.Duration) (cachedWorkerActorJWT, error) {
	key := workerActorJWTKey{actorUID: actor.uid, scopeKey: scopeKey, audience: audience}
	if v, ok := j.cache.Get(key); ok {
		if c := v.(cachedWorkerActorJWT); c.expiry.Sub(j.now()) > minRemaining(c) {
			return c, nil
		}
	}
	return j.mintAndCache(ctx, actor, scopeKey, audience, csiDriverName)
}

func (j *workerActorJWTs) mintAndCache(ctx context.Context, actor actorRef, scopeKey, audience, csiDriverName string) (cachedWorkerActorJWT, error) {
	now := j.now()
	resp, err := j.workers.MintWorkerActorJwt(ctx, &ateapi.MintWorkerActorJwtRequest{
		Actor:         &ateapi.ObjectRef{Atespace: actor.atespace, Name: actor.name},
		ActorUid:      actor.uid,
		Audiences:     []string{audience},
		CsiDriverName: csiDriverName,
	})
	if err != nil {
		if csiDriverName != "" {
			return cachedWorkerActorJWT{}, status.Errorf(status.Code(err), "while minting CSI actor JWT for %s/%s (driver %q): %s", actor.atespace, actor.name, csiDriverName, status.Convert(err).Message())
		}
		switch status.Code(err) {
		case codes.Unavailable:
			return cachedWorkerActorJWT{}, status.Errorf(codes.Unavailable, "while minting the actor JWT for %s/%s: %s", actor.atespace, actor.name, status.Convert(err).Message())
		case codes.NotFound, codes.Aborted:
			return cachedWorkerActorJWT{}, status.Errorf(codes.FailedPrecondition, "actor %s/%s cannot be transferred from this node: %s", actor.atespace, actor.name, status.Convert(err).Message())
		default:
			return cachedWorkerActorJWT{}, status.Errorf(codes.Internal, "while minting the actor JWT for %s/%s: %s", actor.atespace, actor.name, status.Convert(err).Message())
		}
	}
	if resp.GetActorJwt() == "" {
		return cachedWorkerActorJWT{}, status.Errorf(codes.Internal, "ate-api-server minted an empty actor JWT for %s/%s", actor.atespace, actor.name)
	}
	var expiry time.Time
	if ts := resp.GetExpireTime(); ts != nil {
		expiry = ts.AsTime()
	}
	if csiDriverName != "" && !expiry.After(now) {
		return cachedWorkerActorJWT{}, status.Errorf(codes.Internal, "ate-api-server minted CSI actor JWT for %s/%s (driver %q) with non-future expire_time %v", actor.atespace, actor.name, csiDriverName, expiry)
	}
	entry := cachedWorkerActorJWT{
		jwt:      resp.GetActorJwt(),
		issuedAt: now,
		expiry:   expiry,
	}
	j.cache.Add(workerActorJWTKey{actorUID: actor.uid, scopeKey: scopeKey, audience: audience}, entry)
	return entry, nil
}

// workerActorJWT is the JWT a transfer for actor carries.
func (s *Atelet) workerActorJWT(ctx context.Context, actor actorRef) (string, error) {
	if s.workerActorJWTs == nil {
		return "", status.Error(codes.Internal, "actor JWT source is not configured")
	}
	return s.workerActorJWTs.get(ctx, actor)
}

// workerCSIActorJWT returns the CSI-scoped JWT for an actor and CSI driver.
func (s *Atelet) workerCSIActorJWT(ctx context.Context, actor actorRef, driverName, audience string) (cachedWorkerActorJWT, error) {
	if s.workerActorJWTs == nil {
		return cachedWorkerActorJWT{}, status.Error(codes.Internal, "actor JWT source is not configured")
	}
	return s.workerActorJWTs.getForCSI(ctx, actor, driverName, audience)
}
