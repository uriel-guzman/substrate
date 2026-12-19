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
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"go.ate.dev/substrate/internal/volume"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// csiTokenRefreshRetryBase is the initial backoff after a transient refresh
	// failure (for example, ate-api-server or the CSI node plugin unavailable).
	csiTokenRefreshRetryBase = 5 * time.Second
	// csiTokenRefreshRetryMax caps exponential retry backoff.
	csiTokenRefreshRetryMax = time.Minute
	// csiTokenRefreshAttemptTimeout bounds a single refresh attempt (mint plus
	// RepublishVolume calls) so a stalled RPC times out and retries before
	// token expiry instead of hanging the loop indefinitely.
	csiTokenRefreshAttemptTimeout = 30 * time.Second
)

// csiMountedDriver describes one actor's mounted volumes on a CSI driver that
// opts into per-actor worker JWTs.
type csiMountedDriver struct {
	driverName string
	audience   string
	volumes    []volume.MountVolumeRequest
	issuedAt   time.Time
	expiry     time.Time
}

// registeredCSIActor tracks the background CSI token refresh loops for one
// running actor.
type registeredCSIActor struct {
	uid   string
	actor actorRef

	// stop ends the loops. It cancels a pending timer or mint. A
	// RepublishVolume in flight runs on, and the loop exits after it.
	stop context.CancelFunc
	// abort does what stop does and also cancels a RepublishVolume in flight.
	abort context.CancelFunc
	wg    sync.WaitGroup
}

type csiTokenRefresherOption func(*csiTokenRefresher)

func withCSIRefresherJitter(jitter func(max time.Duration) time.Duration) csiTokenRefresherOption {
	return func(r *csiTokenRefresher) {
		if jitter != nil {
			r.jitter = jitter
		}
	}
}

// csiTokenRefresher rotates per-actor worker JWTs for mounted CSI volumes
// before expiry by minting a fresh token and calling Plugin.RepublishVolume.
// Modeled on systemInfoVolumeRefresher.
type csiTokenRefresher struct {
	parentCtx context.Context
	jwts      *workerActorJWTs
	getPlugin func(ctx context.Context, driverName string) (volume.VolumePluginWorkerPlane, error)

	now            func() time.Time
	jitter         func(max time.Duration) time.Duration
	retryBase      time.Duration
	retryMax       time.Duration
	attemptTimeout time.Duration

	mu sync.Mutex
	// TODO(#1372): in memory only; an atelet restart drops the registry, and
	// with it the refresh of every running actor, until the actor's next
	// Run/Restore.
	actors map[string]*registeredCSIActor
}

func newCSITokenRefresher(
	parentCtx context.Context,
	jwts *workerActorJWTs,
	getPlugin func(ctx context.Context, driverName string) (volume.VolumePluginWorkerPlane, error),
	opts ...csiTokenRefresherOption,
) *csiTokenRefresher {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	r := &csiTokenRefresher{
		parentCtx: parentCtx,
		jwts:      jwts,
		getPlugin: getPlugin,
		now:       time.Now,
		jitter: func(max time.Duration) time.Duration {
			if max <= 0 {
				return 0
			}
			return time.Duration(rand.Int64N(int64(max) + 1))
		},
		retryBase:      csiTokenRefreshRetryBase,
		retryMax:       csiTokenRefreshRetryMax,
		attemptTimeout: csiTokenRefreshAttemptTimeout,
		actors:         make(map[string]*registeredCSIActor),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Register starts background token refresh loops for each driver in drivers.
// Any previous registration for actorUID is superseded and stopped first so old
// republish calls cannot race with the new activation.
func (r *csiTokenRefresher) Register(actorUID string, actor actorRef, drivers []csiMountedDriver) *registeredCSIActor {
	if r == nil {
		return nil
	}
	if len(drivers) == 0 {
		r.Deregister(actorUID)
		return nil
	}

	// callCtx carries the RepublishVolume calls, and ctx everything else.
	callCtx, abort := context.WithCancel(r.parentCtx)
	ctx, stop := context.WithCancel(callCtx)
	entry := &registeredCSIActor{
		uid:   actorUID,
		actor: actor,
		stop:  stop,
		abort: abort,
	}

	r.mu.Lock()
	prev := r.actors[actorUID]
	r.actors[actorUID] = entry
	r.mu.Unlock()

	if prev != nil {
		r.stopEntry(prev)
		slog.Info("Superseded a stale CSI token refresher registration",
			slog.String("actor_uid", actorUID),
			slog.String("atespace", actor.atespace),
			slog.String("actor_name", actor.name))
	}

	for _, drv := range drivers {
		drvCopy := drv
		drvCopy.volumes = slices.Clone(drv.volumes)
		entry.wg.Add(1)
		go r.runDriverLoop(ctx, callCtx, entry, drvCopy)
	}
	return entry
}

// Deregister stops token refresh for actorUID. It cancels a pending timer or
// mint and waits for a RepublishVolume in flight to complete, so that
// NodeUnpublishVolume never reaches a driver that is still publishing.
func (r *csiTokenRefresher) Deregister(actorUID string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	entry := r.actors[actorUID]
	delete(r.actors, actorUID)
	r.mu.Unlock()
	r.stopEntry(entry)
}

// DeregisterOwned stops owner only if it is still the active registration for
// its actor UID.
func (r *csiTokenRefresher) DeregisterOwned(owner *registeredCSIActor) {
	if r == nil || owner == nil {
		return
	}
	r.mu.Lock()
	if r.actors[owner.uid] != owner {
		r.mu.Unlock()
		return
	}
	delete(r.actors, owner.uid)
	r.mu.Unlock()
	r.stopEntry(owner)
}

// StopAll stops every active actor registration when atelet shuts down. It
// cancels a RepublishVolume in flight, because nothing unmounts afterwards.
func (r *csiTokenRefresher) StopAll() {
	if r == nil {
		return
	}
	r.mu.Lock()
	entries := make([]*registeredCSIActor, 0, len(r.actors))
	for uid, entry := range r.actors {
		entries = append(entries, entry)
		delete(r.actors, uid)
	}
	r.mu.Unlock()
	for _, entry := range entries {
		entry.abort()
		entry.wg.Wait()
	}
}

// stopEntry ends entry's loops and returns once they have exited, which is
// after any RepublishVolume in flight.
func (r *csiTokenRefresher) stopEntry(entry *registeredCSIActor) {
	if entry == nil {
		return
	}
	entry.stop()
	entry.wg.Wait()
	entry.abort() // releases callCtx
}

// nextRefreshDelay schedules the next refresh at 25% remaining TTL, subtracting
// up to 5% of lifetime as jitter so refresh fires at [70%, 75%] of lifetime.
func (r *csiTokenRefresher) nextRefreshDelay(issuedAt, expiry time.Time) time.Duration {
	now := r.now()
	lifetime := expiry.Sub(issuedAt)
	if issuedAt.IsZero() || lifetime <= 0 {
		lifetime = expiry.Sub(now)
	}
	if lifetime <= 0 {
		return 0
	}
	target := expiry.Add(-lifetime / 4)
	jitter := r.jitter(lifetime / 20)
	delay := target.Sub(now) - jitter
	if delay < 0 {
		return 0
	}
	return delay
}

func (r *csiTokenRefresher) runDriverLoop(ctx, callCtx context.Context, entry *registeredCSIActor, drv csiMountedDriver) {
	defer entry.wg.Done()

	delay := r.nextRefreshDelay(drv.issuedAt, drv.expiry)
	retryDelay := r.retryBase
	timer := time.NewTimer(delay)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		fresh, terminal, err := r.refreshOnce(ctx, callCtx, entry, drv)
		if terminal || ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.WarnContext(ctx, "Failed to refresh CSI actor JWT; will retry",
				slog.String("actor_uid", entry.uid),
				slog.String("driver_name", drv.driverName),
				slog.Duration("retry_in", retryDelay),
				slog.Any("err", err))
			timer.Reset(retryDelay)
			retryDelay = min(retryDelay*2, r.retryMax)
			continue
		}

		retryDelay = r.retryBase
		drv.issuedAt = fresh.issuedAt
		drv.expiry = fresh.expiry
		timer.Reset(r.nextRefreshDelay(drv.issuedAt, drv.expiry))
	}
}

// refreshOnce mints a JWT and republishes drv's volumes with it. ctx ends the
// attempt between calls and cancels the mint. callCtx carries the
// RepublishVolume calls, which outlive ctx.
func (r *csiTokenRefresher) refreshOnce(ctx, callCtx context.Context, entry *registeredCSIActor, drv csiMountedDriver) (cachedWorkerActorJWT, bool, error) {
	if ctx.Err() != nil {
		return cachedWorkerActorJWT{}, true, ctx.Err()
	}
	if r.jwts == nil {
		return cachedWorkerActorJWT{}, true, status.Error(codes.Internal, "actor JWT source is not configured")
	}

	attemptCtx := ctx
	if r.attemptTimeout > 0 {
		// One budget for the whole attempt.
		var cancelAttempt, cancelCall context.CancelFunc
		attemptCtx, cancelAttempt = context.WithTimeout(ctx, r.attemptTimeout)
		defer cancelAttempt()
		callCtx, cancelCall = context.WithTimeout(callCtx, r.attemptTimeout)
		defer cancelCall()
	}

	fresh, err := r.jwts.refreshForCSI(attemptCtx, entry.actor, drv.driverName, drv.audience)
	if err != nil {
		if ctx.Err() != nil {
			return cachedWorkerActorJWT{}, true, ctx.Err()
		}
		if isTerminalCSIMintError(err) {
			slog.WarnContext(ctx, "Stopping CSI actor JWT refresh: the actor is no longer on this node",
				slog.String("actor_uid", entry.uid),
				slog.String("driver_name", drv.driverName),
				slog.Any("err", err))
			return cachedWorkerActorJWT{}, true, err
		}
		return cachedWorkerActorJWT{}, false, err
	}
	if !fresh.expiry.After(r.now()) {
		return cachedWorkerActorJWT{}, false, status.Errorf(codes.Internal, "minted CSI actor JWT for driver %q has non-future expire_time %v", drv.driverName, fresh.expiry)
	}

	plugin, err := r.getPlugin(attemptCtx, drv.driverName)
	if err != nil {
		return cachedWorkerActorJWT{}, ctx.Err() != nil, err
	}
	for _, baseReq := range drv.volumes {
		if ctx.Err() != nil {
			return cachedWorkerActorJWT{}, true, ctx.Err()
		}
		req := baseReq
		req.ActorJWT = fresh.jwt
		if err := plugin.RepublishVolume(callCtx, req); err != nil {
			return cachedWorkerActorJWT{}, ctx.Err() != nil, csiTokenPublishError("republish", req.VolumeID, drv.driverName, err)
		}
	}
	return fresh, false, nil
}

// isTerminalCSIMintError reports whether no later mint can succeed: the actor
// has left this node (NotFound) or was deleted and recreated (Aborted). Every
// other error is retried. ate-api-server answers a CsiDriver that is missing,
// lacks actor_token or has another audience with FailedPrecondition or
// InvalidArgument, and recreating the CsiDriver can clear those.
func isTerminalCSIMintError(err error) bool {
	switch status.Code(err) {
	case codes.NotFound, codes.Aborted:
		return true
	default:
		return false
	}
}
