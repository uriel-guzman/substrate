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
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/volume"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type recordingRepublishPlugin struct {
	mu          sync.Mutex
	calls       []volume.MountVolumeRequest
	mountCalls  int
	republishFn func(ctx context.Context, req volume.MountVolumeRequest) error
}

func (p *recordingRepublishPlugin) MountVolume(_ context.Context, _ volume.MountVolumeRequest) error {
	p.mu.Lock()
	p.mountCalls++
	p.mu.Unlock()
	return nil
}

func (p *recordingRepublishPlugin) RepublishVolume(ctx context.Context, req volume.MountVolumeRequest) error {
	p.mu.Lock()
	fn := p.republishFn
	p.calls = append(p.calls, req)
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return nil
}

func (p *recordingRepublishPlugin) UnmountVolume(_ context.Context, _, _ string) error { return nil }
func (p *recordingRepublishPlugin) SupportsVolumeMountGroup() bool                     { return true }

func (p *recordingRepublishPlugin) republishCalls() []volume.MountVolumeRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]volume.MountVolumeRequest, len(p.calls))
	copy(out, p.calls)
	return out
}

func TestCSITokenRefresher_SchedulesAt25PercentRemaining(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var seq int
		minter := &dynamicJWTMinter{
			mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
				seq++
				return fmt.Sprintf("jwt-%d", seq), time.Now().Add(time.Hour), nil
			},
		}
		jwts := newWorkerActorJWTs(minter)
		plugin := &recordingRepublishPlugin{}
		r := newCSITokenRefresher(ctx, jwts, func(_ context.Context, _ string) (volume.VolumePluginWorkerPlane, error) {
			return plugin, nil
		}, withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }))
		defer r.StopAll()

		start := time.Now()
		r.Register(testActor.uid, testActor, []csiMountedDriver{{
			driverName: "auth.csi.example.com",
			audience:   "auth.csi.example.com",
			volumes: []volume.MountVolumeRequest{{
				VolumeID:         "vol-1",
				TargetPath:       "/var/lib/atelet/vol-1",
				VolumeMountGroup: "1000",
				MountOptions:     []string{"ro"},
			}},
			issuedAt: start,
			expiry:   start.Add(time.Hour),
		}})

		// Just before 45m (75% of 1h): no refresh has fired yet.
		time.Sleep(45*time.Minute - time.Second)
		synctest.Wait()
		if got := len(plugin.republishCalls()); got != 0 {
			t.Fatalf("republish calls at 44m59s = %d, want 0", got)
		}

		// At 45m (25% remaining = 15m): first refresh fires.
		time.Sleep(time.Second)
		synctest.Wait()
		calls := plugin.republishCalls()
		if len(calls) != 1 {
			t.Fatalf("republish calls at 45m = %d, want 1", len(calls))
		}
		wantReq := volume.MountVolumeRequest{
			VolumeID:         "vol-1",
			TargetPath:       "/var/lib/atelet/vol-1",
			VolumeMountGroup: "1000",
			MountOptions:     []string{"ro"},
			ActorJWT:         "jwt-1",
		}
		if diff := cmp.Diff(wantReq, calls[0]); diff != "" {
			t.Errorf("RepublishVolume req mismatch (-want +got):\n%s", diff)
		}
		if plugin.mountCalls != 0 {
			t.Errorf("MountVolume called %d times during refresh, want 0", plugin.mountCalls)
		}

		// Next refresh fires 45m after the first (at 90m).
		time.Sleep(45*time.Minute - time.Second)
		synctest.Wait()
		if got := len(plugin.republishCalls()); got != 1 {
			t.Fatalf("republish calls at 89m59s = %d, want 1", got)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		calls = plugin.republishCalls()
		if len(calls) != 2 || calls[1].ActorJWT != "jwt-2" {
			t.Fatalf("republish calls at 90m = %+v, want 2 calls with jwt-2", calls)
		}
	})
}

func TestCSITokenRefresher_JitterBypassesWarmCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var seq int
		minter := &dynamicJWTMinter{
			mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
				seq++
				return fmt.Sprintf("jwt-%d", seq), time.Now().Add(time.Hour), nil
			},
		}
		jwts := newWorkerActorJWTs(minter)
		// Prime cache with initial mount token jwt-1.
		initial, err := jwts.getForCSI(ctx, testActor, "auth.csi.example.com", "api://sts")
		if err != nil {
			t.Fatalf("initial getForCSI: %v", err)
		}

		plugin := &recordingRepublishPlugin{}
		// Max jitter (5% of 1h = 3m) pulls refresh to 42m (18m remaining > 15m cache minRemaining).
		r := newCSITokenRefresher(ctx, jwts, func(_ context.Context, _ string) (volume.VolumePluginWorkerPlane, error) {
			return plugin, nil
		}, withCSIRefresherJitter(func(max time.Duration) time.Duration { return max }))
		defer r.StopAll()

		r.Register(testActor.uid, testActor, []csiMountedDriver{{
			driverName: "auth.csi.example.com",
			audience:   "api://sts",
			volumes:    []volume.MountVolumeRequest{{VolumeID: "vol-1", TargetPath: "/mnt/1"}},
			issuedAt:   initial.issuedAt,
			expiry:     initial.expiry,
		}})

		time.Sleep(42 * time.Minute)
		synctest.Wait()
		calls := plugin.republishCalls()
		if len(calls) != 1 {
			t.Fatalf("republish calls at 42m = %d, want 1", len(calls))
		}
		if calls[0].ActorJWT != "jwt-2" {
			t.Errorf("republish JWT = %q, want fresh jwt-2 (must bypass warm cache)", calls[0].ActorJWT)
		}
	})
}

func TestCSITokenRefresher_WarmCacheHitSchedulesFromOriginalLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		minter := &dynamicJWTMinter{
			mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
				return "jwt-fresh", time.Now().Add(time.Hour), nil
			},
		}
		jwts := newWorkerActorJWTs(minter)
		plugin := &recordingRepublishPlugin{}
		r := newCSITokenRefresher(ctx, jwts, func(_ context.Context, _ string) (volume.VolumePluginWorkerPlane, error) {
			return plugin, nil
		}, withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }))
		defer r.StopAll()

		// Token was issued 30m ago and expires in 30m (original lifetime = 1h).
		// 25% remaining of original lifetime is 15m before expiry, so delay = 15m.
		now := time.Now()
		r.Register(testActor.uid, testActor, []csiMountedDriver{{
			driverName: "auth.csi.example.com",
			audience:   "auth.csi.example.com",
			volumes:    []volume.MountVolumeRequest{{VolumeID: "vol-1", TargetPath: "/mnt/1"}},
			issuedAt:   now.Add(-30 * time.Minute),
			expiry:     now.Add(30 * time.Minute),
		}})

		time.Sleep(15*time.Minute - time.Second)
		synctest.Wait()
		if got := len(plugin.republishCalls()); got != 0 {
			t.Fatalf("republish calls at 14m59s = %d, want 0", got)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := len(plugin.republishCalls()); got != 1 {
			t.Fatalf("republish calls at 15m = %d, want 1", got)
		}
	})
}

func TestCSITokenRefresher_MultiVolumeSingleMint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		minter := &dynamicJWTMinter{
			mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
				return "jwt-shared", time.Now().Add(time.Hour), nil
			},
		}
		jwts := newWorkerActorJWTs(minter)
		plugin := &recordingRepublishPlugin{}
		r := newCSITokenRefresher(ctx, jwts, func(_ context.Context, _ string) (volume.VolumePluginWorkerPlane, error) {
			return plugin, nil
		}, withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }))
		defer r.StopAll()

		start := time.Now()
		r.Register(testActor.uid, testActor, []csiMountedDriver{{
			driverName: "auth.csi.example.com",
			audience:   "auth.csi.example.com",
			volumes: []volume.MountVolumeRequest{
				{VolumeID: "vol-1", TargetPath: "/mnt/1"},
				{VolumeID: "vol-2", TargetPath: "/mnt/2"},
			},
			issuedAt: start,
			expiry:   start.Add(time.Hour),
		}})

		time.Sleep(45 * time.Minute)
		synctest.Wait()
		if got := len(minter.requests()); got != 1 {
			t.Fatalf("mint count = %d, want 1 for both volumes", got)
		}
		calls := plugin.republishCalls()
		if len(calls) != 2 {
			t.Fatalf("republish calls = %d, want 2", len(calls))
		}
		if calls[0].VolumeID != "vol-1" || calls[1].VolumeID != "vol-2" || calls[0].ActorJWT != "jwt-shared" || calls[1].ActorJWT != "jwt-shared" {
			t.Errorf("unexpected republish calls: %+v", calls)
		}
	})
}

func TestCSITokenRefresher_TransientErrorRetriesThenRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var attempts int
		minter := &dynamicJWTMinter{
			mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
				attempts++
				if attempts <= 2 {
					return "", time.Time{}, status.Error(codes.Unavailable, "api server restarting")
				}
				return "jwt-recovered", time.Now().Add(time.Hour), nil
			},
		}
		jwts := newWorkerActorJWTs(minter)
		plugin := &recordingRepublishPlugin{}
		r := newCSITokenRefresher(ctx, jwts, func(_ context.Context, _ string) (volume.VolumePluginWorkerPlane, error) {
			return plugin, nil
		}, withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }))
		defer r.StopAll()

		start := time.Now()
		r.Register(testActor.uid, testActor, []csiMountedDriver{{
			driverName: "auth.csi.example.com",
			audience:   "auth.csi.example.com",
			volumes:    []volume.MountVolumeRequest{{VolumeID: "vol-1", TargetPath: "/mnt/1"}},
			issuedAt:   start,
			expiry:     start.Add(time.Hour),
		}})

		// Attempt 1 at 45m fails transiently -> retries after 5s.
		time.Sleep(45 * time.Minute)
		synctest.Wait()
		if len(minter.requests()) != 1 || len(plugin.republishCalls()) != 0 {
			t.Fatalf("after 1st failure: mints=%d republishes=%d", len(minter.requests()), len(plugin.republishCalls()))
		}

		// Attempt 2 at +5s fails transiently -> retries after 10s.
		time.Sleep(csiTokenRefreshRetryBase)
		synctest.Wait()
		if len(minter.requests()) != 2 || len(plugin.republishCalls()) != 0 {
			t.Fatalf("after 2nd failure: mints=%d republishes=%d", len(minter.requests()), len(plugin.republishCalls()))
		}

		// Attempt 3 at +10s succeeds.
		time.Sleep(2 * csiTokenRefreshRetryBase)
		synctest.Wait()
		calls := plugin.republishCalls()
		if len(minter.requests()) != 3 || len(calls) != 1 || calls[0].ActorJWT != "jwt-recovered" {
			t.Fatalf("after recovery: mints=%d republishes=%+v", len(minter.requests()), calls)
		}
	})
}

func TestCSITokenRefresher_TerminalErrorStopsLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		minter := &dynamicJWTMinter{
			mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
				return "", time.Time{}, status.Error(codes.FailedPrecondition, "actor has no bound volumes")
			},
		}
		jwts := newWorkerActorJWTs(minter)
		plugin := &recordingRepublishPlugin{}
		r := newCSITokenRefresher(ctx, jwts, func(_ context.Context, _ string) (volume.VolumePluginWorkerPlane, error) {
			return plugin, nil
		}, withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }))
		defer r.StopAll()

		start := time.Now()
		r.Register(testActor.uid, testActor, []csiMountedDriver{{
			driverName: "auth.csi.example.com",
			audience:   "auth.csi.example.com",
			volumes:    []volume.MountVolumeRequest{{VolumeID: "vol-1", TargetPath: "/mnt/1"}},
			issuedAt:   start,
			expiry:     start.Add(time.Hour),
		}})

		time.Sleep(45 * time.Minute)
		synctest.Wait()
		if len(minter.requests()) != 1 {
			t.Fatalf("mint count after terminal error = %d, want 1", len(minter.requests()))
		}

		// Advancing hours further must never retry.
		time.Sleep(3 * time.Hour)
		synctest.Wait()
		if len(minter.requests()) != 1 || len(plugin.republishCalls()) != 0 {
			t.Fatalf("terminal error unexpectedly retried: mints=%d republishes=%d", len(minter.requests()), len(plugin.republishCalls()))
		}
	})
}

func TestCSITokenRefresher_DeregisterRaceSafety(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	minter := &dynamicJWTMinter{
		mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
			return "jwt-inflight", time.Now().Add(time.Hour), nil
		},
	}
	jwts := newWorkerActorJWTs(minter)

	inFlight := make(chan struct{})
	cancelObserved := make(chan struct{})
	releaseRepublish := make(chan struct{})

	plugin := &recordingRepublishPlugin{
		republishFn: func(rctx context.Context, _ volume.MountVolumeRequest) error {
			close(inFlight)
			<-rctx.Done()
			close(cancelObserved)
			<-releaseRepublish
			return rctx.Err()
		},
	}
	otherPlugin := &recordingRepublishPlugin{}
	r := newCSITokenRefresher(ctx, jwts, func(_ context.Context, driverName string) (volume.VolumePluginWorkerPlane, error) {
		if driverName == "other.csi.example.com" {
			return otherPlugin, nil
		}
		return plugin, nil
	}, withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }))
	defer r.StopAll()

	// Expiry already reached so refresh fires immediately without sleeping.
	now := time.Now()
	r.Register(testActor.uid, testActor, []csiMountedDriver{{
		driverName: "auth.csi.example.com",
		audience:   "auth.csi.example.com",
		volumes: []volume.MountVolumeRequest{
			{VolumeID: "vol-1", TargetPath: "/mnt/1"},
			{VolumeID: "vol-2", TargetPath: "/mnt/2"},
		},
		issuedAt: now.Add(-time.Hour),
		expiry:   now,
	}})

	otherActor := actorRef{atespace: "ate-demo", name: "other", uid: "other-actor-uid"}
	r.Register(otherActor.uid, otherActor, []csiMountedDriver{{
		driverName: "other.csi.example.com",
		audience:   "other.csi.example.com",
		volumes:    []volume.MountVolumeRequest{{VolumeID: "vol-other", TargetPath: "/mnt/other"}},
		issuedAt:   now,
		expiry:     now.Add(time.Hour),
	}})

	// Wait until vol-1 RepublishVolume is in flight.
	<-inFlight

	// Deregistering a different actor must not block on testActor's mutex.
	r.Deregister(otherActor.uid)

	// Deregister(testActor.uid) must cancel the in-flight RPC context and block
	// on the per-actor mutex until RepublishVolume finishes.
	deregisterDone := make(chan struct{})
	go func() {
		defer close(deregisterDone)
		r.Deregister(testActor.uid)
	}()

	// stopEntry calls entry.cancel() before acquiring entry.mu, so
	// cancelObserved guarantees Deregister is actively waiting on entry.mu.
	<-cancelObserved
	select {
	case <-deregisterDone:
		t.Fatal("Deregister returned while RepublishVolume was still in flight")
	default:
	}

	// Releasing RepublishVolume allows Deregister to complete cleanly.
	close(releaseRepublish)
	<-deregisterDone

	// vol-2 must NOT have been republished after Deregister returned.
	if got := len(plugin.republishCalls()); got != 1 {
		t.Fatalf("republish calls = %d, want 1 (vol-2 must not run after Deregister)", got)
	}
}

func TestCSITokenRefresher_DeregisterOwnedAndSupersede(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var seq int
		minter := &dynamicJWTMinter{
			mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
				seq++
				return fmt.Sprintf("jwt-%d", seq), time.Now().Add(time.Hour), nil
			},
		}
		jwts := newWorkerActorJWTs(minter)
		plugin := &recordingRepublishPlugin{}
		r := newCSITokenRefresher(ctx, jwts, func(_ context.Context, _ string) (volume.VolumePluginWorkerPlane, error) {
			return plugin, nil
		}, withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }))
		defer r.StopAll()

		start := time.Now()
		first := r.Register(testActor.uid, testActor, []csiMountedDriver{{
			driverName: "auth.csi.example.com",
			audience:   "auth.csi.example.com",
			volumes:    []volume.MountVolumeRequest{{VolumeID: "vol-old", TargetPath: "/mnt/old"}},
			issuedAt:   start,
			expiry:     start.Add(time.Hour),
		}})
		second := r.Register(testActor.uid, testActor, []csiMountedDriver{{
			driverName: "auth.csi.example.com",
			audience:   "auth.csi.example.com",
			volumes:    []volume.MountVolumeRequest{{VolumeID: "vol-new", TargetPath: "/mnt/new"}},
			issuedAt:   start,
			expiry:     start.Add(time.Hour),
		}})

		// Stale DeregisterOwned(first) must NOT stop second.
		r.DeregisterOwned(first)
		time.Sleep(45 * time.Minute)
		synctest.Wait()
		calls := plugin.republishCalls()
		if len(calls) != 1 || calls[0].VolumeID != "vol-new" {
			t.Fatalf("republish calls = %+v, want only vol-new from active registration", calls)
		}

		// DeregisterOwned(second) stops it cleanly.
		r.DeregisterOwned(second)
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if len(plugin.republishCalls()) != 1 {
			t.Fatalf("republish calls after DeregisterOwned(second) = %d, want 1", len(plugin.republishCalls()))
		}
	})
}
