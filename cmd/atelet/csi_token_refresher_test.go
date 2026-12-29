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
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/atelet/internal/snapshottracker"
	"go.ate.dev/substrate/internal/proto/ateletpb"
	"go.ate.dev/substrate/internal/volume"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/utils/clock"
)

type recordingRepublishPlugin struct {
	mu           sync.Mutex
	calls        []volume.MountVolumeRequest
	mountCalls   int
	unmountCalls int
	republishFn  func(ctx context.Context, req volume.MountVolumeRequest) error
	unmountFn    func(ctx context.Context, volumeID, targetPath string) error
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

func (p *recordingRepublishPlugin) UnmountVolume(ctx context.Context, volumeID, targetPath string) error {
	p.mu.Lock()
	p.unmountCalls++
	fn := p.unmountFn
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, volumeID, targetPath)
	}
	return nil
}

func (p *recordingRepublishPlugin) SupportsVolumeMountGroup() bool { return true }

func (p *recordingRepublishPlugin) mountCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mountCalls
}

func (p *recordingRepublishPlugin) unmountCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.unmountCalls
}

func (r *csiTokenRefresher) hasActor(uid string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.actors[uid]
	return ok
}

func (p *recordingRepublishPlugin) republishCalls() []volume.MountVolumeRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]volume.MountVolumeRequest(nil), p.calls...)
}

func newSeqJWTMinter(ttl time.Duration) *dynamicJWTMinter {
	var seq int
	return &dynamicJWTMinter{
		mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
			seq++
			return fmt.Sprintf("jwt-%d", seq), time.Now().Add(ttl), nil
		},
	}
}

func newTestRefresher(ctx context.Context, jwts *workerActorJWTs, plugin volume.VolumePluginWorkerPlane, opts ...csiTokenRefresherOption) *csiTokenRefresher {
	allOpts := append([]csiTokenRefresherOption{withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 })}, opts...)
	return newCSITokenRefresher(ctx, jwts, func(_ context.Context, _ string) (volume.VolumePluginWorkerPlane, error) {
		return plugin, nil
	}, allOpts...)
}

func testMountedDriver(driverName, volID string, issuedAt, expiry time.Time) csiMountedDriver {
	return csiMountedDriver{
		driverName: driverName,
		audience:   driverName,
		volumes:    []volume.MountVolumeRequest{{VolumeID: volID, TargetPath: "/mnt/" + volID}},
		issuedAt:   issuedAt,
		expiry:     expiry,
	}
}

func TestCSITokenRefresher_SchedulesAt25PercentRemaining(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		plugin := &recordingRepublishPlugin{}
		r := newTestRefresher(ctx, newWorkerActorJWTs(newSeqJWTMinter(time.Hour)), plugin)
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

		time.Sleep(45*time.Minute - time.Second)
		synctest.Wait()
		if got := len(plugin.republishCalls()); got != 0 {
			t.Fatalf("republish calls at 44m59s = %d, want 0", got)
		}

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
		if plugin.mountCount() != 0 {
			t.Errorf("MountVolume called %d times during refresh, want 0", plugin.mountCalls)
		}

		time.Sleep(45 * time.Minute)
		synctest.Wait()
		calls = plugin.republishCalls()
		if len(calls) != 2 || calls[1].ActorJWT != "jwt-2" {
			t.Fatalf("republish calls at 90m = %+v, want 2 calls with jwt-2", calls)
		}
	})
}

func TestCSITokenRefresher_JitterBypassesWarmCacheAndOriginalLifetime(t *testing.T) {
	t.Run("jitter bypasses warm cache", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			minter := newSeqJWTMinter(time.Hour)
			jwts := newWorkerActorJWTs(minter)
			initial, err := jwts.getForCSI(ctx, testActor, "auth.csi.example.com", "api://sts", []string{"vol-1"})
			if err != nil {
				t.Fatalf("initial getForCSI: %v", err)
			}

			plugin := &recordingRepublishPlugin{}
			// Max jitter (5% of 1h = 3m) fires at 42m (18m remaining > 15m cache minRemaining).
			r := newTestRefresher(ctx, jwts, plugin, withCSIRefresherJitter(func(max time.Duration) time.Duration { return max }))
			defer r.StopAll()

			drv := testMountedDriver("auth.csi.example.com", "vol-1", initial.issuedAt, initial.expiry)
			drv.audience = "api://sts"
			r.Register(testActor.uid, testActor, []csiMountedDriver{drv})

			time.Sleep(42 * time.Minute)
			synctest.Wait()
			calls := plugin.republishCalls()
			if len(calls) != 1 || calls[0].ActorJWT != "jwt-2" {
				t.Fatalf("republish calls at 42m = %+v, want single call with fresh jwt-2", calls)
			}
			reqs := minter.requests()
			if len(reqs) != 2 || len(reqs[1].GetVolumeIds()) != 1 || reqs[1].GetVolumeIds()[0] != "vol-1" {
				t.Fatalf("refresh mint volume_ids = %v, want [vol-1]", reqs[len(reqs)-1].GetVolumeIds())
			}
		})
	})

	t.Run("warm cache hit schedules from original lifetime", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			plugin := &recordingRepublishPlugin{}
			r := newTestRefresher(ctx, newWorkerActorJWTs(newSeqJWTMinter(time.Hour)), plugin)
			defer r.StopAll()

			// Issued 30m ago, expires in 30m (1h lifetime) -> 25% remaining is 15m from now.
			now := time.Now()
			r.Register(testActor.uid, testActor, []csiMountedDriver{
				testMountedDriver("auth.csi.example.com", "vol-1", now.Add(-30*time.Minute), now.Add(30*time.Minute)),
			})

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
	})
}

func TestCSITokenRefresher_MultiVolumeSingleMint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		minter := newSeqJWTMinter(time.Hour)
		plugin := &recordingRepublishPlugin{}
		r := newTestRefresher(ctx, newWorkerActorJWTs(minter), plugin)
		defer r.StopAll()

		start := time.Now()
		drv := testMountedDriver("auth.csi.example.com", "vol-1", start, start.Add(time.Hour))
		drv.volumes = append(drv.volumes, volume.MountVolumeRequest{VolumeID: "vol-2", TargetPath: "/mnt/vol-2"})
		r.Register(testActor.uid, testActor, []csiMountedDriver{drv})

		time.Sleep(45 * time.Minute)
		synctest.Wait()
		if got := len(minter.requests()); got != 1 {
			t.Fatalf("mint count = %d, want 1 for both volumes", got)
		}
		calls := plugin.republishCalls()
		if len(calls) != 2 || calls[0].VolumeID != "vol-1" || calls[1].VolumeID != "vol-2" || calls[0].ActorJWT != "jwt-1" || calls[1].ActorJWT != "jwt-1" {
			t.Fatalf("unexpected republish calls: %+v", calls)
		}
	})
}

func TestCSITokenRefresher_ConcurrentMultiDriverNoBlocking(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	minter := &dynamicJWTMinter{
		mint: func(in *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
			return "jwt-" + strings.Join(in.GetVolumeIds(), ","), time.Now().Add(time.Hour), nil
		},
	}
	slowStarted, releaseSlow, fastDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	slowPlugin := &recordingRepublishPlugin{
		republishFn: func(_ context.Context, _ volume.MountVolumeRequest) error {
			close(slowStarted)
			<-releaseSlow
			return nil
		},
	}
	fastPlugin := &recordingRepublishPlugin{
		republishFn: func(_ context.Context, _ volume.MountVolumeRequest) error {
			select {
			case <-fastDone:
			default:
				close(fastDone)
			}
			return nil
		},
	}
	r := newCSITokenRefresher(ctx, newWorkerActorJWTs(minter), func(_ context.Context, driverName string) (volume.VolumePluginWorkerPlane, error) {
		if driverName == "slow.csi.example.com" {
			return slowPlugin, nil
		}
		return fastPlugin, nil
	}, withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }))
	defer r.StopAll()

	now := time.Now()
	r.Register(testActor.uid, testActor, []csiMountedDriver{
		testMountedDriver("slow.csi.example.com", "vol-slow", now.Add(-time.Hour), now),
		testMountedDriver("fast.csi.example.com", "vol-fast", now.Add(-time.Hour), now),
	})

	<-slowStarted
	select {
	case <-fastDone:
	case <-time.After(5 * time.Second):
		close(releaseSlow)
		t.Fatal("fast driver blocked on slow driver for the same actor")
	}
	close(releaseSlow)
}

func TestCSITokenRefresher_RetryTimeoutAndTerminalStop(t *testing.T) {
	t.Run("transient error retries with backoff then recovers", func(t *testing.T) {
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
			plugin := &recordingRepublishPlugin{}
			r := newTestRefresher(ctx, newWorkerActorJWTs(minter), plugin)
			defer r.StopAll()

			start := time.Now()
			r.Register(testActor.uid, testActor, []csiMountedDriver{
				testMountedDriver("auth.csi.example.com", "vol-1", start, start.Add(time.Hour)),
			})

			time.Sleep(45 * time.Minute)
			synctest.Wait()
			if len(minter.requests()) != 1 || len(plugin.republishCalls()) != 0 {
				t.Fatalf("after 1st failure: mints=%d republishes=%d", len(minter.requests()), len(plugin.republishCalls()))
			}
			time.Sleep(csiTokenRefreshRetryBase)
			synctest.Wait()
			if len(minter.requests()) != 2 || len(plugin.republishCalls()) != 0 {
				t.Fatalf("after 2nd failure: mints=%d republishes=%d", len(minter.requests()), len(plugin.republishCalls()))
			}
			time.Sleep(2 * csiTokenRefreshRetryBase)
			synctest.Wait()
			calls := plugin.republishCalls()
			if len(minter.requests()) != 3 || len(calls) != 1 || calls[0].ActorJWT != "jwt-recovered" {
				t.Fatalf("after recovery: mints=%d republishes=%+v", len(minter.requests()), calls)
			}
		})
	})

	t.Run("stalled RepublishVolume hits attempt timeout and retries", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var attempt int
			plugin := &recordingRepublishPlugin{
				republishFn: func(rctx context.Context, _ volume.MountVolumeRequest) error {
					attempt++
					if attempt == 1 {
						<-rctx.Done()
						return rctx.Err()
					}
					return nil
				},
			}
			r := newTestRefresher(ctx, newWorkerActorJWTs(newSeqJWTMinter(time.Hour)), plugin)
			defer r.StopAll()

			start := time.Now()
			r.Register(testActor.uid, testActor, []csiMountedDriver{
				testMountedDriver("auth.csi.example.com", "vol-1", start, start.Add(time.Hour)),
			})

			time.Sleep(45*time.Minute + csiTokenRefreshAttemptTimeout + csiTokenRefreshRetryBase)
			synctest.Wait()
			calls := plugin.republishCalls()
			if len(calls) != 2 || calls[1].ActorJWT != "jwt-2" {
				t.Fatalf("republish calls after timeout retry = %+v, want 2 calls with jwt-2", calls)
			}
		})
	})

	t.Run("retry backoff doubles up to a one-minute cap", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			minter := &dynamicJWTMinter{
				mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
					return "", time.Time{}, status.Error(codes.Unavailable, "api server down")
				},
			}
			r := newTestRefresher(ctx, newWorkerActorJWTs(minter), &recordingRepublishPlugin{})
			defer r.StopAll()

			start := time.Now()
			r.Register(testActor.uid, testActor, []csiMountedDriver{
				testMountedDriver("auth.csi.example.com", "vol-1", start, start.Add(time.Hour)),
			})

			// The first attempt is at 45m. Each step waits and gives the mint
			// attempts expected by then: retries after 5s, 10s, 20s and 40s,
			// then every 60s.
			for _, step := range []struct {
				wait      time.Duration
				wantMints int
			}{
				{45 * time.Minute, 1},
				{5 * time.Second, 2},
				{5 * time.Second, 2},
				{5 * time.Second, 3},
				{20 * time.Second, 4},
				{40 * time.Second, 5},
				{60 * time.Second, 6},
				{60 * time.Second, 7},
			} {
				time.Sleep(step.wait)
				synctest.Wait()
				if got := len(minter.requests()); got != step.wantMints {
					t.Fatalf("mints %v after start = %d, want %d", time.Since(start), got, step.wantMints)
				}
			}
		})
	})

	// Transient errors and codes mapped to Internal are retried until recovery.
	for _, code := range []codes.Code{codes.DeadlineExceeded, codes.Internal, codes.InvalidArgument} {
		t.Run(code.String()+" from the mint is retried until it clears", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				var attempts int
				minter := &dynamicJWTMinter{
					mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
						attempts++
						if attempts <= 2 {
							return "", time.Time{}, status.Error(code, "CsiDriver not usable")
						}
						return "jwt-recovered", time.Now().Add(time.Hour), nil
					},
				}
				plugin := &recordingRepublishPlugin{}
				r := newTestRefresher(ctx, newWorkerActorJWTs(minter), plugin)
				defer r.StopAll()

				start := time.Now()
				r.Register(testActor.uid, testActor, []csiMountedDriver{
					testMountedDriver("auth.csi.example.com", "vol-1", start, start.Add(time.Hour)),
				})

				time.Sleep(45*time.Minute + 3*csiTokenRefreshRetryBase)
				synctest.Wait()
				calls := plugin.republishCalls()
				if len(minter.requests()) != 3 || len(calls) != 1 || calls[0].ActorJWT != "jwt-recovered" {
					t.Fatalf("after the error cleared: mints=%d republishes=%+v, want 3 mints and one republish with jwt-recovered", len(minter.requests()), calls)
				}
			})
		})
	}

	// Permanent rejections (actor gone/recreated or unbound volume IDs) map to
	// FailedPrecondition in workerActorJWTs and stop the loop.
	for _, code := range []codes.Code{codes.NotFound, codes.Aborted, codes.FailedPrecondition} {
		t.Run(code.String()+" from the mint stops the loop", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				minter := &dynamicJWTMinter{
					mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
						return "", time.Time{}, status.Error(code, "actor not found")
					},
				}
				plugin := &recordingRepublishPlugin{}
				r := newTestRefresher(ctx, newWorkerActorJWTs(minter), plugin)
				defer r.StopAll()

				start := time.Now()
				r.Register(testActor.uid, testActor, []csiMountedDriver{
					testMountedDriver("auth.csi.example.com", "vol-1", start, start.Add(time.Hour)),
				})

				time.Sleep(45*time.Minute + 3*time.Hour)
				synctest.Wait()
				if len(minter.requests()) != 1 || len(plugin.republishCalls()) != 0 {
					t.Fatalf("mints=%d republishes=%d after %v, want one mint and no retry", len(minter.requests()), len(plugin.republishCalls()), code)
				}
				if r.hasActor(testActor.uid) {
					t.Fatalf("actor registration remained in map after terminal %v", code)
				}
			})
		})
	}
}

// A driver may quote its request in an error, and the refresh loop logs the
// error.
func TestCSITokenRefresher_RepublishErrorKeepsJWTOutOfLog(t *testing.T) {
	logs := captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		plugin := &recordingRepublishPlugin{
			republishFn: func(_ context.Context, req volume.MountVolumeRequest) error {
				return status.Errorf(codes.InvalidArgument, "rejected secrets %q", req.ActorJWT)
			},
		}
		r := newTestRefresher(ctx, newWorkerActorJWTs(newSeqJWTMinter(time.Hour)), plugin)
		now := time.Now()
		r.Register(testActor.uid, testActor, []csiMountedDriver{
			testMountedDriver("auth.csi.example.com", "vol-1", now.Add(-time.Hour), now),
		})
		synctest.Wait()
		// The loop has exited before the log is read.
		r.StopAll()

		if got := len(plugin.republishCalls()); got != 1 {
			t.Fatalf("republish calls = %d, want 1", got)
		}
		out := logs.String()
		if !strings.Contains(out, "Failed to refresh CSI actor JWT") || !strings.Contains(out, "InvalidArgument") {
			t.Errorf("log = %q, want the failed refresh with the driver's code", out)
		}
		if strings.Contains(out, "jwt-1") {
			t.Errorf("log quotes the JWT: %q", out)
		}
	})
}

// A lifecycle RPC unmounts right after Deregister. Deregister lets a
// RepublishVolume in flight finish, since a driver may refuse to unpublish a
// volume it is still publishing, and starts no other.
func TestCSITokenRefresher_DeregisterWaitsForRepublishInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		release := make(chan struct{})
		var canceledInFlight bool
		plugin := &recordingRepublishPlugin{
			republishFn: func(rctx context.Context, _ volume.MountVolumeRequest) error {
				<-release
				canceledInFlight = rctx.Err() != nil
				return rctx.Err()
			},
		}
		otherPlugin := &recordingRepublishPlugin{}
		r := newCSITokenRefresher(ctx, newWorkerActorJWTs(newSeqJWTMinter(time.Hour)), func(_ context.Context, driverName string) (volume.VolumePluginWorkerPlane, error) {
			if driverName == "other.csi.example.com" {
				return otherPlugin, nil
			}
			return plugin, nil
		}, withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }))
		defer r.StopAll()

		// The token has expired, so the refresh of vol-1 and vol-2 is due at once.
		now := time.Now()
		drv := testMountedDriver("auth.csi.example.com", "vol-1", now.Add(-time.Hour), now)
		drv.volumes = append(drv.volumes, volume.MountVolumeRequest{VolumeID: "vol-2", TargetPath: "/mnt/vol-2"})
		r.Register(testActor.uid, testActor, []csiMountedDriver{drv})

		otherActor := actorRef{atespace: "ate-demo", name: "other", uid: "other-actor-uid"}
		r.Register(otherActor.uid, otherActor, []csiMountedDriver{
			testMountedDriver("other.csi.example.com", "vol-other", now, now.Add(time.Hour)),
		})

		synctest.Wait()
		if got := len(plugin.republishCalls()); got != 1 {
			t.Fatalf("republish calls in flight = %d, want 1", got)
		}
		// Another actor is not held up.
		r.Deregister(otherActor.uid)

		deregistered := false
		go func() {
			r.Deregister(testActor.uid)
			deregistered = true
		}()
		synctest.Wait()
		if deregistered {
			t.Fatal("Deregister returned while RepublishVolume was in flight")
		}

		close(release)
		synctest.Wait()
		if !deregistered {
			t.Fatal("Deregister did not return after RepublishVolume finished")
		}
		if canceledInFlight {
			t.Error("Deregister canceled the RepublishVolume in flight")
		}
		if got := len(plugin.republishCalls()); got != 1 {
			t.Fatalf("republish calls = %d, want 1 (vol-2 must not start after Deregister)", got)
		}
	})
}

// StopAll runs when atelet shuts down. Nothing unmounts afterwards, so it
// cancels a RepublishVolume in flight and does not wait out its timeout.
func TestCSITokenRefresher_StopAllCancelsRepublishInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		plugin := &recordingRepublishPlugin{
			republishFn: func(rctx context.Context, _ volume.MountVolumeRequest) error {
				<-rctx.Done()
				return rctx.Err()
			},
		}
		r := newTestRefresher(ctx, newWorkerActorJWTs(newSeqJWTMinter(time.Hour)), plugin)
		now := time.Now()
		r.Register(testActor.uid, testActor, []csiMountedDriver{
			testMountedDriver("auth.csi.example.com", "vol-1", now.Add(-time.Hour), now),
		})
		synctest.Wait()

		start := time.Now()
		r.StopAll()
		if waited := time.Since(start); waited != 0 {
			t.Errorf("StopAll waited %v for the RepublishVolume in flight, want 0", waited)
		}
	})
}

func TestCSITokenRefresher_DeregisterOwnedAndSupersede(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		plugin := &recordingRepublishPlugin{}
		r := newTestRefresher(ctx, newWorkerActorJWTs(newSeqJWTMinter(time.Hour)), plugin)
		defer r.StopAll()

		start := time.Now()
		first := r.Register(testActor.uid, testActor, []csiMountedDriver{
			testMountedDriver("auth.csi.example.com", "vol-old", start, start.Add(time.Hour)),
		})
		second := r.Register(testActor.uid, testActor, []csiMountedDriver{
			testMountedDriver("auth.csi.example.com", "vol-new", start, start.Add(time.Hour)),
		})

		r.DeregisterOwned(first)
		time.Sleep(45 * time.Minute)
		synctest.Wait()
		calls := plugin.republishCalls()
		if len(calls) != 1 || calls[0].VolumeID != "vol-new" {
			t.Fatalf("republish calls = %+v, want only vol-new from active registration", calls)
		}

		r.DeregisterOwned(second)
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if len(plugin.republishCalls()) != 1 {
			t.Fatalf("republish calls after DeregisterOwned(second) = %d, want 1", len(plugin.republishCalls()))
		}
	})
}

func TestCSITokenRefresher_PartialRepublishFailureRefreshesSiblingsAndRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var failVol1 atomic.Bool
		failVol1.Store(true)
		plugin := &recordingRepublishPlugin{
			republishFn: func(_ context.Context, req volume.MountVolumeRequest) error {
				if req.VolumeID == "vol-1" && failVol1.Load() {
					return status.Error(codes.InvalidArgument, "bad mount")
				}
				return nil
			},
		}
		r := newTestRefresher(ctx, newWorkerActorJWTs(newSeqJWTMinter(time.Hour)), plugin)
		defer r.StopAll()

		now := time.Now()
		drv := testMountedDriver("auth.csi.example.com", "vol-1", now.Add(-time.Hour), now)
		drv.volumes = append(drv.volumes, volume.MountVolumeRequest{VolumeID: "vol-2", TargetPath: "/mnt/vol-2"})
		r.Register(testActor.uid, testActor, []csiMountedDriver{drv})

		synctest.Wait()
		calls := plugin.republishCalls()
		if len(calls) != 2 || calls[0].VolumeID != "vol-1" || calls[1].VolumeID != "vol-2" || calls[1].ActorJWT != "jwt-1" {
			t.Fatalf("first attempt calls = %+v, want vol-1 and vol-2 with jwt-1", calls)
		}

		failVol1.Store(false)
		time.Sleep(csiTokenRefreshRetryBase)
		synctest.Wait()
		calls = plugin.republishCalls()
		if len(calls) != 4 || calls[2].VolumeID != "vol-1" || calls[2].ActorJWT != "jwt-2" || calls[3].VolumeID != "vol-2" || calls[3].ActorJWT != "jwt-2" {
			t.Fatalf("retry calls = %+v, want both volumes retried with jwt-2", calls)
		}
	})
}

func TestCSITokenRefresher_StopAllUnblocksSupersedingRegister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		plugin := &recordingRepublishPlugin{
			republishFn: func(rctx context.Context, _ volume.MountVolumeRequest) error {
				<-rctx.Done()
				return rctx.Err()
			},
		}
		r := newTestRefresher(ctx, newWorkerActorJWTs(newSeqJWTMinter(time.Hour)), plugin)
		now := time.Now()
		r.Register(testActor.uid, testActor, []csiMountedDriver{
			testMountedDriver("auth.csi.example.com", "vol-old", now.Add(-time.Hour), now),
		})
		synctest.Wait()

		regDone := false
		go func() {
			r.Register(testActor.uid, testActor, []csiMountedDriver{
				testMountedDriver("auth.csi.example.com", "vol-new", now, now.Add(time.Hour)),
			})
			regDone = true
		}()
		synctest.Wait()
		if regDone {
			t.Fatal("superseding Register returned while prior RepublishVolume was blocked")
		}

		start := time.Now()
		r.StopAll()
		synctest.Wait()
		if waited := time.Since(start); waited != 0 {
			t.Errorf("StopAll waited %v while Register was superseding a blocked entry, want 0", waited)
		}
		if !regDone {
			t.Fatal("superseding Register did not return after StopAll")
		}
	})
}

func TestCSITokenRefresher_SkipsEmptyDriversAndMaxJitter(t *testing.T) {
	r := newCSITokenRefresher(t.Context(), nil, nil)
	defer r.StopAll()
	if got := r.jitter(math.MaxInt64); got < 0 {
		t.Fatalf("jitter(MaxInt64) = %v, want non-negative", got)
	}
	if reg := r.Register(testActor.uid, testActor, []csiMountedDriver{{driverName: "empty.csi.example.com", audience: "https://a.example.com"}}); reg != nil {
		t.Fatalf("Register with only empty-volume driver = %p, want nil", reg)
	}
	if r.hasActor(testActor.uid) {
		t.Fatal("Register with only empty-volume driver stored an actor entry")
	}
}

func TestCSITokenRefresher_LifecycleWiring(t *testing.T) {
	const driverName = "auth.csi.example.com"
	newFixture := func(t *testing.T, plugin *recordingRepublishPlugin, worker *fakeWorker) (*Atelet, *ateletpb.WorkloadSpec, *sandboxAssetsRecord) {
		t.Helper()
		useTempNodeDirs(t)
		serveFakeWorker(t, worker)
		host := imageVolumeTestRegistry(t)
		pinnedImage := pushTestImage(t, host+"/actor:v1", singleFileLayer(t, "bin/app", "app"))
		release := newGVisorTestRelease(t)
		s := newPluginHerder(t, &recordingObjectStorage{})
		s.workerDialer = newWorkerDialer(1)
		s.imageCache = newImageVolumeStore(t)
		s.sandboxAssetCache = newTestAssetCache(t)
		s.anonGCSClient = fakeObjectStorage{data: release.tarball}
		s.systemInfoVolumes = newSystemInfoVolumeRefresher(nil, nil)
		s.volumePlugins = map[string]volume.VolumePluginWorkerPlane{driverName: plugin}
		s.workerActorJWTs = newWorkerActorJWTs(newSeqJWTMinter(time.Hour))
		s.csiTokenRefresher = newCSITokenRefresher(t.Context(), s.workerActorJWTs, s.getPlugin)
		t.Cleanup(s.csiTokenRefresher.StopAll)
		s.snapshots = snapshottracker.New(t.Context(), &trackerStore{s: s}, clock.RealClock{})
		rec := testSandboxRecord(release)
		advertiseRuntime(t, s, rec)
		spec := &ateletpb.WorkloadSpec{
			Containers: []*ateletpb.Container{{Name: "app", Image: pinnedImage, Command: []string{"/bin/app"}}},
			Volumes: []*ateletpb.Volume{{
				Name: "data",
				External: &ateletpb.ExternalVolumeSource{
					DriverName:         driverName,
					StorageVolumeId:    "vol-1",
					ActorTokenAudience: "https://auth.example.com",
				},
			}},
		}
		return s, spec, rec
	}

	t.Run("Run failure deregisters owned entry", func(t *testing.T) {
		plugin := &recordingRepublishPlugin{}
		worker := &fakeWorker{runErr: status.Error(codes.Canceled, "run failed")}
		s, spec, rec := newFixture(t, plugin, worker)
		_, err := s.Run(t.Context(), &ateletpb.RunRequest{
			Atespace: "ate-demo", ActorName: "counter", ActorUid: pluginActorUID,
			WorkerPodUid: pluginWorkerPodUID, SandboxRuntime: runtimeFor(t, rec), Spec: spec,
		})
		if status.Code(err) != codes.Canceled {
			t.Fatalf("Run = %v, want Canceled", err)
		}
		if plugin.mountCount() != 1 {
			t.Fatalf("MountVolume calls = %d, want 1", plugin.mountCount())
		}
		if s.csiTokenRefresher.hasActor(pluginActorUID) {
			t.Fatal("failed Run left CSI token registration active")
		}
	})

	t.Run("Checkpoint and committed retry deregister before unmount", func(t *testing.T) {
		plugin := &recordingRepublishPlugin{}
		worker := &fakeWorker{snapshotFiles: map[string]string{"checkpoint.img": "guest-memory"}}
		s, spec, rec := newFixture(t, plugin, worker)
		var activeAtUnmount []bool
		plugin.unmountFn = func(_ context.Context, _, _ string) error {
			activeAtUnmount = append(activeAtUnmount, s.csiTokenRefresher.hasActor(pluginActorUID))
			return nil
		}
		if _, err := s.Run(t.Context(), &ateletpb.RunRequest{
			Atespace: "ate-demo", ActorName: "counter", ActorUid: pluginActorUID,
			ActorTemplateAtespace: "default", ActorTemplateName: "counter",
			WorkerPodUid: pluginWorkerPodUID, SandboxRuntime: runtimeFor(t, rec), Spec: spec,
		}); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !s.csiTokenRefresher.hasActor(pluginActorUID) {
			t.Fatal("Run did not register CSI token refresher")
		}
		cpReq := &ateletpb.CheckpointRequest{
			Atespace: "ate-demo", ActorName: "counter", ActorUid: pluginActorUID,
			ActorTemplateAtespace: "default", ActorTemplateName: "counter",
			WorkerPodUid: pluginWorkerPodUID, Spec: spec,
			Snapshot:     lifecycleSnapshot(pluginActorUID, "snap-1", 1, ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY),
			UploadConfig: &ateletpb.UploadConfig{Mode: ateletpb.UploadMode_UPLOAD_MODE_DEFERRED},
		}
		if _, err := s.Checkpoint(t.Context(), cpReq); err != nil {
			t.Fatalf("Checkpoint: %v", err)
		}
		// Simulate a registration still present when a committed checkpoint is retried.
		now := time.Now()
		s.csiTokenRefresher.Register(pluginActorUID, testActor, []csiMountedDriver{
			testMountedDriver(driverName, "vol-1", now, now.Add(time.Hour)),
		})
		if _, err := s.Checkpoint(t.Context(), cpReq); err != nil {
			t.Fatalf("retried Checkpoint: %v", err)
		}
		if diff := cmp.Diff([]bool{false, false}, activeAtUnmount); diff != "" {
			t.Fatalf("refresher active at UnmountVolume (-want +got):\n%s", diff)
		}
	})

	t.Run("Restore failure deregisters owned entry", func(t *testing.T) {
		plugin := &recordingRepublishPlugin{}
		worker := &fakeWorker{snapshotFiles: map[string]string{"checkpoint.img": "guest-memory"}}
		s, spec, rec := newFixture(t, plugin, worker)
		if _, err := s.Run(t.Context(), &ateletpb.RunRequest{
			Atespace: "ate-demo", ActorName: "counter", ActorUid: pluginActorUID,
			ActorTemplateAtespace: "default", ActorTemplateName: "counter",
			WorkerPodUid: pluginWorkerPodUID, SandboxRuntime: runtimeFor(t, rec), Spec: spec,
		}); err != nil {
			t.Fatalf("Run: %v", err)
		}
		snap := lifecycleSnapshot(pluginActorUID, "snap-1", 1, ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY)
		if _, err := s.Checkpoint(t.Context(), &ateletpb.CheckpointRequest{
			Atespace: "ate-demo", ActorName: "counter", ActorUid: pluginActorUID,
			ActorTemplateAtespace: "default", ActorTemplateName: "counter",
			WorkerPodUid: pluginWorkerPodUID, Spec: spec,
			Snapshot:     snap,
			UploadConfig: &ateletpb.UploadConfig{Mode: ateletpb.UploadMode_UPLOAD_MODE_DEFERRED},
		}); err != nil {
			t.Fatalf("Checkpoint: %v", err)
		}
		worker.restoreErr = status.Error(codes.Internal, "restore failed")
		if _, err := s.Restore(t.Context(), &ateletpb.RestoreRequest{
			Atespace: "ate-demo", ActorName: "counter", ActorUid: pluginActorUID,
			ActorTemplateAtespace: "default", ActorTemplateName: "counter",
			WorkerPodUid: pluginWorkerPodUID, SandboxRuntime: runtimeFor(t, rec),
			Spec: spec, Snapshot: snap,
		}); err == nil {
			t.Fatal("Restore succeeded, want error")
		}
		if plugin.mountCount() != 2 {
			t.Fatalf("MountVolume calls = %d, want 2", plugin.mountCount())
		}
		if s.csiTokenRefresher.hasActor(pluginActorUID) {
			t.Fatal("failed Restore left CSI token registration active")
		}
	})

	t.Run("Terminate deregisters before unmount", func(t *testing.T) {
		plugin := &recordingRepublishPlugin{}
		worker := &fakeWorker{}
		s, spec, rec := newFixture(t, plugin, worker)
		var activeAtUnmount bool
		plugin.unmountFn = func(_ context.Context, _, _ string) error {
			activeAtUnmount = s.csiTokenRefresher.hasActor(pluginActorUID)
			return nil
		}
		if _, err := s.Run(t.Context(), &ateletpb.RunRequest{
			Atespace: "ate-demo", ActorName: "counter", ActorUid: pluginActorUID,
			ActorTemplateAtespace: "default", ActorTemplateName: "counter",
			WorkerPodUid: pluginWorkerPodUID, SandboxRuntime: runtimeFor(t, rec), Spec: spec,
		}); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if _, err := s.Terminate(t.Context(), &ateletpb.TerminateRequest{
			Atespace: "ate-demo", ActorName: "counter", ActorUid: pluginActorUID,
			ActorTemplateAtespace: "default", ActorTemplateName: "counter",
			WorkerPodUid: pluginWorkerPodUID, Spec: spec,
		}); err != nil {
			t.Fatalf("Terminate: %v", err)
		}
		if plugin.unmountCount() != 1 {
			t.Fatalf("UnmountVolume calls = %d, want 1", plugin.unmountCount())
		}
		if activeAtUnmount {
			t.Fatal("refresher was still active when Terminate called UnmountVolume")
		}
	})
}
