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
	"strings"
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
		if plugin.mountCalls != 0 {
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

			jwts := newWorkerActorJWTs(newSeqJWTMinter(time.Hour))
			initial, err := jwts.getForCSI(ctx, testActor, "auth.csi.example.com", "api://sts")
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
			return "jwt-" + in.GetCsiDriverName(), time.Now().Add(time.Hour), nil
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

	// A CsiDriver that is missing, lacks actor_token or has another audience
	// can be recreated, so the refresh keeps trying.
	for _, code := range []codes.Code{codes.FailedPrecondition, codes.InvalidArgument} {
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

	// The actor has left this node, or was deleted and recreated.
	for _, code := range []codes.Code{codes.NotFound, codes.Aborted} {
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
