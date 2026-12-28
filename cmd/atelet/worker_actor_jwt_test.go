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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/internal/objectstoreplugin/actorauthz"
)

// testActor is the actor the transfer tests act for.
var testActor = actorRef{atespace: "ate-demo", name: "bot", uid: "9f1e0b2a-9e4f-4c3d-8a6b-5f2e1d0c9b8a"}

// fakeJWTMinter answers MintWorkerActorJwt with a fixed token and records
// what it was asked for. A restore fetches its files in parallel, and each
// fetch mints while the cache is cold, so the record is locked.
type fakeJWTMinter struct {
	ateapi.WorkerServiceClient
	jwt    string
	expiry time.Time
	err    error

	mu  sync.Mutex
	got []*ateapi.MintWorkerActorJwtRequest
}

func (m *fakeJWTMinter) MintWorkerActorJwt(_ context.Context, in *ateapi.MintWorkerActorJwtRequest, _ ...grpc.CallOption) (*ateapi.MintWorkerActorJwtResponse, error) {
	m.mu.Lock()
	m.got = append(m.got, in)
	m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	return &ateapi.MintWorkerActorJwtResponse{ActorJwt: m.jwt, ExpireTime: timestamppb.New(m.expiry)}, nil
}

// testWorkerActorJWTs is the JWT source transfer tests give an Atelet.
func testWorkerActorJWTs() *workerActorJWTs {
	return newWorkerActorJWTs(&fakeJWTMinter{jwt: "test-actor-jwt", expiry: time.Now().Add(time.Hour)})
}

func TestWorkerActorJWTs_MintsOncePerActorUntilNearExpiry(t *testing.T) {
	now := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)
	clock := now
	minter := &fakeJWTMinter{jwt: "jwt-1", expiry: now.Add(time.Hour)}
	j := newWorkerActorJWTs(minter)
	j.now = func() time.Time { return clock }

	for range 2 {
		jwt, err := j.get(t.Context(), testActor)
		if err != nil || jwt != "jwt-1" {
			t.Fatalf("get = %q, %v", jwt, err)
		}
	}
	if len(minter.got) != 1 {
		t.Fatalf("minted %d times, want 1", len(minter.got))
	}
	req := minter.got[0]
	if req.GetActor().GetAtespace() != testActor.atespace || req.GetActor().GetName() != testActor.name || req.GetActorUid() != testActor.uid {
		t.Errorf("mint request names %v uid=%s", req.GetActor(), req.GetActorUid())
	}
	if len(req.GetAudiences()) != 1 || req.GetAudiences()[0] != actorauthz.Audience {
		t.Errorf("mint audiences = %v, want the exchange's", req.GetAudiences())
	}

	other := testActor
	other.uid = "another-uid"
	if _, err := j.get(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if len(minter.got) != 2 {
		t.Fatalf("a different actor should mint, minted %d times", len(minter.got))
	}

	// Under the refresh margin the cached JWT is not used.
	clock = now.Add(time.Hour - workerActorJWTRefreshMargin + time.Second)
	minter.jwt = "jwt-2"
	jwt, err := j.get(t.Context(), testActor)
	if err != nil || jwt != "jwt-2" {
		t.Fatalf("get near expiry = %q, %v, want a fresh mint", jwt, err)
	}
}

func TestWorkerActorJWTs_Errors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		minter *fakeJWTMinter
		want   codes.Code
	}{
		// NotFound and Aborted must not reach callers as NotFound, which they
		// read from a transfer as a missing snapshot object.
		{"not this node's actor", &fakeJWTMinter{err: status.Error(codes.NotFound, "actor not found")}, codes.FailedPrecondition},
		{"recreated actor", &fakeJWTMinter{err: status.Error(codes.Aborted, "uid changed")}, codes.FailedPrecondition},
		{"unbound volume", &fakeJWTMinter{err: status.Error(codes.FailedPrecondition, "not bound")}, codes.FailedPrecondition},
		{"ate-api-server down", &fakeJWTMinter{err: status.Error(codes.Unavailable, "connection refused")}, codes.Unavailable},
		{"ate-api-server timeout", &fakeJWTMinter{err: status.Error(codes.DeadlineExceeded, "deadline exceeded")}, codes.DeadlineExceeded},
		{"ate-api-server refuses atelet", &fakeJWTMinter{err: status.Error(codes.Unauthenticated, "bad cert")}, codes.Internal},
		{"empty token", &fakeJWTMinter{jwt: "", expiry: time.Now().Add(time.Hour)}, codes.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newWorkerActorJWTs(tc.minter).get(t.Context(), testActor)
			if status.Code(err) != tc.want {
				t.Fatalf("code = %v (%v), want %v", status.Code(err), err, tc.want)
			}
		})
	}
	t.Run("no source configured", func(t *testing.T) {
		_, err := (&Atelet{}).workerActorJWT(t.Context(), testActor)
		if status.Code(err) != codes.Internal {
			t.Fatalf("code = %v, want Internal", status.Code(err))
		}
	})
}

// recordingNodePlugin captures the transfer requests atelet sends.
type recordingNodePlugin struct {
	objectstore.NodeProviderClient
	fetches []*objectstore.FetchSnapshotRequest
	uploads []*objectstore.UploadSnapshotRequest
}

func (p *recordingNodePlugin) FetchSnapshot(_ context.Context, in *objectstore.FetchSnapshotRequest, _ ...grpc.CallOption) (*objectstore.FetchSnapshotResponse, error) {
	p.fetches = append(p.fetches, in)
	return &objectstore.FetchSnapshotResponse{}, nil
}

func (p *recordingNodePlugin) UploadSnapshot(_ context.Context, in *objectstore.UploadSnapshotRequest, _ ...grpc.CallOption) (*objectstore.UploadSnapshotResponse, error) {
	p.uploads = append(p.uploads, in)
	return &objectstore.UploadSnapshotResponse{}, nil
}

func TestTransfersCarryTheActorJWT(t *testing.T) {
	plugin := &recordingNodePlugin{}
	s := &Atelet{objectStorePlugin: plugin, workerActorJWTs: testWorkerActorJWTs()}
	if err := s.fetchSnapshotFiles(t.Context(), testActor, pausedSnapshotURI, t.TempDir(), []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if err := s.uploadSnapshotFiles(t.Context(), testActor, pausedSnapshotURI, t.TempDir(), []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if len(plugin.fetches) != 1 || plugin.fetches[0].GetActorJwt() != "test-actor-jwt" {
		t.Errorf("fetch carried actor_jwt %q", plugin.fetches[0].GetActorJwt())
	}
	if len(plugin.uploads) != 1 || plugin.uploads[0].GetActorJwt() != "test-actor-jwt" {
		t.Errorf("upload carried actor_jwt %q", plugin.uploads[0].GetActorJwt())
	}
}

func TestTransfersStopWhenTheMintFails(t *testing.T) {
	plugin := &recordingNodePlugin{}
	s := &Atelet{objectStorePlugin: plugin, workerActorJWTs: newWorkerActorJWTs(&fakeJWTMinter{err: status.Error(codes.NotFound, "actor not found")})}
	err := s.fetchSnapshotFiles(t.Context(), testActor, pausedSnapshotURI, t.TempDir(), []string{"a"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("err = %v, want FailedPrecondition for an actor this node cannot transfer for", err)
	}
	if len(plugin.fetches) != 0 {
		t.Fatal("the plugin was called without a JWT")
	}
}

func TestWorkerActorJWTs_CSICacheKeyingAndMinRemaining(t *testing.T) {
	now := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)
	clock := now
	seq := 0
	minter := &dynamicJWTMinter{
		mint: func(in *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
			seq++
			return in.GetAudiences()[0] + ":" + strings.Join(in.GetVolumeIds(), ",") + ":" + string(rune('0'+seq)), clock.Add(time.Hour), nil
		},
	}
	j := newWorkerActorJWTs(minter)
	j.now = func() time.Time { return clock }

	// Snapshot token and CSI drivers (including one matching actorauthz.Audience
	// or two sharing an STS audience) get distinct cache entries.
	snapJWT, err := j.get(t.Context(), testActor)
	if err != nil {
		t.Fatalf("get snapshot JWT: %v", err)
	}
	drvAJWT, err := j.getForCSI(t.Context(), testActor, "drv-a.csi.example.com", "api://AzureADTokenExchange", []string{"v2", "v1"})
	if err != nil {
		t.Fatalf("getForCSI drv-a: %v", err)
	}
	drvBJWT, err := j.getForCSI(t.Context(), testActor, "drv-b.csi.example.com", "api://AzureADTokenExchange", []string{"v3"})
	if err != nil {
		t.Fatalf("getForCSI drv-b: %v", err)
	}
	drvSameName, err := j.getForCSI(t.Context(), testActor, actorauthz.Audience, actorauthz.Audience, []string{"v4"})
	if err != nil {
		t.Fatalf("getForCSI same-name driver: %v", err)
	}
	if snapJWT == drvAJWT.jwt || drvAJWT.jwt == drvBJWT.jwt || snapJWT == drvSameName.jwt {
		t.Fatalf("expected distinct cached tokens per scope, got snap=%q drvA=%q drvB=%q same=%q", snapJWT, drvAJWT.jwt, drvBJWT.jwt, drvSameName.jwt)
	}
	if want := []string{"v1", "v2"}; !slices.Equal(minter.requests()[1].GetVolumeIds(), want) {
		t.Fatalf("drv-a volume_ids = %v, want sorted %v", minter.requests()[1].GetVolumeIds(), want)
	}
	if len(minter.requests()) != 4 {
		t.Fatalf("mint count = %d, want 4", len(minter.requests()))
	}

	// Same volume set in a different order with duplicates hits the cache.
	if got, err := j.getForCSI(t.Context(), testActor, "drv-a.csi.example.com", "api://AzureADTokenExchange", []string{"v1", "v2", "v1"}); err != nil || got.jwt != drvAJWT.jwt {
		t.Fatalf("cached drv-a = %q, %v; want %q", got.jwt, err, drvAJWT.jwt)
	}
	if len(minter.requests()) != 4 {
		t.Fatalf("mint count after cache hit = %d, want 4", len(minter.requests()))
	}

	// Changing audience misses and replaces the existing cache slot for drv-a.
	drvANewAud, err := j.getForCSI(t.Context(), testActor, "drv-a.csi.example.com", "https://sts.example.com/new", []string{"v1", "v2"})
	if err != nil {
		t.Fatalf("getForCSI drv-a new audience: %v", err)
	}
	if drvANewAud.jwt == drvAJWT.jwt || j.cache.Len() != 4 {
		t.Fatalf("after audience change jwt=%q cache.Len=%d, want new jwt and len 4", drvANewAud.jwt, j.cache.Len())
	}

	// Changing volume IDs misses and replaces the existing cache slot for drv-a.
	drvANewVols, err := j.getForCSI(t.Context(), testActor, "drv-a.csi.example.com", "https://sts.example.com/new", []string{"v1"})
	if err != nil {
		t.Fatalf("getForCSI drv-a new volume_ids: %v", err)
	}
	if drvANewVols.jwt == drvANewAud.jwt || j.cache.Len() != 4 {
		t.Fatalf("after volume_ids change jwt=%q cache.Len=%d, want new jwt and len 4", drvANewVols.jwt, j.cache.Len())
	}

	// Advance 50m (10m remaining): snapshot (>5m margin) still hits cache,
	// whereas CSI (<15m = 25% of 1h) re-mints.
	clock = now.Add(50 * time.Minute)
	if got, err := j.get(t.Context(), testActor); err != nil || got != snapJWT {
		t.Fatalf("snapshot at 10m remaining = %q, %v; want cache hit %q", got, err, snapJWT)
	}
	if len(minter.requests()) != 6 {
		t.Fatalf("snapshot at 10m remaining unexpectedly minted (count=%d)", len(minter.requests()))
	}
	drvAReminted, err := j.getForCSI(t.Context(), testActor, "drv-a.csi.example.com", "https://sts.example.com/new", []string{"v1"})
	if err != nil {
		t.Fatalf("getForCSI drv-a at 10m remaining: %v", err)
	}
	if drvAReminted.jwt == drvANewVols.jwt || len(minter.requests()) != 7 {
		t.Fatalf("drv-a at 10m remaining = %q (mints=%d), want remint", drvAReminted.jwt, len(minter.requests()))
	}

	// refreshForCSI bypasses a valid cached entry and updates the cache.
	drvARefreshed, err := j.refreshForCSI(t.Context(), testActor, "drv-a.csi.example.com", "https://sts.example.com/new", []string{"v1"})
	if err != nil {
		t.Fatalf("refreshForCSI drv-a: %v", err)
	}
	if drvARefreshed.jwt == drvAReminted.jwt {
		t.Fatalf("refreshForCSI returned old token %q", drvARefreshed.jwt)
	}
	if got, err := j.getForCSI(t.Context(), testActor, "drv-a.csi.example.com", "https://sts.example.com/new", []string{"v1"}); err != nil || got.jwt != drvARefreshed.jwt {
		t.Fatalf("getForCSI after refresh = %q, %v; want %q", got.jwt, err, drvARefreshed.jwt)
	}
}

func TestWorkerActorJWTs_CSIMinRemainingScalesWithTTL(t *testing.T) {
	now := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)
	clock := now
	seq := 0
	minter := &dynamicJWTMinter{
		mint: func(_ *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
			seq++
			return "short-jwt-" + string(rune('0'+seq)), clock.Add(20 * time.Minute), nil
		},
	}
	j := newWorkerActorJWTs(minter)
	j.now = func() time.Time { return clock }

	first, err := j.getForCSI(t.Context(), testActor, "drv.csi.example.com", "https://sts.example.com", []string{"v1"})
	if err != nil {
		t.Fatalf("initial getForCSI: %v", err)
	}

	// 25% of 20m is 5m. At 14m elapsed (6m remaining), the cache still serves it.
	clock = now.Add(14 * time.Minute)
	if got, err := j.getForCSI(t.Context(), testActor, "drv.csi.example.com", "https://sts.example.com", []string{"v1"}); err != nil || got.jwt != first.jwt {
		t.Fatalf("getForCSI at 6m remaining = %q, %v; want cache hit %q", got.jwt, err, first.jwt)
	}
	if len(minter.requests()) != 1 {
		t.Fatalf("mint count at 6m remaining = %d, want 1", len(minter.requests()))
	}

	// At 15m elapsed (5m remaining == 25%), it re-mints.
	clock = now.Add(15 * time.Minute)
	second, err := j.getForCSI(t.Context(), testActor, "drv.csi.example.com", "https://sts.example.com", []string{"v1"})
	if err != nil {
		t.Fatalf("getForCSI at 5m remaining: %v", err)
	}
	if second.jwt == first.jwt || len(minter.requests()) != 2 {
		t.Fatalf("expected remint at 25%% remaining; got %q (mints=%d)", second.jwt, len(minter.requests()))
	}
}

func TestWorkerActorJWTs_CSIErrors(t *testing.T) {
	for _, tc := range []struct {
		in   codes.Code
		want codes.Code
	}{
		{codes.NotFound, codes.FailedPrecondition},
		{codes.Aborted, codes.FailedPrecondition},
		{codes.FailedPrecondition, codes.FailedPrecondition},
		{codes.Unavailable, codes.Unavailable},
		{codes.DeadlineExceeded, codes.DeadlineExceeded},
		{codes.InvalidArgument, codes.Internal},
		{codes.Unauthenticated, codes.Internal},
	} {
		t.Run(tc.in.String(), func(t *testing.T) {
			j := newWorkerActorJWTs(&fakeJWTMinter{err: status.Error(tc.in, "boom")})
			_, err := j.getForCSI(t.Context(), testActor, "drv.csi.example.com", "https://sts.example.com", []string{"v1"})
			if status.Code(err) != tc.want {
				t.Fatalf("status.Code = %v (%v), want %v", status.Code(err), err, tc.want)
			}
		})
	}
	t.Run("non-future expire_time rejected", func(t *testing.T) {
		now := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)
		j := newWorkerActorJWTs(&fakeJWTMinter{jwt: "jwt-bad-exp", expiry: now})
		j.now = func() time.Time { return now }
		_, err := j.getForCSI(t.Context(), testActor, "drv.csi.example.com", "https://sts.example.com", []string{"v1"})
		if status.Code(err) != codes.Internal {
			t.Fatalf("status.Code = %v (%v), want Internal", status.Code(err), err)
		}
	})
	for _, tc := range []struct {
		name string
		ids  []string
	}{
		{"empty volume_ids", nil},
		{"blank volume_id element", []string{"v1", ""}},
	} {
		t.Run(tc.name+" rejected without minting", func(t *testing.T) {
			minter := &fakeJWTMinter{jwt: "unused", expiry: time.Now().Add(time.Hour)}
			j := newWorkerActorJWTs(minter)
			if _, err := j.getForCSI(t.Context(), testActor, "drv.csi.example.com", "https://sts.example.com", tc.ids); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("status.Code = %v (%v), want InvalidArgument", status.Code(err), err)
			}
			if len(minter.got) != 0 {
				t.Fatalf("mint count = %d, want 0", len(minter.got))
			}
		})
	}
}

type dynamicJWTMinter struct {
	ateapi.WorkerServiceClient
	mint func(in *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error)

	mu  sync.Mutex
	got []*ateapi.MintWorkerActorJwtRequest
}

func (m *dynamicJWTMinter) MintWorkerActorJwt(_ context.Context, in *ateapi.MintWorkerActorJwtRequest, _ ...grpc.CallOption) (*ateapi.MintWorkerActorJwtResponse, error) {
	m.mu.Lock()
	m.got = append(m.got, in)
	m.mu.Unlock()
	tok, exp, err := m.mint(in)
	if err != nil {
		return nil, err
	}
	return &ateapi.MintWorkerActorJwtResponse{ActorJwt: tok, ExpireTime: timestamppb.New(exp)}, nil
}

func (m *dynamicJWTMinter) requests() []*ateapi.MintWorkerActorJwtRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*ateapi.MintWorkerActorJwtRequest, len(m.got))
	copy(out, m.got)
	return out
}
