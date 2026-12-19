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

package workerservice

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/ateapi/internal/ateletauth/ateletauthtest"
	"go.ate.dev/substrate/internal/actoridjwt"
	"go.ate.dev/substrate/internal/apierror"
	"go.ate.dev/substrate/internal/localjwtauthority"
	"go.ate.dev/substrate/internal/preview"
	"go.ate.dev/substrate/internal/resources"
	"google.golang.org/grpc/codes"
)

const testActorJWTIssuer = "https://idp.ate-system.svc"

func newTestJWTPool(t *testing.T) localjwtauthority.Pool {
	t.Helper()
	authority, err := localjwtauthority.GenerateAuthority("ES256", "1")
	if err != nil {
		t.Fatalf("generate JWT authority: %v", err)
	}
	return &localjwtauthority.ConcretePool{Authorities: []*localjwtauthority.Authority{authority}, ActiveForSigning: "1"}
}

// decodeJWTClaims returns the payload of a compact JWS without verifying it.
// The signing path is covered by the pool's own tests.
func decodeJWTClaims(t *testing.T, token string) actoridjwt.WireClaims {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims actoridjwt.WireClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return claims
}

func TestMintWorkerActorJwt(t *testing.T) {
	st, actor := newFakeStoreWithActor("team-a", "my-actor", "3b9f1e77-2c4d-4a80-91be-6d5c8f0a7e21")
	s := New(st, &fakeControl{}, testAteletSPIFFEID, nil, testActorJWTIssuer, newTestJWTPool(t), preview.NewForTest(t))

	ctx := ateletauthtest.ContextWith(ateletauthtest.CertOn(t, "node-1"))
	before := time.Now().Truncate(time.Second)
	resp, err := s.MintWorkerActorJwt(ctx, &ateapi.MintWorkerActorJwtRequest{
		Actor:     &ateapi.ObjectRef{Atespace: "team-a", Name: "my-actor"},
		ActorUid:  actor.GetMetadata().GetUid(),
		Audiences: []string{resources.ObjectStorePluginAudience},
	})
	if err != nil {
		t.Fatalf("MintWorkerActorJwt() failed: %v", err)
	}

	claims := decodeJWTClaims(t, resp.GetActorJwt())
	if claims.Issuer != testActorJWTIssuer {
		t.Errorf("iss = %q, want %q", claims.Issuer, testActorJWTIssuer)
	}
	if want := "worker-for-actor/team-a/my-actor"; claims.Subject != want {
		t.Errorf("sub = %q, want %q", claims.Subject, want)
	}
	var audiences []string
	if err := json.Unmarshal(claims.Audiences, &audiences); err != nil {
		t.Fatalf("aud is not a JSON array: %s", claims.Audiences)
	}
	if diff := cmp.Diff([]string{resources.ObjectStorePluginAudience}, audiences); diff != "" {
		t.Errorf("aud mismatch (-want +got):\n%s", diff)
	}
	kind, substrate, ok := claims.Substrate()
	if !ok || kind != actoridjwt.KindWorkerForActor {
		t.Fatalf("token kind = %v (ok %v), want KindWorkerForActor under worker-for-actor.ate.dev", kind, ok)
	}
	if diff := cmp.Diff(actoridjwt.WireSubstrateClaims{Atespace: "team-a", ActorName: "my-actor", ActorUID: actor.GetMetadata().GetUid(), Node: "node-1"}, *substrate); diff != "" {
		t.Errorf("worker-for-actor.ate.dev mismatch (-want +got):\n%s", diff)
	}

	expiresAt := resp.GetExpireTime().AsTime()
	if got := time.Unix(int64(claims.Expiration), 0); !got.Equal(expiresAt) {
		t.Errorf("exp = %v, expire_time = %v; want equal", got, expiresAt)
	}
	lifetime := expiresAt.Sub(time.Unix(int64(claims.IssuedAt), 0))
	if lifetime != workerActorJWTLifetime {
		t.Errorf("exp - iat = %v, want %v", lifetime, workerActorJWTLifetime)
	}
	if expiresAt.Before(before.Add(workerActorJWTLifetime)) {
		t.Errorf("expire_time = %v is earlier than %v + lifetime", expiresAt, before)
	}
}

// pausedStatus is how an asynchronously suspended actor looks: SUSPENDED, no
// worker, assigned_node on the node holding its local snapshot, and a latest
// generation that is local-only. The latest generation is the one
// last_assigned_generation names.
func pausedStatus(state ateapi.ActorState, node string) *ateapi.ActorStatus {
	return &ateapi.ActorStatus{
		State:                  state,
		AssignedNode:           node,
		LastAssignedGeneration: 1,
		Snapshots:              []*ateapi.Snapshot{{Uuid: "snap-1", Generation: 1, Owner: ateapi.SnapshotOwner_SNAPSHOT_OWNER_ACTOR, Locality: node}},
	}
}

// uploadPendingStatus is how an asynchronously suspended actor looks until
// atelet's background upload of its local snapshot is recorded: SUSPENDED, no
// worker, and the latest generation's durable copy PENDING.
func uploadPendingStatus(node string) *ateapi.ActorStatus {
	status := pausedStatus(ateapi.ActorState_ACTOR_STATE_SUSPENDED, node)
	status.Snapshots[0].DurableSnapshot = &ateapi.SnapshotStorage{
		State:  ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_PENDING,
		Object: &ateapi.ObjectSnapshot{SnapshotUri: "gs://snaps/root/atespaces/team-a/actors/uid/snap-1"},
	}
	return status
}

func TestMintWorkerActorJwt_Errors(t *testing.T) {
	st, actor := newFakeStoreWithActor("team-a", "my-actor", "3b9f1e77-2c4d-4a80-91be-6d5c8f0a7e21")
	s := New(st, &fakeControl{}, testAteletSPIFFEID, nil, testActorJWTIssuer, newTestJWTPool(t), preview.NewForTest(t))
	authed := ateletauthtest.ContextWith(ateletauthtest.CertOn(t, "node-1"))

	valid := func() *ateapi.MintWorkerActorJwtRequest {
		return &ateapi.MintWorkerActorJwtRequest{
			Actor:     &ateapi.ObjectRef{Atespace: "team-a", Name: "my-actor"},
			ActorUid:  actor.GetMetadata().GetUid(),
			Audiences: []string{resources.ObjectStorePluginAudience},
		}
	}
	// onWorker is an actor status naming worker-1, which runs on node-1.
	onWorker := func(state ateapi.ActorState) *ateapi.ActorStatus {
		return &ateapi.ActorStatus{State: state, WorkerAssignment: &ateapi.WorkerAssignment{Worker: &ateapi.ObjectRef{Name: "worker-1"}, NodeName: "node-1"}}
	}
	// pausingOnWorker is an async suspend in progress: SUSPENDING on worker-1
	// with a latest snapshot that is not yet captured.
	pausingOnWorker := func() *ateapi.ActorStatus {
		status := onWorker(ateapi.ActorState_ACTOR_STATE_SUSPENDING)
		status.AssignedNode = "node-1"
		status.LastAssignedGeneration = 1
		status.Snapshots = []*ateapi.Snapshot{{Uuid: "snap-1", Generation: 1, Owner: ateapi.SnapshotOwner_SNAPSHOT_OWNER_ACTOR}}
		return status
	}
	tests := []struct {
		name   string
		ctx    context.Context
		mutate func(*ateapi.MintWorkerActorJwtRequest)
		// status, when set, replaces the actor's status for the case.
		status *ateapi.ActorStatus
		want   codes.Code
	}{
		{
			name:   "running actor on its worker's node",
			ctx:    authed,
			status: onWorker(ateapi.ActorState_ACTOR_STATE_RUNNING),
			want:   codes.OK,
		},
		{
			name:   "resuming actor on its worker's node",
			ctx:    authed,
			status: onWorker(ateapi.ActorState_ACTOR_STATE_RESUMING),
			want:   codes.OK,
		},
		{
			// Suspending a running actor uploads its checkpoint from its worker.
			name:   "running actor being suspended on its worker's node",
			ctx:    authed,
			status: onWorker(ateapi.ActorState_ACTOR_STATE_SUSPENDING),
			want:   codes.OK,
		},
		{
			name:   "running actor being paused on its worker's node",
			ctx:    authed,
			status: pausingOnWorker(),
			want:   codes.OK,
		},
		{
			name: "unauthenticated",
			ctx:  ateletauthtest.ContextWith(nil),
			want: codes.Unauthenticated,
		},
		{
			name:   "missing actor",
			ctx:    authed,
			mutate: func(r *ateapi.MintWorkerActorJwtRequest) { r.Actor = nil },
			want:   codes.InvalidArgument,
		},
		{
			name:   "missing actor uid",
			ctx:    authed,
			mutate: func(r *ateapi.MintWorkerActorJwtRequest) { r.ActorUid = "" },
			want:   codes.InvalidArgument,
		},
		{
			name:   "missing audiences",
			ctx:    authed,
			mutate: func(r *ateapi.MintWorkerActorJwtRequest) { r.Audiences = nil },
			want:   codes.InvalidArgument,
		},
		{
			name:   "empty audience",
			ctx:    authed,
			mutate: func(r *ateapi.MintWorkerActorJwtRequest) { r.Audiences = []string{""} },
			want:   codes.InvalidArgument,
		},
		{
			// Only a request naming a CSI driver may ask for its audience.
			name:   "CSI driver audience without csi_driver_name",
			ctx:    authed,
			mutate: func(r *ateapi.MintWorkerActorJwtRequest) { r.Audiences = []string{"default.csi.example.com"} },
			want:   codes.InvalidArgument,
		},
		{
			name: "object-store audience bundled with another",
			ctx:  authed,
			mutate: func(r *ateapi.MintWorkerActorJwtRequest) {
				r.Audiences = []string{resources.ObjectStorePluginAudience, "default.csi.example.com"}
			},
			want: codes.InvalidArgument,
		},
		{
			// The actor's worker runs on node-1 and the caller proves it is on node-2.
			name: "actor hosted on another node",
			ctx:  ateletauthtest.ContextWith(ateletauthtest.CertOn(t, "node-2")),
			want: codes.NotFound,
		},
		{
			// A foreign node must not learn that the actor exists from the UID
			// check answering Aborted: the node check runs first.
			name:   "actor hosted on another node, stale uid",
			ctx:    ateletauthtest.ContextWith(ateletauthtest.CertOn(t, "node-2")),
			mutate: func(r *ateapi.MintWorkerActorJwtRequest) { r.ActorUid = "7d1c0b2a-9e4f-4c3d-8a6b-5f2e1d0c9b8a" },
			want:   codes.NotFound,
		},
		{
			name:   "paused actor on this node",
			ctx:    authed,
			status: pausedStatus(ateapi.ActorState_ACTOR_STATE_SUSPENDED, "node-1"),
			want:   codes.OK,
		},
		{
			name:   "paused actor on another node",
			ctx:    authed,
			status: pausedStatus(ateapi.ActorState_ACTOR_STATE_SUSPENDED, "node-2"),
			want:   codes.NotFound,
		},
		{
			// atelet uploads the asynchronously suspended actor's checkpoint in
			// the background from the node that holds it, with no worker assigned.
			name:   "paused actor with its upload pending on this node",
			ctx:    authed,
			status: uploadPendingStatus("node-1"),
			want:   codes.OK,
		},
		{
			name:   "paused actor with its upload pending on another node",
			ctx:    authed,
			status: uploadPendingStatus("node-2"),
			want:   codes.NotFound,
		},
		{
			// The node still holds the snapshot's files until its detach report
			// clears the locality, so it still acts for the actor.
			name: "paused actor whose snapshot is uploaded, local copy kept",
			ctx:  authed,
			status: func() *ateapi.ActorStatus {
				status := uploadPendingStatus("node-1")
				status.Snapshots[0].DurableSnapshot.State = ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_COMPLETED
				return status
			}(),
			want: codes.OK,
		},
		{
			// A crash clears the worker but leaves assigned_node on the last
			// node. Nothing is hosted there, so nothing may be minted.
			name:   "crashed actor on its last node",
			ctx:    authed,
			status: &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_CRASHED, AssignedNode: "node-1"},
			want:   codes.NotFound,
		},
		{
			// A revert discards the actor's worker, so its node no longer runs
			// the actor.
			name:   "reverting actor on its worker's node",
			ctx:    authed,
			status: onWorker(ateapi.ActorState_ACTOR_STATE_REVERTING),
			want:   codes.NotFound,
		},
		{
			// A suspended actor is hosted nowhere, so no node may mint for it.
			name:   "actor hosted by no node",
			ctx:    authed,
			status: &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_SUSPENDED},
			want:   codes.NotFound,
		},
		{
			name:   "actor not found",
			ctx:    authed,
			mutate: func(r *ateapi.MintWorkerActorJwtRequest) { r.Actor.Name = "nonexistent" },
			want:   codes.NotFound,
		},
		{
			// A recreated actor has a new UID, and a token must not be minted
			// for the old incarnation. Aborted, as MintWorkerActorCertificate answers.
			name:   "stale actor uid",
			ctx:    authed,
			mutate: func(r *ateapi.MintWorkerActorJwtRequest) { r.ActorUid = "7d1c0b2a-9e4f-4c3d-8a6b-5f2e1d0c9b8a" },
			want:   codes.Aborted,
		},
	}
	hostedStatus := actor.GetStatus()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			actor.Status = hostedStatus
			if tc.status != nil {
				actor.Status = tc.status
			}
			req := valid()
			if tc.mutate != nil {
				tc.mutate(req)
			}
			_, err := s.MintWorkerActorJwt(tc.ctx, req)
			if got := apierror.Code(err); got != tc.want {
				t.Errorf("MintWorkerActorJwt() code = %v, want %v (err: %v)", got, tc.want, err)
			}
		})
	}
}

// TestNodeRefusalLogNamesCredential checks that each mint's node refusal logs
// the credential that RPC mints.
func TestNodeRefusalLogNamesCredential(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	st, actor := newFakeStoreWithActor("team-a", "my-actor", "3b9f1e77-2c4d-4a80-91be-6d5c8f0a7e21")
	csr, _ := generateTestCSR(t)
	s := New(st, &fakeControl{}, testAteletSPIFFEID, newTestCAPool(t), testActorJWTIssuer, newTestJWTPool(t), preview.NewForTest(t))
	// The actor's worker runs on node-1.
	otherNode := ateletauthtest.ContextWith(ateletauthtest.CertOn(t, "node-2"))
	actorRef := &ateapi.ObjectRef{Atespace: "team-a", Name: "my-actor"}

	tests := []struct {
		name string
		mint func() error
		want string
	}{
		{
			name: "MintWorkerActorJwt",
			mint: func() error {
				_, err := s.MintWorkerActorJwt(otherNode, &ateapi.MintWorkerActorJwtRequest{
					Actor:     actorRef,
					ActorUid:  actor.GetMetadata().GetUid(),
					Audiences: []string{resources.ObjectStorePluginAudience},
				})
				return err
			},
			want: "Refusing a worker-for-actor JWT for an actor the caller's node does not host",
		},
		{
			name: "MintWorkerActorCertificate",
			mint: func() error {
				_, err := s.MintWorkerActorCertificate(otherNode, &ateapi.MintWorkerActorCertificateRequest{
					Actor:                     actorRef,
					ActorUid:                  actor.GetMetadata().GetUid(),
					CertificateSigningRequest: csr,
					Worker:                    &ateapi.ObjectRef{Name: "worker-1"},
				})
				return err
			},
			want: "Refusing a worker-for-actor certificate for an actor the caller's node does not host",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buf.Reset()
			if got := apierror.Code(tc.mint()); got != codes.NotFound {
				t.Fatalf("code = %v, want %v", got, codes.NotFound)
			}
			if !strings.Contains(buf.String(), tc.want) {
				t.Errorf("log = %q, want it to contain %q", buf.String(), tc.want)
			}
		})
	}
}

func addBoundExternalVolumeInAtespace(st *fakeActorStore, actor *ateapi.Actor, tmplVolName, evAtespace, evName, driverName, storageVolumeID string) {
	actor.Status.ExternalVolumes = append(actor.Status.ExternalVolumes, &ateapi.ActorExternalVolume{
		Name:           tmplVolName,
		ExternalVolume: &ateapi.ObjectRef{Atespace: evAtespace, Name: evName},
	})
	var csi *ateapi.CsiVolumeStatus
	if storageVolumeID != "" || driverName != "" {
		csi = &ateapi.CsiVolumeStatus{
			VolumeId:   storageVolumeID,
			DriverName: driverName,
		}
	}
	st.externalVolumes[resources.ExternalVolumeRef{Atespace: evAtespace, Name: evName}] = &ateapi.ExternalVolume{
		Metadata: &ateapi.ResourceMetadata{Atespace: evAtespace, Name: evName},
		Status:   &ateapi.ExternalVolumeStatus{Csi: csi},
	}
}

func addBoundExternalVolume(st *fakeActorStore, actor *ateapi.Actor, tmplVolName, evName, driverName, storageVolumeID string) {
	addBoundExternalVolumeInAtespace(st, actor, tmplVolName, actor.GetMetadata().GetAtespace(), evName, driverName, storageVolumeID)
}

func TestMintWorkerActorJwt_CSIDriver(t *testing.T) {
	const (
		actorUID      = "3b9f1e77-2c4d-4a80-91be-6d5c8f0a7e21"
		driverDefault = "default.csi.example.com"
		driverSTSA    = "sts-a.csi.example.com"
		driverSTSB    = "sts-b.csi.example.com"
		driverNoToken = "nfs.csi.k8s.io"
		sharedSTSAud  = "api://AzureADTokenExchange"
	)

	newServer := func(t *testing.T) (*Server, *fakeActorStore, *ateapi.Actor) {
		t.Helper()
		st, actor := newFakeStoreWithActor("team-a", "my-actor", actorUID)
		st.csiDrivers[driverDefault] = &ateapi.CsiDriver{
			Metadata:   &ateapi.ResourceMetadata{Name: "csi-default"},
			DriverName: driverDefault,
			ActorToken: &ateapi.CsiDriverActorTokenConfig{},
		}
		st.csiDrivers[driverSTSA] = &ateapi.CsiDriver{
			Metadata:   &ateapi.ResourceMetadata{Name: "csi-sts-a"},
			DriverName: driverSTSA,
			ActorToken: &ateapi.CsiDriverActorTokenConfig{Audience: sharedSTSAud},
		}
		st.csiDrivers[driverSTSB] = &ateapi.CsiDriver{
			Metadata:   &ateapi.ResourceMetadata{Name: "csi-sts-b"},
			DriverName: driverSTSB,
			ActorToken: &ateapi.CsiDriverActorTokenConfig{Audience: sharedSTSAud},
		}
		st.csiDrivers[driverNoToken] = &ateapi.CsiDriver{
			Metadata:   &ateapi.ResourceMetadata{Name: "csi-nfs"},
			DriverName: driverNoToken,
		}
		s := New(st, &fakeControl{}, testAteletSPIFFEID, nil, testActorJWTIssuer, newTestJWTPool(t), preview.NewForTest(t))
		return s, st, actor
	}

	ctx := ateletauthtest.ContextWith(ateletauthtest.CertOn(t, "node-1"))
	actorRef := &ateapi.ObjectRef{Atespace: "team-a", Name: "my-actor"}

	t.Run("snapshot token unchanged omits CSI claims", func(t *testing.T) {
		s, st, actor := newServer(t)
		addBoundExternalVolume(st, actor, "data", "data-ev", driverDefault, "vol-raw-1")

		resp, err := s.MintWorkerActorJwt(ctx, &ateapi.MintWorkerActorJwtRequest{
			Actor:     actorRef,
			ActorUid:  actorUID,
			Audiences: []string{resources.ObjectStorePluginAudience},
		})
		if err != nil {
			t.Fatalf("MintWorkerActorJwt() failed: %v", err)
		}
		claims := decodeJWTClaims(t, resp.GetActorJwt())
		_, sub, ok := claims.Substrate()
		if !ok {
			t.Fatal("missing substrate claims")
		}
		if sub.CSIDriver != "" || len(sub.VolumeIDs) != 0 {
			t.Errorf("snapshot token unexpectedly carried CSI claims: %+v", sub)
		}
	})

	t.Run("single CSI driver with default audience, dedup, and cached driver lookup", func(t *testing.T) {
		s, st, actor := newServer(t)
		addBoundExternalVolume(st, actor, "vol-b", "ev-b", driverDefault, "raw-handle-b")
		addBoundExternalVolume(st, actor, "vol-a", "ev-a", driverDefault, "raw-handle-a")
		addBoundExternalVolume(st, actor, "vol-dup", "ev-dup", driverDefault, "raw-handle-a")

		for i := range 2 {
			resp, err := s.MintWorkerActorJwt(ctx, &ateapi.MintWorkerActorJwtRequest{
				Actor:         actorRef,
				ActorUid:      actorUID,
				Audiences:     []string{driverDefault},
				CsiDriverName: driverDefault,
			})
			if err != nil {
				t.Fatalf("call %d MintWorkerActorJwt() failed: %v", i, err)
			}
			claims := decodeJWTClaims(t, resp.GetActorJwt())
			var audiences []string
			if err := json.Unmarshal(claims.Audiences, &audiences); err != nil {
				t.Fatalf("unmarshal aud: %v", err)
			}
			if diff := cmp.Diff([]string{driverDefault}, audiences); diff != "" {
				t.Errorf("aud mismatch (-want +got):\n%s", diff)
			}
			kind, sub, ok := claims.Substrate()
			if !ok || kind != actoridjwt.KindWorkerForActor {
				t.Fatalf("kind = %v (ok=%v), want KindWorkerForActor", kind, ok)
			}
			want := actoridjwt.WireSubstrateClaims{
				Atespace:  "team-a",
				ActorName: "my-actor",
				ActorUID:  actorUID,
				Node:      "node-1",
				CSIDriver: driverDefault,
				VolumeIDs: []string{"raw-handle-a", "raw-handle-b"},
			}
			if diff := cmp.Diff(want, *sub); diff != "" {
				t.Errorf("worker-for-actor.ate.dev mismatch (-want +got):\n%s", diff)
			}
		}
		if st.csiDriverGets != 1 {
			t.Errorf("GetCSIDriverByDriverName called %d times, want 1 (cached)", st.csiDriverGets)
		}
	})

	t.Run("multi-driver isolation and shared fixed STS audience", func(t *testing.T) {
		s, st, actor := newServer(t)
		addBoundExternalVolume(st, actor, "vol-default", "ev-1", driverDefault, "handle-default")
		addBoundExternalVolume(st, actor, "vol-sts-a1", "ev-2", driverSTSA, "handle-a-1")
		addBoundExternalVolume(st, actor, "vol-sts-a2", "ev-3", driverSTSA, "handle-a-2")
		addBoundExternalVolume(st, actor, "vol-sts-b", "ev-4", driverSTSB, "handle-b-1")

		for _, tc := range []struct {
			driver   string
			audience string
			wantVols []string
		}{
			{driverDefault, driverDefault, []string{"handle-default"}},
			{driverSTSA, sharedSTSAud, []string{"handle-a-1", "handle-a-2"}},
			{driverSTSB, sharedSTSAud, []string{"handle-b-1"}},
		} {
			resp, err := s.MintWorkerActorJwt(ctx, &ateapi.MintWorkerActorJwtRequest{
				Actor:         actorRef,
				ActorUid:      actorUID,
				Audiences:     []string{tc.audience},
				CsiDriverName: tc.driver,
			})
			if err != nil {
				t.Fatalf("MintWorkerActorJwt(%s) failed: %v", tc.driver, err)
			}
			claims := decodeJWTClaims(t, resp.GetActorJwt())
			_, sub, ok := claims.Substrate()
			if !ok {
				t.Fatalf("missing substrate claims for %s", tc.driver)
			}
			if sub.CSIDriver != tc.driver {
				t.Errorf("csiDriver = %q, want %q", sub.CSIDriver, tc.driver)
			}
			if diff := cmp.Diff(tc.wantVols, sub.VolumeIDs); diff != "" {
				t.Errorf("volumeIds for %s mismatch (-want +got):\n%s", tc.driver, diff)
			}
		}
	})

	// atelet unmounts the volumes only at the end of a suspend, so a refresh
	// can still be due while the actor is SUSPENDING.
	t.Run("actor being suspended still gets a token", func(t *testing.T) {
		s, st, actor := newServer(t)
		actor.Status.State = ateapi.ActorState_ACTOR_STATE_SUSPENDING
		addBoundExternalVolume(st, actor, "data", "ev-1", driverDefault, "vol-1")

		if _, err := s.MintWorkerActorJwt(ctx, &ateapi.MintWorkerActorJwtRequest{
			Actor:         actorRef,
			ActorUid:      actorUID,
			Audiences:     []string{driverDefault},
			CsiDriverName: driverDefault,
		}); err != nil {
			t.Fatalf("MintWorkerActorJwt() failed: %v", err)
		}
	})

	t.Run("rejections", func(t *testing.T) {
		tests := []struct {
			name      string
			setup     func(*fakeActorStore, *ateapi.Actor)
			driver    string
			audiences []string
			want      codes.Code
		}{
			{
				// Not NotFound: atelet stops refreshing on NotFound, and a
				// CsiDriver can be recreated.
				name:      "unknown CsiDriver",
				driver:    "missing.csi.example.com",
				audiences: []string{"missing.csi.example.com"},
				want:      codes.FailedPrecondition,
			},
			{
				name: "CsiDriver without actor_token",
				setup: func(st *fakeActorStore, actor *ateapi.Actor) {
					addBoundExternalVolume(st, actor, "data", "ev-1", driverNoToken, "nfs-vol-1")
				},
				driver:    driverNoToken,
				audiences: []string{driverNoToken},
				want:      codes.FailedPrecondition,
			},
			{
				name: "bundled second audience rejected",
				setup: func(st *fakeActorStore, actor *ateapi.Actor) {
					addBoundExternalVolume(st, actor, "data", "ev-1", driverDefault, "vol-1")
				},
				driver:    driverDefault,
				audiences: []string{driverDefault, resources.ObjectStorePluginAudience},
				want:      codes.InvalidArgument,
			},
			{
				name: "bundled second audience rejected on custom STS audience",
				setup: func(st *fakeActorStore, actor *ateapi.Actor) {
					addBoundExternalVolume(st, actor, "data", "ev-1", driverSTSA, "vol-1")
				},
				driver:    driverSTSA,
				audiences: []string{sharedSTSAud, "https://extra.example.com"},
				want:      codes.InvalidArgument,
			},
			{
				name: "mismatched audience rejected",
				setup: func(st *fakeActorStore, actor *ateapi.Actor) {
					addBoundExternalVolume(st, actor, "data", "ev-1", driverSTSA, "vol-1")
				},
				driver:    driverSTSA,
				audiences: []string{driverSTSA},
				want:      codes.InvalidArgument,
			},
			{
				name:      "zero bound volumes rejected",
				driver:    driverDefault,
				audiences: []string{driverDefault},
				want:      codes.FailedPrecondition,
			},
			{
				name: "zero bound volumes for requested driver when another driver has volumes",
				setup: func(st *fakeActorStore, actor *ateapi.Actor) {
					addBoundExternalVolume(st, actor, "other", "ev-1", driverSTSA, "vol-a")
				},
				driver:    driverSTSB,
				audiences: []string{sharedSTSAud},
				want:      codes.FailedPrecondition,
			},
			{
				name: "unprovisioned ExternalVolume does not count as bound",
				setup: func(st *fakeActorStore, actor *ateapi.Actor) {
					addBoundExternalVolume(st, actor, "pending", "ev-pending", "", "")
				},
				driver:    driverDefault,
				audiences: []string{driverDefault},
				want:      codes.FailedPrecondition,
			},
			{
				name: "missing ExternalVolume record does not count as bound",
				setup: func(_ *fakeActorStore, actor *ateapi.Actor) {
					actor.Status.ExternalVolumes = append(actor.Status.ExternalVolumes, &ateapi.ActorExternalVolume{
						Name:           "dangling",
						ExternalVolume: &ateapi.ObjectRef{Atespace: "team-a", Name: "deleted-ev"},
					})
				},
				driver:    driverDefault,
				audiences: []string{driverDefault},
				want:      codes.FailedPrecondition,
			},
			{
				// The node holds the actor's snapshot, which a snapshot token
				// is still minted for. Its volumes are unmounted.
				name: "suspended actor on this node",
				setup: func(st *fakeActorStore, actor *ateapi.Actor) {
					actor.Status = pausedStatus(ateapi.ActorState_ACTOR_STATE_SUSPENDED, "node-1")
					addBoundExternalVolume(st, actor, "data", "ev-1", driverDefault, "vol-1")
				},
				driver:    driverDefault,
				audiences: []string{driverDefault},
				want:      codes.NotFound,
			},
			{
				// external_volume is in the actor's atespace. A reference to
				// another atespace fails the mint; it is not left out.
				name: "ExternalVolume in another atespace",
				setup: func(st *fakeActorStore, actor *ateapi.Actor) {
					addBoundExternalVolume(st, actor, "data", "ev-1", driverDefault, "vol-1")
					addBoundExternalVolumeInAtespace(st, actor, "shared-data", "shared-ns", "shared-ev", driverDefault, "raw-shared-handle")
				},
				driver:    driverDefault,
				audiences: []string{driverDefault},
				want:      codes.FailedPrecondition,
			},
			{
				// 32 volume IDs of 256 bytes make a token that relying
				// parties refuse as too long.
				name: "volume IDs that make the token too long",
				setup: func(st *fakeActorStore, actor *ateapi.Actor) {
					for i := range 32 {
						addBoundExternalVolume(st, actor, fmt.Sprintf("data-%d", i), fmt.Sprintf("ev-%d", i), driverDefault, fmt.Sprintf("%0256d", i))
					}
				},
				driver:    driverDefault,
				audiences: []string{driverDefault},
				want:      codes.FailedPrecondition,
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				s, st, actor := newServer(t)
				if tc.setup != nil {
					tc.setup(st, actor)
				}
				_, err := s.MintWorkerActorJwt(ctx, &ateapi.MintWorkerActorJwtRequest{
					Actor:         actorRef,
					ActorUid:      actorUID,
					Audiences:     tc.audiences,
					CsiDriverName: tc.driver,
				})
				if got := apierror.Code(err); got != tc.want {
					t.Errorf("MintWorkerActorJwt() code = %v, want %v (err: %v)", got, tc.want, err)
				}
			})
		}
	})
}
