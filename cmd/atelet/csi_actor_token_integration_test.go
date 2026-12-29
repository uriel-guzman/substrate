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
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/proto/ateletpb"
	"go.ate.dev/substrate/internal/volume"
	volume_csi "go.ate.dev/substrate/internal/volume/csi"
)

type recordedNodePublish struct {
	volumeID          string
	targetPath        string
	stagingTargetPath string
	secrets           map[string]string
}

type unixCSINodeServer struct {
	csi.UnimplementedIdentityServer
	csi.UnimplementedNodeServer

	driverName string

	mu            sync.Mutex
	stageCount    map[string]int
	stageSecrets  int
	publishes     []recordedNodePublish
	unpublishes   []string
	droppedNotify int
	publishNotify chan recordedNodePublish
}

func newUnixCSINodePlugin(t *testing.T, driverName string) (*volume_csi.Plugin, *unixCSINodeServer) {
	t.Helper()
	// Keep the Unix socket path short so sun_path stays under OS limits on
	// macOS (104 bytes) and Linux (108 bytes).
	sockDir, err := os.MkdirTemp("", "ate-csi-")
	if err != nil {
		t.Fatalf("MkdirTemp for CSI socket: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "csi.sock")
	lis, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	nodeSrv := &unixCSINodeServer{
		driverName:    driverName,
		stageCount:    make(map[string]int),
		publishNotify: make(chan recordedNodePublish, 256),
	}
	grpcSrv := grpc.NewServer()
	csi.RegisterIdentityServer(grpcSrv, nodeSrv)
	csi.RegisterNodeServer(grpcSrv, nodeSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)

	client, err := volume_csi.NewCSIClient("unix://"+sockPath, nil)
	if err != nil {
		t.Fatalf("NewCSIClient(%s): %v", driverName, err)
	}
	t.Cleanup(func() { _ = client.Close() })

	plugin := volume_csi.NewPlugin(client, driverName, volume_csi.WithStagingDirPrefix(filepath.Join(t.TempDir(), "staging")))
	plugin.InitNodeCapabilities(t.Context())
	return plugin, nodeSrv
}

func (s *unixCSINodeServer) GetPluginInfo(context.Context, *csi.GetPluginInfoRequest) (*csi.GetPluginInfoResponse, error) {
	return &csi.GetPluginInfoResponse{Name: s.driverName, VendorVersion: "test-1"}, nil
}

func (s *unixCSINodeServer) NodeGetCapabilities(context.Context, *csi.NodeGetCapabilitiesRequest) (*csi.NodeGetCapabilitiesResponse, error) {
	return &csi.NodeGetCapabilitiesResponse{
		Capabilities: []*csi.NodeServiceCapability{
			{Type: &csi.NodeServiceCapability_Rpc{Rpc: &csi.NodeServiceCapability_RPC{Type: csi.NodeServiceCapability_RPC_STAGE_UNSTAGE_VOLUME}}},
		},
	}, nil
}

func (s *unixCSINodeServer) NodeStageVolume(_ context.Context, req *csi.NodeStageVolumeRequest) (*csi.NodeStageVolumeResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(req.GetSecrets()) > 0 {
		s.stageSecrets++
		return nil, status.Error(codes.InvalidArgument, "NodeStageVolume must not receive secrets")
	}
	s.stageCount[req.GetVolumeId()]++
	return &csi.NodeStageVolumeResponse{}, nil
}

func (s *unixCSINodeServer) NodeUnstageVolume(context.Context, *csi.NodeUnstageVolumeRequest) (*csi.NodeUnstageVolumeResponse, error) {
	return &csi.NodeUnstageVolumeResponse{}, nil
}

func (s *unixCSINodeServer) NodePublishVolume(_ context.Context, req *csi.NodePublishVolumeRequest) (*csi.NodePublishVolumeResponse, error) {
	if target := req.GetTargetPath(); target != "" {
		if err := os.MkdirAll(target, 0o755); err != nil {
			return nil, status.Errorf(codes.Internal, "creating target dir: %v", err)
		}
	}
	rec := recordedNodePublish{
		volumeID:          req.GetVolumeId(),
		targetPath:        req.GetTargetPath(),
		stagingTargetPath: req.GetStagingTargetPath(),
		secrets:           maps.Clone(req.GetSecrets()),
	}
	s.mu.Lock()
	s.publishes = append(s.publishes, rec)
	select {
	case s.publishNotify <- rec:
	default:
		s.droppedNotify++
	}
	s.mu.Unlock()
	return &csi.NodePublishVolumeResponse{}, nil
}

func (s *unixCSINodeServer) NodeUnpublishVolume(_ context.Context, req *csi.NodeUnpublishVolumeRequest) (*csi.NodeUnpublishVolumeResponse, error) {
	if target := req.GetTargetPath(); target != "" {
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, status.Errorf(codes.Internal, "removing target dir: %v", err)
		}
	}
	s.mu.Lock()
	s.unpublishes = append(s.unpublishes, req.GetVolumeId())
	s.mu.Unlock()
	return &csi.NodeUnpublishVolumeResponse{}, nil
}

// TestCSIActorToken_EndToEndMountCacheRepublishUnmount exercises real Atelet
// mounting, caching, pre-expiry NodePublishVolume republishing, multi-driver
// isolation, and Deregister-before-unmount against real CSI Node gRPC servers
// over Unix domain sockets.
func TestCSIActorToken_EndToEndMountCacheRepublishUnmount(t *testing.T) {
	useTempNodeDirs(t)
	setupMountDirs(t, testActor.uid)
	ctx := t.Context()

	pluginA, srvA := newUnixCSINodePlugin(t, "a.csi.example.com")
	pluginB, srvB := newUnixCSINodePlugin(t, "b.csi.example.com")
	pluginPlain, srvPlain := newUnixCSINodePlugin(t, "plain.csi.example.com")

	// Use a short token lifetime on driver A so pre-expiry refresh triggers
	// quickly over real gRPC sockets without long wall-clock sleeps.
	const shortTTL = 500 * time.Millisecond
	var mu sync.Mutex
	counts := map[string]int{}
	minter := &dynamicJWTMinter{
		mint: func(in *ateapi.MintWorkerActorJwtRequest) (string, time.Time, error) {
			key := strings.Join(in.GetVolumeIds(), ",")
			mu.Lock()
			counts[key]++
			n := counts[key]
			mu.Unlock()
			ttl := time.Hour
			if key == "vol-a-1" {
				ttl = shortTTL
			}
			return fmt.Sprintf("jwt-%s-%d", key, n), time.Now().Add(ttl), nil
		},
	}

	jwts := newWorkerActorJWTs(minter)
	s := &Atelet{
		volumePlugins: map[string]volume.VolumePluginWorkerPlane{
			"a.csi.example.com":     pluginA,
			"b.csi.example.com":     pluginB,
			"plain.csi.example.com": pluginPlain,
		},
		workerActorJWTs: jwts,
	}
	s.csiTokenRefresher = newCSITokenRefresher(ctx, jwts, s.getPlugin,
		withCSIRefresherJitter(func(time.Duration) time.Duration { return 0 }),
	)
	t.Cleanup(s.csiTokenRefresher.StopAll)

	// Driver B uses a 1h TTL to exercise warm-cache reuse across multiple volumes
	// while driver A uses shortTTL to trigger pre-expiry NodePublishVolume republish.
	const sharedSTS = "api://AzureADTokenExchange"
	volumes := []*ateletpb.Volume{
		{
			Name: "va1",
			External: &ateletpb.ExternalVolumeSource{
				StorageVolumeId:    "vol-a-1",
				DriverName:         "a.csi.example.com",
				ActorTokenAudience: sharedSTS,
			},
		},
		{
			Name: "vb1",
			External: &ateletpb.ExternalVolumeSource{
				StorageVolumeId:    "vol-b-1",
				DriverName:         "b.csi.example.com",
				ActorTokenAudience: sharedSTS,
			},
		},
		{
			Name: "vb2",
			External: &ateletpb.ExternalVolumeSource{
				StorageVolumeId:    "vol-b-2",
				DriverName:         "b.csi.example.com",
				ActorTokenAudience: sharedSTS,
			},
		},
		{
			Name: "vplain",
			External: &ateletpb.ExternalVolumeSource{
				StorageVolumeId: "vol-plain-1",
				DriverName:      "plain.csi.example.com",
			},
		},
	}

	if _, err := s.mountExternalVolumes(ctx, testActor, volumes, nil); err != nil {
		t.Fatalf("mountExternalVolumes: %v", err)
	}

	// 1. Cold mount: NodeStageVolume received zero secrets; NodePublishVolume
	//    received secrets["ate.dev/actor_jwt"] on driver A and B, none on plain.
	stageSecrets := func(s *unixCSINodeServer) int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.stageSecrets
	}
	if a, b, p := stageSecrets(srvA), stageSecrets(srvB), stageSecrets(srvPlain); a != 0 || b != 0 || p != 0 {
		t.Fatalf("NodeStageVolume unexpectedly received secrets: A=%d B=%d plain=%d", a, b, p)
	}
	drainPublish := func(ch <-chan recordedNodePublish, what string) recordedNodePublish {
		t.Helper()
		select {
		case rec := <-ch:
			return rec
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for %s", what)
			return recordedNodePublish{}
		}
	}

	coldA := drainPublish(srvA.publishNotify, "cold mount on driver A")
	if got := coldA.secrets[volume_csi.ActorJWTSecretKey]; got != "jwt-vol-a-1-1" {
		t.Errorf("driver A cold mount JWT = %q, want jwt-vol-a-1-1", got)
	}
	if coldA.stagingTargetPath == "" {
		t.Errorf("driver A cold mount missing stagingTargetPath")
	}

	// 2. Warm cache hit and multi-driver isolation: driver B mounted 2 volumes
	//    with a single MintWorkerActorJwt call and distinct token from driver A
	//    despite sharing api://AzureADTokenExchange.
	coldB1 := drainPublish(srvB.publishNotify, "cold mount vol-b-1")
	coldB2 := drainPublish(srvB.publishNotify, "warm cache mount vol-b-2")
	if coldB1.secrets[volume_csi.ActorJWTSecretKey] != "jwt-vol-b-1,vol-b-2-1" || coldB2.secrets[volume_csi.ActorJWTSecretKey] != "jwt-vol-b-1,vol-b-2-1" {
		t.Errorf("driver B JWTs = %q / %q, want both jwt-vol-b-1,vol-b-2-1", coldB1.secrets[volume_csi.ActorJWTSecretKey], coldB2.secrets[volume_csi.ActorJWTSecretKey])
	}
	mu.Lock()
	bMints := counts["vol-b-1,vol-b-2"]
	mu.Unlock()
	if bMints != 1 {
		t.Errorf("driver B mint count = %d, want 1 (second volume should hit warm cache)", bMints)
	}

	coldPlain := drainPublish(srvPlain.publishNotify, "cold mount plain driver")
	if len(coldPlain.secrets) != 0 {
		t.Errorf("plain driver unexpectedly received secrets: %v", coldPlain.secrets)
	}

	// 3. Pre-expiry republish refresh on driver A: fires automatically, delivers
	//    fresh JWT with preserved stagingTargetPath, and does not re-run NodeStageVolume.
	refreshedA := drainPublish(srvA.publishNotify, "republish refresh on driver A")
	if got := refreshedA.secrets[volume_csi.ActorJWTSecretKey]; got != "jwt-vol-a-1-2" {
		t.Errorf("driver A refreshed JWT = %q, want jwt-vol-a-1-2", got)
	}
	if refreshedA.stagingTargetPath != coldA.stagingTargetPath {
		t.Errorf("republish stagingTargetPath = %q, want %q", refreshedA.stagingTargetPath, coldA.stagingTargetPath)
	}
	srvA.mu.Lock()
	stageA := srvA.stageCount["vol-a-1"]
	srvA.mu.Unlock()
	if stageA != 1 {
		t.Errorf("driver A NodeStageVolume count = %d after republish, want 1", stageA)
	}

	// 4. Deregister stops refreshes cleanly before unmountExternalVolumes.
	s.csiTokenRefresher.Deregister(testActor.uid)
	srvA.mu.Lock()
	publishesAfterDeregister := len(srvA.publishes)
	srvA.mu.Unlock()

	if err := s.unmountExternalVolumes(ctx, testActor.uid, volumes); err != nil {
		t.Fatalf("unmountExternalVolumes: %v", err)
	}

	srvA.mu.Lock()
	publishesAfterUnmount := len(srvA.publishes)
	unpubA := len(srvA.unpublishes)
	dropA := srvA.droppedNotify
	srvA.mu.Unlock()
	if publishesAfterUnmount != publishesAfterDeregister {
		t.Errorf("NodePublishVolume ran after Deregister (%d -> %d)", publishesAfterDeregister, publishesAfterUnmount)
	}
	if unpubA != 1 {
		t.Errorf("driver A NodeUnpublishVolume count = %d, want 1", unpubA)
	}

	srvB.mu.Lock()
	stageB1, stageB2 := srvB.stageCount["vol-b-1"], srvB.stageCount["vol-b-2"]
	unpubB := len(srvB.unpublishes)
	dropB := srvB.droppedNotify
	srvB.mu.Unlock()
	if stageB1 != 1 || stageB2 != 1 || unpubB != 2 {
		t.Errorf("driver B stage=(%d,%d) unpublish=%d, want (1,1) and 2", stageB1, stageB2, unpubB)
	}

	srvPlain.mu.Lock()
	stagePlain := srvPlain.stageCount["vol-plain-1"]
	unpubPlain := len(srvPlain.unpublishes)
	dropPlain := srvPlain.droppedNotify
	srvPlain.mu.Unlock()
	if stagePlain != 1 || unpubPlain != 1 {
		t.Errorf("plain driver stage=%d unpublish=%d, want 1 and 1", stagePlain, unpubPlain)
	}
	if dropA != 0 || dropB != 0 || dropPlain != 0 {
		t.Errorf("dropped publish notifications A=%d B=%d plain=%d, want 0", dropA, dropB, dropPlain)
	}
}
