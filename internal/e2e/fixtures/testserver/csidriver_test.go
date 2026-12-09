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
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	volume_csi "go.ate.dev/substrate/internal/volume/csi"
)

func TestCSIDriverServer(t *testing.T) {
	ctx := t.Context()
	sockPath := filepath.Join(t.TempDir(), "csi.sock")
	lis, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := newCSIDriverServer(newTestCSIDriver("test.csi.ate.dev", "node-a"), true, true)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("unix://"+sockPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	idClient := csi.NewIdentityClient(conn)
	info, err := idClient.GetPluginInfo(ctx, &csi.GetPluginInfoRequest{})
	if err != nil || info.GetName() != "test.csi.ate.dev" {
		t.Fatalf("GetPluginInfo = %v, %v", info, err)
	}

	ctrlClient := csi.NewControllerClient(conn)
	created, err := ctrlClient.CreateVolume(ctx, &csi.CreateVolumeRequest{Name: "my-vol"})
	if err != nil || created.GetVolume().GetVolumeId() != "vol-my-vol" {
		t.Fatalf("CreateVolume = %v, %v", created, err)
	}

	nodeClient := csi.NewNodeClient(conn)
	staging := filepath.Join(t.TempDir(), "staging")
	target := filepath.Join(t.TempDir(), "target")

	// NodeStageVolume rejects secrets.
	if _, err := nodeClient.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{
		VolumeId:          "vol-my-vol",
		StagingTargetPath: staging,
		Secrets:           map[string]string{volume_csi.ActorJWTSecretKey: "leaked"},
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("NodeStageVolume with secrets = %v, want InvalidArgument", err)
	}

	// Valid stage -> publish -> republish -> unpublish.
	if _, err := nodeClient.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{
		VolumeId:          "vol-my-vol",
		StagingTargetPath: staging,
	}); err != nil {
		t.Fatalf("NodeStageVolume: %v", err)
	}
	if _, err := nodeClient.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{
		VolumeId:          "vol-my-vol",
		StagingTargetPath: staging,
		TargetPath:        target,
		Secrets:           map[string]string{volume_csi.ActorJWTSecretKey: "jwt-1"},
	}); err != nil {
		t.Fatalf("NodePublishVolume: %v", err)
	}
	readRec := func() csiPublishRecord {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(target, csiPublishRecordFile))
		if err != nil {
			t.Fatalf("reading publish record: %v", err)
		}
		var rec csiPublishRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatalf("unmarshaling publish record: %v", err)
		}
		return rec
	}

	rec := readRec()
	if !rec.HasActorJWT || rec.ActorJWT != "jwt-1" || rec.StageCount != 1 || rec.PublishCount != 1 || rec.StagingTargetPath != staging {
		t.Fatalf("publish record after mount = %+v", rec)
	}

	// Republish updates JWT and increments publishCount without re-staging.
	if _, err := nodeClient.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{
		VolumeId:          "vol-my-vol",
		StagingTargetPath: staging,
		TargetPath:        target,
		Secrets:           map[string]string{volume_csi.ActorJWTSecretKey: "jwt-2"},
	}); err != nil {
		t.Fatalf("NodePublishVolume (republish): %v", err)
	}
	rec = readRec()
	if rec.ActorJWT != "jwt-2" || rec.StageCount != 1 || rec.PublishCount != 2 {
		t.Fatalf("publish record after republish = %+v", rec)
	}

	// Unpublish removes the record file, leaving target empty.
	if _, err := nodeClient.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{
		VolumeId:   "vol-my-vol",
		TargetPath: target,
	}); err != nil {
		t.Fatalf("NodeUnpublishVolume: %v", err)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatalf("ReadDir(target): %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("target dir after unpublish has %d entries, want 0", len(entries))
	}
}
