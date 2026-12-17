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
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	volume_csi "go.ate.dev/substrate/internal/volume/csi"
)

func shortSocketPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ate-csi-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func dialTestGRPC(t *testing.T, target string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial %s: %v", target, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func readTestPublishRecord(t *testing.T, target string) csiPublishRecord {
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

func TestCSIDriverServer(t *testing.T) {
	ctx := t.Context()
	sockPath := shortSocketPath(t, "csi.sock")
	lis, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := newCSIDriverServer(newTestCSIDriver("test.csi.ate.dev", "node-a"), true, true)
	go func() {
		if err := srv.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Logf("csi server exited: %v", err)
		}
	}()
	t.Cleanup(srv.Stop)

	conn := dialTestGRPC(t, "unix://"+sockPath)
	idClient := csi.NewIdentityClient(conn)
	info, err := idClient.GetPluginInfo(ctx, &csi.GetPluginInfoRequest{})
	if err != nil || info.GetName() != "test.csi.ate.dev" {
		t.Fatalf("GetPluginInfo = %v, %v", info, err)
	}
	probe, err := idClient.Probe(ctx, &csi.ProbeRequest{})
	if err != nil || !probe.GetReady().GetValue() {
		t.Fatalf("Probe = %v, %v, want ready=true", probe, err)
	}

	ctrlClient := csi.NewControllerClient(conn)
	created, err := ctrlClient.CreateVolume(ctx, &csi.CreateVolumeRequest{Name: "my-vol"})
	if err != nil || created.GetVolume().GetVolumeId() != "vol-my-vol" {
		t.Fatalf("CreateVolume = %v, %v", created, err)
	}
	if _, err := ctrlClient.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{VolumeId: "vol-my-vol", NodeId: "node-a"}); err != nil {
		t.Fatalf("ControllerPublishVolume: %v", err)
	}
	if _, err := ctrlClient.ControllerUnpublishVolume(ctx, &csi.ControllerUnpublishVolumeRequest{VolumeId: "vol-my-vol", NodeId: "node-a"}); err != nil {
		t.Fatalf("ControllerUnpublishVolume: %v", err)
	}
	if _, err := ctrlClient.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: "vol-my-vol"}); err != nil {
		t.Fatalf("DeleteVolume: %v", err)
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

	// Stage, publish under a restrictive umask, republish, and publish without a JWT.
	if _, err := nodeClient.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{
		VolumeId:          "vol-my-vol",
		StagingTargetPath: staging,
	}); err != nil {
		t.Fatalf("NodeStageVolume: %v", err)
	}

	oldMask := syscall.Umask(0o027)
	_, pubErr := nodeClient.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{
		VolumeId:          "vol-my-vol",
		StagingTargetPath: staging,
		TargetPath:        target,
		Secrets:           map[string]string{volume_csi.ActorJWTSecretKey: "jwt-1"},
	})
	syscall.Umask(oldMask)
	if pubErr != nil {
		t.Fatalf("NodePublishVolume: %v", pubErr)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("target perm = %v (err=%v), want 0755", fi.Mode().Perm(), err)
	}
	if fi, err := os.Stat(filepath.Join(target, csiPublishRecordFile)); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("publish record perm = %v (err=%v), want 0644", fi.Mode().Perm(), err)
	}

	rec := readTestPublishRecord(t, target)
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
	rec = readTestPublishRecord(t, target)
	if rec.ActorJWT != "jwt-2" || rec.StageCount != 1 || rec.PublishCount != 2 {
		t.Fatalf("publish record after republish = %+v", rec)
	}

	// Publish without ate.dev/actor_jwt records HasActorJWT == false.
	plainTarget := filepath.Join(t.TempDir(), "plain")
	if _, err := nodeClient.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{
		VolumeId:   "vol-plain",
		TargetPath: plainTarget,
	}); err != nil {
		t.Fatalf("NodePublishVolume without secret: %v", err)
	}
	plainRec := readTestPublishRecord(t, plainTarget)
	if plainRec.HasActorJWT || plainRec.ActorJWT != "" || plainRec.PublishCount != 1 {
		t.Fatalf("plain publish record = %+v", plainRec)
	}

	// Unpublish removes the publish record, stale temp files, and target dir,
	// and is idempotent when called again.
	if err := os.WriteFile(filepath.Join(target, "."+csiPublishRecordFile+".tmp-stale"), []byte("partial"), 0o600); err != nil {
		t.Fatalf("writing stale temp file: %v", err)
	}
	for range 2 {
		if _, err := nodeClient.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{
			VolumeId:   "vol-my-vol",
			TargetPath: target,
		}); err != nil {
			t.Fatalf("NodeUnpublishVolume: %v", err)
		}
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("Stat(target) after unpublish = %v, want not-exist", err)
	}

	// Unstage removes the staging dir, is idempotent, and fails on non-empty dir.
	for range 2 {
		if _, err := nodeClient.NodeUnstageVolume(ctx, &csi.NodeUnstageVolumeRequest{
			VolumeId:          "vol-my-vol",
			StagingTargetPath: staging,
		}); err != nil {
			t.Fatalf("NodeUnstageVolume: %v", err)
		}
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Errorf("Stat(staging) after unstage = %v, want not-exist", err)
	}
	if err := os.MkdirAll(staging, 0o755); err != nil {
		t.Fatalf("MkdirAll staging: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staging, "keep"), []byte("x"), 0o644); err != nil {
		t.Fatalf("writing staging marker: %v", err)
	}
	if _, err := nodeClient.NodeUnstageVolume(ctx, &csi.NodeUnstageVolumeRequest{
		VolumeId:          "vol-my-vol",
		StagingTargetPath: staging,
	}); status.Code(err) != codes.Internal {
		t.Errorf("NodeUnstageVolume on non-empty dir = %v, want Internal", err)
	}
}

func TestCSIDriverValidationAndConcurrency(t *testing.T) {
	ctx := t.Context()
	d := newTestCSIDriver("test.csi.ate.dev", "node-a")
	abs := filepath.Join(t.TempDir(), "p")

	invalidCalls := []struct {
		name string
		fn   func() error
	}{
		{"CreateVolume empty name", func() error { _, err := d.CreateVolume(ctx, &csi.CreateVolumeRequest{}); return err }},
		{"DeleteVolume empty volume_id", func() error { _, err := d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{}); return err }},
		{"ControllerPublishVolume empty volume_id", func() error {
			_, err := d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{NodeId: "n"})
			return err
		}},
		{"ControllerPublishVolume empty node_id", func() error {
			_, err := d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{VolumeId: "v"})
			return err
		}},
		{"ControllerUnpublishVolume empty volume_id", func() error {
			_, err := d.ControllerUnpublishVolume(ctx, &csi.ControllerUnpublishVolumeRequest{NodeId: "n"})
			return err
		}},
		{"ControllerUnpublishVolume empty node_id", func() error {
			_, err := d.ControllerUnpublishVolume(ctx, &csi.ControllerUnpublishVolumeRequest{VolumeId: "v"})
			return err
		}},
		{"NodeStageVolume empty volume_id", func() error {
			_, err := d.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{StagingTargetPath: abs})
			return err
		}},
		{"NodeStageVolume empty path", func() error {
			_, err := d.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{VolumeId: "v"})
			return err
		}},
		{"NodeStageVolume relative path", func() error {
			_, err := d.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{VolumeId: "v", StagingTargetPath: "rel/path"})
			return err
		}},
		{"NodeUnstageVolume empty volume_id", func() error {
			_, err := d.NodeUnstageVolume(ctx, &csi.NodeUnstageVolumeRequest{StagingTargetPath: abs})
			return err
		}},
		{"NodeUnstageVolume relative path", func() error {
			_, err := d.NodeUnstageVolume(ctx, &csi.NodeUnstageVolumeRequest{VolumeId: "v", StagingTargetPath: "../rel"})
			return err
		}},
		{"NodePublishVolume empty volume_id", func() error {
			_, err := d.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{TargetPath: abs})
			return err
		}},
		{"NodePublishVolume empty target_path", func() error {
			_, err := d.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{VolumeId: "v"})
			return err
		}},
		{"NodePublishVolume relative target_path", func() error {
			_, err := d.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{VolumeId: "v", TargetPath: "rel"})
			return err
		}},
		{"NodeUnpublishVolume empty volume_id", func() error {
			_, err := d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{TargetPath: abs})
			return err
		}},
		{"NodeUnpublishVolume relative target_path", func() error {
			_, err := d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: "v", TargetPath: "rel"})
			return err
		}},
	}
	for _, tc := range invalidCalls {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.fn(); status.Code(err) != codes.InvalidArgument {
				t.Errorf("%s = %v, want InvalidArgument", tc.name, err)
			}
		})
	}

	// Concurrent NodePublishVolume calls serialize cleanly without leaving temp files.
	target := filepath.Join(t.TempDir(), "concurrent")
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := d.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{
				VolumeId:   "vol-c",
				TargetPath: target,
				Secrets:    map[string]string{volume_csi.ActorJWTSecretKey: fmt.Sprintf("jwt-%d", i)},
			})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent NodePublishVolume: %v", err)
		}
	}
	rec := readTestPublishRecord(t, target)
	if rec.PublishCount != workers || !rec.HasActorJWT {
		t.Errorf("concurrent publish record = %+v, want PublishCount=%d", rec, workers)
	}
	stale, err := filepath.Glob(filepath.Join(target, csiPublishRecordTmpGlob))
	if err != nil || len(stale) != 0 {
		t.Errorf("leftover temp files = %v (err=%v), want none", stale, err)
	}
}

func TestCSIDriverCmdAndSplitServers(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing driver name", []string{"--controller-listen=127.0.0.1:0"}},
		{"missing listen flags", []string{"--driver-name=test.csi.ate.dev"}},
		{"unexpected positional arg", []string{"--driver-name=test.csi.ate.dev", "--controller-listen=127.0.0.1:0", "extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newCSIDriverCmd()
			cmd.SetArgs(tc.args)
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			if err := cmd.Execute(); err == nil {
				t.Fatalf("Execute(%v) succeeded, want error", tc.args)
			}
		})
	}

	sockPath := shortSocketPath(t, "node.sock")
	if err := os.WriteFile(sockPath, []byte("stale"), 0o600); err != nil {
		t.Fatalf("creating stale socket placeholder: %v", err)
	}

	running, err := startCSIDriver("split.csi.ate.dev", "node-split", "127.0.0.1:0", sockPath, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startCSIDriver: %v", err)
	}
	defer running.stop()

	if fi, err := os.Stat(sockPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("node socket perm = %v (err=%v), want 0600", fi.Mode().Perm(), err)
	}

	ctx := t.Context()
	ctrlConn := dialTestGRPC(t, running.controllerAddr)
	ctrlCaps, err := csi.NewIdentityClient(ctrlConn).GetPluginCapabilities(ctx, &csi.GetPluginCapabilitiesRequest{})
	if err != nil || len(ctrlCaps.GetCapabilities()) != 1 {
		t.Fatalf("controller GetPluginCapabilities = %v, %v, want 1 capability", ctrlCaps, err)
	}
	healthResp, err := healthpb.NewHealthClient(ctrlConn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || healthResp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("controller Health.Check = %v, %v, want SERVING", healthResp, err)
	}
	if _, err := csi.NewNodeClient(ctrlConn).NodeGetInfo(ctx, &csi.NodeGetInfoRequest{}); status.Code(err) != codes.Unimplemented {
		t.Errorf("controller NodeGetInfo = %v, want Unimplemented", err)
	}

	nodeConn := dialTestGRPC(t, "unix://"+sockPath)
	nodeCaps, err := csi.NewIdentityClient(nodeConn).GetPluginCapabilities(ctx, &csi.GetPluginCapabilitiesRequest{})
	if err != nil || len(nodeCaps.GetCapabilities()) != 0 {
		t.Fatalf("node GetPluginCapabilities = %v, %v, want empty", nodeCaps, err)
	}
	nodeInfo, err := csi.NewNodeClient(nodeConn).NodeGetInfo(ctx, &csi.NodeGetInfoRequest{})
	if err != nil || nodeInfo.GetNodeId() != "node-split" {
		t.Fatalf("node NodeGetInfo = %v, %v, want node-split", nodeInfo, err)
	}

	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + running.healthAddr + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/readyz status = %d, want 200", resp.StatusCode)
	}

	running.stop()
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Errorf("node socket still exists after stop: %v", err)
	}

	// Verify context cancellation stops the cobra command cleanly.
	cmdCtx, cancel := context.WithCancel(t.Context())
	cmd := newCSIDriverCmd()
	cmd.SetContext(cmdCtx)
	cmd.SetArgs([]string{"--driver-name=cancel.csi.ate.dev", "--controller-listen=127.0.0.1:0"})
	done := make(chan error, 1)
	go func() { done <- cmd.Execute() }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cmd.Execute after cancel = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cmd.Execute did not exit after context cancellation")
	}
}
