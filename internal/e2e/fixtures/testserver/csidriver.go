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
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"go.ate.dev/substrate/internal/pluginsocket"
	volume_csi "go.ate.dev/substrate/internal/volume/csi"
)

// csiPublishRecord is written as csi-publish.json into each published volume's
// target path so actors (such as the e2e probe) can inspect the exact per-actor
// JWT and CSI call counts delivered by atelet.
type csiPublishRecord struct {
	DriverName        string `json:"driverName"`
	VolumeID          string `json:"volumeId"`
	StagingTargetPath string `json:"stagingTargetPath"`
	ActorJWT          string `json:"actorJwt"`
	HasActorJWT       bool   `json:"hasActorJwt"`
	StageCount        int    `json:"stageCount"`
	PublishCount      int    `json:"publishCount"`
}

const (
	csiPublishRecordFile    = "csi-publish.json"
	csiPublishRecordTmpGlob = "." + csiPublishRecordFile + ".tmp-*"
)

type publishKey struct {
	volumeID   string
	targetPath string
}

type testCSIDriver struct {
	csi.UnimplementedControllerServer
	csi.UnimplementedNodeServer

	driverName string
	nodeID     string

	mu           sync.Mutex
	stageCount   map[string]int
	publishCount map[publishKey]int
}

type csiIdentityServer struct {
	csi.UnimplementedIdentityServer
	driverName      string
	serveController bool
}

func newTestCSIDriver(driverName, nodeID string) *testCSIDriver {
	return &testCSIDriver{
		driverName:   driverName,
		nodeID:       nodeID,
		stageCount:   make(map[string]int),
		publishCount: make(map[publishKey]int),
	}
}

func (s *csiIdentityServer) GetPluginInfo(_ context.Context, _ *csi.GetPluginInfoRequest) (*csi.GetPluginInfoResponse, error) {
	return &csi.GetPluginInfoResponse{
		Name:          s.driverName,
		VendorVersion: "e2e-test-1",
	}, nil
}

func (s *csiIdentityServer) GetPluginCapabilities(_ context.Context, _ *csi.GetPluginCapabilitiesRequest) (*csi.GetPluginCapabilitiesResponse, error) {
	if !s.serveController {
		return &csi.GetPluginCapabilitiesResponse{}, nil
	}
	return &csi.GetPluginCapabilitiesResponse{
		Capabilities: []*csi.PluginCapability{{
			Type: &csi.PluginCapability_Service_{
				Service: &csi.PluginCapability_Service{
					Type: csi.PluginCapability_Service_CONTROLLER_SERVICE,
				},
			},
		}},
	}, nil
}

func (s *csiIdentityServer) Probe(_ context.Context, _ *csi.ProbeRequest) (*csi.ProbeResponse, error) {
	return &csi.ProbeResponse{Ready: wrapperspb.Bool(true)}, nil
}

func requireAbsPath(field, p string) error {
	if p == "" {
		return status.Errorf(codes.InvalidArgument, "%s is required", field)
	}
	if !filepath.IsAbs(p) {
		return status.Errorf(codes.InvalidArgument, "%s must be absolute", field)
	}
	return nil
}

func (d *testCSIDriver) ControllerGetCapabilities(_ context.Context, _ *csi.ControllerGetCapabilitiesRequest) (*csi.ControllerGetCapabilitiesResponse, error) {
	return &csi.ControllerGetCapabilitiesResponse{
		Capabilities: []*csi.ControllerServiceCapability{
			{Type: &csi.ControllerServiceCapability_Rpc{Rpc: &csi.ControllerServiceCapability_RPC{Type: csi.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME}}},
			{Type: &csi.ControllerServiceCapability_Rpc{Rpc: &csi.ControllerServiceCapability_RPC{Type: csi.ControllerServiceCapability_RPC_PUBLISH_UNPUBLISH_VOLUME}}},
		},
	}, nil
}

func (d *testCSIDriver) CreateVolume(_ context.Context, req *csi.CreateVolumeRequest) (*csi.CreateVolumeResponse, error) {
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "volume name is required")
	}
	return &csi.CreateVolumeResponse{
		Volume: &csi.Volume{
			VolumeId:      "vol-" + req.GetName(),
			CapacityBytes: req.GetCapacityRange().GetRequiredBytes(),
			VolumeContext: req.GetParameters(),
		},
	}, nil
}

func (d *testCSIDriver) DeleteVolume(_ context.Context, req *csi.DeleteVolumeRequest) (*csi.DeleteVolumeResponse, error) {
	if req.GetVolumeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	return &csi.DeleteVolumeResponse{}, nil
}

func (d *testCSIDriver) ControllerPublishVolume(_ context.Context, req *csi.ControllerPublishVolumeRequest) (*csi.ControllerPublishVolumeResponse, error) {
	if req.GetVolumeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	if req.GetNodeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "node_id is required")
	}
	return &csi.ControllerPublishVolumeResponse{
		PublishContext: map[string]string{"node": req.GetNodeId()},
	}, nil
}

func (d *testCSIDriver) ControllerUnpublishVolume(_ context.Context, req *csi.ControllerUnpublishVolumeRequest) (*csi.ControllerUnpublishVolumeResponse, error) {
	if req.GetVolumeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	if req.GetNodeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "node_id is required")
	}
	return &csi.ControllerUnpublishVolumeResponse{}, nil
}

func (d *testCSIDriver) NodeGetCapabilities(_ context.Context, _ *csi.NodeGetCapabilitiesRequest) (*csi.NodeGetCapabilitiesResponse, error) {
	return &csi.NodeGetCapabilitiesResponse{
		Capabilities: []*csi.NodeServiceCapability{
			{Type: &csi.NodeServiceCapability_Rpc{Rpc: &csi.NodeServiceCapability_RPC{Type: csi.NodeServiceCapability_RPC_STAGE_UNSTAGE_VOLUME}}},
		},
	}, nil
}

func (d *testCSIDriver) NodeGetInfo(_ context.Context, _ *csi.NodeGetInfoRequest) (*csi.NodeGetInfoResponse, error) {
	return &csi.NodeGetInfoResponse{NodeId: d.nodeID}, nil
}

func (d *testCSIDriver) NodeStageVolume(_ context.Context, req *csi.NodeStageVolumeRequest) (*csi.NodeStageVolumeResponse, error) {
	if len(req.GetSecrets()) > 0 {
		return nil, status.Error(codes.InvalidArgument, "NodeStageVolume must not receive secrets")
	}
	if req.GetVolumeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	staging := req.GetStagingTargetPath()
	if err := requireAbsPath("staging_target_path", staging); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return nil, status.Errorf(codes.Internal, "creating staging dir: %v", err)
	}
	d.stageCount[req.GetVolumeId()]++
	return &csi.NodeStageVolumeResponse{}, nil
}

func (d *testCSIDriver) NodeUnstageVolume(_ context.Context, req *csi.NodeUnstageVolumeRequest) (*csi.NodeUnstageVolumeResponse, error) {
	if req.GetVolumeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	staging := req.GetStagingTargetPath()
	if err := requireAbsPath("staging_target_path", staging); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := os.Remove(staging); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, status.Errorf(codes.Internal, "removing staging dir: %v", err)
	}
	return &csi.NodeUnstageVolumeResponse{}, nil
}

func (d *testCSIDriver) NodePublishVolume(_ context.Context, req *csi.NodePublishVolumeRequest) (*csi.NodePublishVolumeResponse, error) {
	volumeID := req.GetVolumeId()
	if volumeID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	target := req.GetTargetPath()
	if err := requireAbsPath("target_path", target); err != nil {
		return nil, err
	}

	// Serialize filesystem writes and count updates under d.mu so concurrent
	// publishes and unpublishes cannot reorder records or race on target removal.
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := os.MkdirAll(target, 0o755); err != nil {
		return nil, status.Errorf(codes.Internal, "creating target dir: %v", err)
	}
	// Apply explicit mode bits so a restrictive process umask cannot hide the
	// directory or publish record from a nonroot probe container.
	if err := os.Chmod(target, 0o755); err != nil {
		return nil, status.Errorf(codes.Internal, "chmod target dir: %v", err)
	}

	key := publishKey{volumeID: volumeID, targetPath: target}
	pubCount := d.publishCount[key] + 1
	actorJWT, hasActorJWT := req.GetSecrets()[volume_csi.ActorJWTSecretKey]
	rec := csiPublishRecord{
		DriverName:        d.driverName,
		VolumeID:          volumeID,
		StagingTargetPath: req.GetStagingTargetPath(),
		ActorJWT:          actorJWT,
		HasActorJWT:       hasActorJWT,
		StageCount:        d.stageCount[volumeID],
		PublishCount:      pubCount,
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshaling publish record: %v", err)
	}

	if err := writePublishRecord(target, payload); err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	d.publishCount[key] = pubCount
	return &csi.NodePublishVolumeResponse{}, nil
}

func writePublishRecord(target string, payload []byte) error {
	tmpFile, err := os.CreateTemp(target, csiPublishRecordTmpGlob)
	if err != nil {
		return fmt.Errorf("creating publish record temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("writing publish record: %w", err)
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod publish record: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("closing publish record: %w", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(target, csiPublishRecordFile)); err != nil {
		return fmt.Errorf("renaming publish record: %w", err)
	}
	keep = true
	return nil
}

func (d *testCSIDriver) NodeUnpublishVolume(_ context.Context, req *csi.NodeUnpublishVolumeRequest) (*csi.NodeUnpublishVolumeResponse, error) {
	if req.GetVolumeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	target := req.GetTargetPath()
	if err := requireAbsPath("target_path", target); err != nil {
		return nil, err
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if err := os.Remove(filepath.Join(target, csiPublishRecordFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, status.Errorf(codes.Internal, "removing publish record: %v", err)
	}
	if stale, err := filepath.Glob(filepath.Join(target, csiPublishRecordTmpGlob)); err == nil {
		for _, p := range stale {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, status.Errorf(codes.Internal, "removing stale publish temp file: %v", err)
			}
		}
	}
	// Per the CSI spec, the driver removes the target_path it created on
	// NodePublishVolume.
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, status.Errorf(codes.Internal, "removing target dir: %v", err)
	}
	return &csi.NodeUnpublishVolumeResponse{}, nil
}

func newCSIDriverServer(driver *testCSIDriver, serveController, serveNode bool) *grpc.Server {
	srv := grpc.NewServer()
	csi.RegisterIdentityServer(srv, &csiIdentityServer{
		driverName:      driver.driverName,
		serveController: serveController,
	})
	if serveController {
		csi.RegisterControllerServer(srv, driver)
		healthpb.RegisterHealthServer(srv, health.NewServer())
	}
	if serveNode {
		csi.RegisterNodeServer(srv, driver)
	}
	return srv
}

type runningCSIDriver struct {
	controllerAddr string
	healthAddr     string
	nodeSocket     string
	errCh          chan error
	stop           func()
}

func startCSIDriver(driverName, nodeID, controllerListen, nodeSocket, healthListen string) (*runningCSIDriver, error) {
	if driverName == "" {
		return nil, errors.New("--driver-name is required")
	}
	if controllerListen == "" && nodeSocket == "" {
		return nil, errors.New("at least one of --controller-listen or --node-socket must be set")
	}
	if nodeID == "" {
		var err error
		nodeID, err = os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("resolving default node ID from hostname: %w", err)
		}
	}

	var (
		ctrlLis, nodeLis, healthLis net.Listener
		err                         error
		started                     bool
	)
	defer func() {
		if started {
			return
		}
		for _, lis := range []net.Listener{ctrlLis, nodeLis, healthLis} {
			if lis != nil {
				_ = lis.Close()
			}
		}
		if nodeLis != nil {
			_ = os.Remove(nodeSocket)
		}
	}()

	if controllerListen != "" {
		ctrlLis, err = net.Listen("tcp", controllerListen)
		if err != nil {
			return nil, fmt.Errorf("listening on %s: %w", controllerListen, err)
		}
	}
	if nodeSocket != "" {
		nodeLis, err = pluginsocket.Listen(nodeSocket)
		if err != nil {
			return nil, fmt.Errorf("listening on unix socket %s: %w", nodeSocket, err)
		}
	}
	// Bound after the CSI listeners so a /readyz 200 never precedes them.
	if healthListen != "" {
		healthLis, err = net.Listen("tcp", healthListen)
		if err != nil {
			return nil, fmt.Errorf("listening for health on %s: %w", healthListen, err)
		}
	}

	driver := newTestCSIDriver(driverName, nodeID)
	errCh := make(chan error, 3)
	var stopFns []func()
	var stopOnce sync.Once
	var wg sync.WaitGroup

	if ctrlLis != nil {
		srv := newCSIDriverServer(driver, true, false)
		stopFns = append(stopFns, srv.GracefulStop)
		log.Printf("testserver csidriver: %q controller listening on %s", driverName, ctrlLis.Addr())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Serve(ctrlLis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				errCh <- err
			}
		}()
	}
	if nodeLis != nil {
		srv := newCSIDriverServer(driver, false, true)
		stopFns = append(stopFns, srv.GracefulStop)
		log.Printf("testserver csidriver: %q node plugin listening on %s", driverName, nodeSocket)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Serve(nodeLis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				errCh <- err
			}
		}()
	}
	if healthLis != nil {
		httpSrv := &http.Server{
			Handler:           newHealthHandler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		stopFns = append(stopFns, func() { _ = httpSrv.Close() })
		log.Printf("testserver csidriver: %q serving /readyz on %s", driverName, healthLis.Addr())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := httpSrv.Serve(healthLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	started = true
	res := &runningCSIDriver{
		nodeSocket: nodeSocket,
		errCh:      errCh,
		stop: func() {
			stopOnce.Do(func() {
				for _, fn := range stopFns {
					fn()
				}
				wg.Wait()
				if nodeSocket != "" {
					_ = os.Remove(nodeSocket)
				}
			})
		},
	}
	if ctrlLis != nil {
		res.controllerAddr = ctrlLis.Addr().String()
	}
	if healthLis != nil {
		res.healthAddr = healthLis.Addr().String()
	}
	return res, nil
}

func newCSIDriverCmd() *cobra.Command {
	var driverName, nodeID, controllerListen, nodeSocket, healthListen string
	cmd := &cobra.Command{
		Use:   "csidriver",
		Short: "Serve a minimal recording CSI Identity/Controller/Node driver for e2e tests.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stopSig := signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
			defer stopSig()

			running, err := startCSIDriver(driverName, nodeID, controllerListen, nodeSocket, healthListen)
			if err != nil {
				return err
			}
			defer running.stop()

			select {
			case <-ctx.Done():
				return nil
			case err := <-running.errCh:
				return err
			}
		},
	}
	cmd.Flags().StringVar(&driverName, "driver-name", "", "CSI driver name returned by GetPluginInfo")
	cmd.Flags().StringVar(&nodeID, "node-id", "", "Node ID returned by NodeGetInfo (defaults to hostname)")
	cmd.Flags().StringVar(&controllerListen, "controller-listen", "", "TCP address for CSI Controller + Identity + Health gRPC server (e.g. :50051)")
	cmd.Flags().StringVar(&nodeSocket, "node-socket", "", "Unix socket path for CSI Node + Identity gRPC server (e.g. /csi/csi.sock)")
	cmd.Flags().StringVar(&healthListen, "health-listen", "", "TCP address for an HTTP/1.1 /readyz listener bound after the CSI listeners")
	return cmd
}
