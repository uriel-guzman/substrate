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
	"os"
	"path/filepath"
	"sync"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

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

const csiPublishRecordFile = "csi-publish.json"

type testCSIDriver struct {
	csi.UnimplementedIdentityServer
	csi.UnimplementedControllerServer
	csi.UnimplementedNodeServer

	driverName string
	nodeID     string

	mu           sync.Mutex
	stageCount   map[string]int
	publishCount map[string]int
}

func newTestCSIDriver(driverName, nodeID string) *testCSIDriver {
	return &testCSIDriver{
		driverName:   driverName,
		nodeID:       nodeID,
		stageCount:   make(map[string]int),
		publishCount: make(map[string]int),
	}
}

func (d *testCSIDriver) GetPluginInfo(_ context.Context, _ *csi.GetPluginInfoRequest) (*csi.GetPluginInfoResponse, error) {
	return &csi.GetPluginInfoResponse{
		Name:          d.driverName,
		VendorVersion: "e2e-test-1",
	}, nil
}

func (d *testCSIDriver) GetPluginCapabilities(_ context.Context, _ *csi.GetPluginCapabilitiesRequest) (*csi.GetPluginCapabilitiesResponse, error) {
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

func (d *testCSIDriver) Probe(_ context.Context, _ *csi.ProbeRequest) (*csi.ProbeResponse, error) {
	return &csi.ProbeResponse{}, nil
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

func (d *testCSIDriver) DeleteVolume(_ context.Context, _ *csi.DeleteVolumeRequest) (*csi.DeleteVolumeResponse, error) {
	return &csi.DeleteVolumeResponse{}, nil
}

func (d *testCSIDriver) ControllerPublishVolume(_ context.Context, req *csi.ControllerPublishVolumeRequest) (*csi.ControllerPublishVolumeResponse, error) {
	return &csi.ControllerPublishVolumeResponse{
		PublishContext: map[string]string{"node": req.GetNodeId()},
	}, nil
}

func (d *testCSIDriver) ControllerUnpublishVolume(_ context.Context, _ *csi.ControllerUnpublishVolumeRequest) (*csi.ControllerUnpublishVolumeResponse, error) {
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
	if req.GetStagingTargetPath() != "" {
		if err := os.MkdirAll(req.GetStagingTargetPath(), 0o755); err != nil {
			return nil, status.Errorf(codes.Internal, "creating staging dir: %v", err)
		}
	}
	d.mu.Lock()
	d.stageCount[req.GetVolumeId()]++
	d.mu.Unlock()
	return &csi.NodeStageVolumeResponse{}, nil
}

func (d *testCSIDriver) NodeUnstageVolume(_ context.Context, req *csi.NodeUnstageVolumeRequest) (*csi.NodeUnstageVolumeResponse, error) {
	if p := req.GetStagingTargetPath(); p != "" {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("csidriver: removing staging dir %s: %v", p, err)
		}
	}
	return &csi.NodeUnstageVolumeResponse{}, nil
}

func (d *testCSIDriver) NodePublishVolume(_ context.Context, req *csi.NodePublishVolumeRequest) (*csi.NodePublishVolumeResponse, error) {
	target := req.GetTargetPath()
	if target == "" {
		return nil, status.Error(codes.InvalidArgument, "target_path is required")
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return nil, status.Errorf(codes.Internal, "creating target dir: %v", err)
	}

	d.mu.Lock()
	key := req.GetVolumeId() + "\x00" + target
	d.publishCount[key]++
	pubCount := d.publishCount[key]
	stgCount := d.stageCount[req.GetVolumeId()]
	d.mu.Unlock()

	actorJWT, hasActorJWT := req.GetSecrets()[volume_csi.ActorJWTSecretKey]
	rec := csiPublishRecord{
		DriverName:        d.driverName,
		VolumeID:          req.GetVolumeId(),
		StagingTargetPath: req.GetStagingTargetPath(),
		ActorJWT:          actorJWT,
		HasActorJWT:       hasActorJWT,
		StageCount:        stgCount,
		PublishCount:      pubCount,
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshaling publish record: %v", err)
	}
	tmpPath := filepath.Join(target, "."+csiPublishRecordFile+".tmp")
	finalPath := filepath.Join(target, csiPublishRecordFile)
	if err := os.WriteFile(tmpPath, payload, 0o644); err != nil {
		return nil, status.Errorf(codes.Internal, "writing publish record: %v", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, status.Errorf(codes.Internal, "renaming publish record: %v", err)
	}
	return &csi.NodePublishVolumeResponse{}, nil
}

func (d *testCSIDriver) NodeUnpublishVolume(_ context.Context, req *csi.NodeUnpublishVolumeRequest) (*csi.NodeUnpublishVolumeResponse, error) {
	if target := req.GetTargetPath(); target != "" {
		if err := os.Remove(filepath.Join(target, csiPublishRecordFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, status.Errorf(codes.Internal, "removing publish record: %v", err)
		}
		// Per the CSI spec, the driver removes the target_path it created on
		// NodePublishVolume.
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, status.Errorf(codes.Internal, "removing target dir: %v", err)
		}
	}
	return &csi.NodeUnpublishVolumeResponse{}, nil
}

func newCSIDriverServer(driver *testCSIDriver, serveController, serveNode bool) *grpc.Server {
	srv := grpc.NewServer()
	csi.RegisterIdentityServer(srv, driver)
	if serveController {
		csi.RegisterControllerServer(srv, driver)
		healthpb.RegisterHealthServer(srv, health.NewServer())
	}
	if serveNode {
		csi.RegisterNodeServer(srv, driver)
	}
	return srv
}

func newCSIDriverCmd() *cobra.Command {
	var driverName, nodeID, controllerListen, nodeSocket string
	cmd := &cobra.Command{
		Use:   "csidriver",
		Short: "Serve a minimal recording CSI Identity/Controller/Node driver for e2e tests.",
		RunE: func(_ *cobra.Command, _ []string) error {
			if driverName == "" {
				return errors.New("--driver-name is required")
			}
			if controllerListen == "" && nodeSocket == "" {
				return errors.New("at least one of --controller-listen or --node-socket must be set")
			}
			if nodeID == "" {
				nodeID, _ = os.Hostname()
			}
			driver := newTestCSIDriver(driverName, nodeID)
			errCh := make(chan error, 2)

			if controllerListen != "" {
				lis, err := net.Listen("tcp", controllerListen)
				if err != nil {
					return fmt.Errorf("listening on %s: %w", controllerListen, err)
				}
				srv := newCSIDriverServer(driver, true, false)
				log.Printf("csidriver %q controller listening on %s", driverName, lis.Addr())
				go func() { errCh <- srv.Serve(lis) }()
			}

			if nodeSocket != "" {
				if err := os.MkdirAll(filepath.Dir(nodeSocket), 0o755); err != nil {
					return fmt.Errorf("creating node socket dir: %w", err)
				}
				if err := os.Remove(nodeSocket); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("removing stale node socket: %w", err)
				}
				lis, err := net.Listen("unix", nodeSocket)
				if err != nil {
					return fmt.Errorf("listening on unix socket %s: %w", nodeSocket, err)
				}
				srv := newCSIDriverServer(driver, false, true)
				log.Printf("csidriver %q node plugin listening on %s", driverName, nodeSocket)
				go func() { errCh <- srv.Serve(lis) }()
			}

			return <-errCh
		},
	}
	cmd.Flags().StringVar(&driverName, "driver-name", "", "CSI driver name returned by GetPluginInfo")
	cmd.Flags().StringVar(&nodeID, "node-id", "", "Node ID returned by NodeGetInfo (defaults to hostname)")
	cmd.Flags().StringVar(&controllerListen, "controller-listen", "", "TCP address for CSI Controller + Identity + Health gRPC server (e.g. :50051)")
	cmd.Flags().StringVar(&nodeSocket, "node-socket", "", "Unix socket path for CSI Node + Identity gRPC server (e.g. /csi/csi.sock)")
	return cmd
}
