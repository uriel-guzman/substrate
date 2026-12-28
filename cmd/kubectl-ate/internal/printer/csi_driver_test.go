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

package printer

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.ate.dev/substrate/api/ateapi/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestPrintCSIDrivers(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pinNow(t, now)

	csiNFS := &ateapi.CsiDriver{
		Metadata:           &ateapi.ResourceMetadata{Name: "csi-nfs", Uid: "u-1", Version: 1, CreateTime: timestamppb.New(now.Add(-10 * time.Minute))},
		DriverName:         "nfs.csi.k8s.io",
		ControllerEndpoint: &ateapi.CsiDriverEndpoint{Host: "csi-nfs.kube-system.svc", Port: 50052},
		Tls:                &ateapi.CsiDriverTlsConfig{ServerName: "csi-nfs.kube-system.svc"},
	}
	csiPD := &ateapi.CsiDriver{
		Metadata:           &ateapi.ResourceMetadata{Name: "csi-pd", CreateTime: timestamppb.New(now.Add(-5 * time.Hour))},
		DriverName:         "pd.csi.storage.gke.io",
		ControllerEndpoint: &ateapi.CsiDriverEndpoint{Host: "::1", Port: 9000},
		ActorToken:         &ateapi.CsiDriverActorTokenConfig{},
	}
	csiFUSE := &ateapi.CsiDriver{
		Metadata:           &ateapi.ResourceMetadata{Name: "csi-fuse", CreateTime: timestamppb.New(now.Add(-2 * time.Hour))},
		DriverName:         "fuse.csi.example.com",
		ControllerEndpoint: &ateapi.CsiDriverEndpoint{Host: "10.0.0.5", Port: 50053},
		ActorToken:         &ateapi.CsiDriverActorTokenConfig{Enabled: true, Audience: "api://AzureADTokenExchange"},
	}

	const longAudience = "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/substrate-pool/providers/substrate-idp"
	csiWIF := &ateapi.CsiDriver{
		Metadata:           &ateapi.ResourceMetadata{Name: "csi-wif", CreateTime: timestamppb.New(now.Add(-3 * time.Hour))},
		DriverName:         "wif.csi.example.com",
		ControllerEndpoint: &ateapi.CsiDriverEndpoint{Host: "10.0.0.6", Port: 50054},
		ActorToken:         &ateapi.CsiDriverActorTokenConfig{Enabled: true, Audience: longAudience},
	}

	var buf bytes.Buffer
	if err := PrintCSIDriversTo(&buf, []*ateapi.CsiDriver{csiPD, csiWIF, csiNFS, csiFUSE}, "table"); err != nil {
		t.Fatalf("PrintCSIDriversTo(table) error = %v", err)
	}
	wantTable := "NAME       DRIVER                  CONTROLLER-ENDPOINT             TLS                   ACTOR-TOKEN                                AGE\n" +
		"csi-fuse   fuse.csi.example.com    10.0.0.5:50053                  disabled              api://AzureADTokenExchange                 120m\n" +
		"csi-nfs    nfs.csi.k8s.io          csi-nfs.kube-system.svc:50052   mtls (pod-identity)   disabled                                   10m\n" +
		"csi-pd     pd.csi.storage.gke.io   [::1]:9000                      disabled              disabled                                   5h\n" +
		"csi-wif    wif.csi.example.com     10.0.0.6:50054                  disabled              //iam.googleapis.com/projects/1234567...   3h\n"
	if diff := cmp.Diff(wantTable, buf.String()); diff != "" {
		t.Errorf("table mismatch (-want +got):\n%s", diff)
	}

	for _, tc := range []struct {
		name, format string
		driver       *ateapi.CsiDriver
		single       bool
		wantSub      []string
		wantErr      bool
	}{
		{name: "list json", driver: csiNFS, format: "json", wantSub: []string{`"csiDrivers"`, `"driverName": "nfs.csi.k8s.io"`}},
		{name: "list yaml", driver: csiNFS, format: "yaml", wantSub: []string{"csiDrivers:", "driverName: nfs.csi.k8s.io"}},
		{name: "single json bare object", driver: csiNFS, single: true, format: "json", wantSub: []string{`"driverName": "nfs.csi.k8s.io"`, `"uid": "u-1"`}},
		{name: "single yaml bare object", driver: csiNFS, single: true, format: "yaml", wantSub: []string{"driverName: nfs.csi.k8s.io", "uid: u-1", `version: "1"`}},
		{name: "list json with actor_token", driver: csiWIF, format: "json", wantSub: []string{`"actorToken"`, `"enabled": true`, `"audience": "` + longAudience + `"`}},
		{name: "list yaml with actor_token", driver: csiWIF, format: "yaml", wantSub: []string{"actorToken:", "enabled: true", "audience: " + longAudience}},
		{name: "single json with actor_token", driver: csiWIF, single: true, format: "json", wantSub: []string{`"actorToken"`, `"enabled": true`, `"audience": "` + longAudience + `"`}},
		{name: "single yaml with actor_token", driver: csiWIF, single: true, format: "yaml", wantSub: []string{"actorToken:", "enabled: true", "audience: " + longAudience}},
		{name: "single table", driver: csiNFS, single: true, format: "table", wantSub: []string{"NAME", "ACTOR-TOKEN", "csi-nfs   nfs.csi.k8s.io   csi-nfs.kube-system.svc:50052   mtls (pod-identity)   disabled      10m"}},
		{name: "unsupported list format", driver: csiNFS, format: "xml", wantErr: true},
		{name: "unsupported single format", driver: csiNFS, single: true, format: "xml", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			var err error
			if tc.single {
				err = PrintCSIDriverTo(&out, tc.driver, tc.format)
			} else {
				err = PrintCSIDriversTo(&out, []*ateapi.CsiDriver{tc.driver}, tc.format)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
			for _, w := range tc.wantSub {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output = %q, want substring %q", out.String(), w)
				}
			}
		})
	}
}
