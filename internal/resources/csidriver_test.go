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

package resources

import (
	"testing"

	"go.ate.dev/substrate/api/ateapi/v1"
)

func TestCSIDriverActorTokenAudience(t *testing.T) {
	for _, tt := range []struct {
		name   string
		driver *ateapi.CsiDriver
		want   string
	}{
		{name: "nil driver"},
		{name: "actor_token omitted", driver: &ateapi.CsiDriver{DriverName: "nfs.csi.k8s.io"}},
		{name: "actor_token disabled", driver: &ateapi.CsiDriver{DriverName: "nfs.csi.k8s.io", ActorToken: &ateapi.CsiDriverActorTokenConfig{}}},
		{name: "disabled with audience returns empty", driver: &ateapi.CsiDriver{DriverName: "nfs.csi.k8s.io", ActorToken: &ateapi.CsiDriverActorTokenConfig{Audience: "api://AzureADTokenExchange"}}},
		{name: "enabled returns audience", driver: &ateapi.CsiDriver{DriverName: "nfs.csi.k8s.io", ActorToken: &ateapi.CsiDriverActorTokenConfig{Enabled: true, Audience: "api://AzureADTokenExchange"}}, want: "api://AzureADTokenExchange"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := CSIDriverActorTokenAudience(tt.driver); got != tt.want {
				t.Errorf("CSIDriverActorTokenAudience() = %q, want %q", got, tt.want)
			}
		})
	}
}
