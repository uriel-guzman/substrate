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

// Package csiactortoken exercises per-actor worker JWT authentication for CSI
// ExternalVolumes against a live cluster:
//
//   - Cold mount with secrets["ate.dev/actor_jwt"] on NodePublishVolume only
//     (NodeStageVolume rejects any secrets) and cryptographic verification of
//     the minted worker-for-actor.ate.dev JWT claims.
//   - Warm cache hit across multiple volumes on the same CSI driver and across
//     a quick suspend/resume cycle on the same node.
//   - Multi-driver volume filtering when two CsiDrivers share the same custom
//     STS audience, alongside a plain CsiDriver with actor_token unset.
//   - Control-plane enforcement on WorkerService.MintWorkerActorJwt (single
//     audience, no driver audience without csi_driver_name, disabled driver,
//     zero bound volumes).
//
// Pre-expiry background NodePublishVolume republish refresh (which fires at
// 25% remaining TTL, 42-45m for the hardcoded 1h workerActorJWTLifetime) is
// covered deterministically in cmd/atelet/csi_actor_token_integration_test.go
// and cmd/atelet/csi_token_refresher_test.go.
package csiactortoken

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/ptr"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/actoridjwt"
	"go.ate.dev/substrate/internal/ateclient"
	"go.ate.dev/substrate/internal/e2e"
	"go.ate.dev/substrate/internal/installdefaults"
	"go.ate.dev/substrate/internal/localjwtauthority"
	"go.ate.dev/substrate/internal/nodepath"
	"go.ate.dev/substrate/internal/oidcjwt"
	"go.ate.dev/substrate/internal/podidentity"
	"go.ate.dev/substrate/internal/preview"
	"go.ate.dev/substrate/internal/resources"
)

const (
	atespace        = "csiactortoken"
	probeName       = e2e.ProbeName
	sharedAudience  = "api://AzureADTokenExchange"
	csiCtrlPort     = 50051
	csiPublishFile  = "csi-publish.json"
	mountPathA1     = "/mnt/csi-auth-a1"
	mountPathA2     = "/mnt/csi-auth-a2"
	mountPathB1     = "/mnt/csi-auth-b1"
	mountPathPlain  = "/mnt/csi-plain"
	extVolumeBytes  = 1 << 30
	rolloutTimeout  = 3 * time.Minute
	pollInterval    = 2 * time.Second
	clusterReadWait = 2 * time.Minute
)

// publishRecord mirrors testserver's csiPublishRecord written on NodePublishVolume.
type publishRecord struct {
	DriverName        string `json:"driverName"`
	VolumeID          string `json:"volumeId"`
	StagingTargetPath string `json:"stagingTargetPath"`
	ActorJWT          string `json:"actorJwt"`
	HasActorJWT       bool   `json:"hasActorJwt"`
	StageCount        int    `json:"stageCount"`
	PublishCount      int    `json:"publishCount"`
}

// redacted returns a copy safe to log in test failures.
func (r publishRecord) redacted() publishRecord {
	if r.ActorJWT != "" {
		r.ActorJWT = fmt.Sprintf("<redacted %d bytes>", len(r.ActorJWT))
	}
	return r
}

type deployedCSIDriver struct {
	resourceName string
	driverName   string
	className    string
}

type staticPoolKeySource struct {
	pool *localjwtauthority.ConcretePool
}

func (s staticPoolKeySource) Keys(context.Context) ([]*oidcjwt.KeyAndID, error) {
	vkeys, err := s.pool.VerificationKeys()
	if err != nil {
		return nil, err
	}
	out := make([]*oidcjwt.KeyAndID, 0, len(vkeys))
	for _, vk := range vkeys {
		out = append(out, &oidcjwt.KeyAndID{KeyID: vk.KeyID, PublicKey: vk.PublicKey})
	}
	return out, nil
}

func newClusterJWTVerifier(t *testing.T, ctx context.Context, clients *e2e.Clients, audience string) *oidcjwt.Verifier {
	t.Helper()
	ns := e2e.SystemNamespace()
	secret, err := clients.K8s.CoreV1().Secrets(ns).Get(ctx, e2e.ResourceName("actor-id-jwt-pool"), metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting actor JWT pool Secret: %v", err)
	}
	pool, err := localjwtauthority.Unmarshal(secret.Data["pool"])
	if err != nil {
		t.Fatalf("decoding actor JWT pool: %v", err)
	}
	cm, err := clients.K8s.CoreV1().ConfigMaps(ns).Get(ctx, e2e.ResourceName("ate-api-server-envvars"), metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting ate-api-server ConfigMap: %v", err)
	}
	issuer := cm.Data["ATE_API_ACTOR_JWT_ISSUER"]
	if issuer == "" {
		t.Fatal("ATE_API_ACTOR_JWT_ISSUER is empty in ate-api-server ConfigMap")
	}
	return oidcjwt.NewVerifier(issuer, []string{audience}, staticPoolKeySource{pool: pool}, oidcjwt.WithSubstrateClaims())
}

// deployTestCSIDriver deploys a recording testserver csidriver Controller
// Deployment + Service and Node DaemonSet in ns, then registers its CsiDriver
// and ExternalVolumeClass in Substrate.
func deployTestCSIDriver(
	t *testing.T,
	ctx context.Context,
	clients *e2e.Clients,
	ns string,
	image string,
	shortTag string,
	actorToken *ateapi.CsiDriverActorTokenConfig,
) deployedCSIDriver {
	t.Helper()
	suffix := ns
	if len(suffix) > 24 {
		suffix = suffix[len(suffix)-24:]
	}
	suffix = strings.Trim(suffix, "-")
	if suffix == "" {
		suffix = "e2e"
	}
	resourceName := fmt.Sprintf("csi-%s-%s", shortTag, suffix)
	driverName := fmt.Sprintf("%s.%s.csi.ate.dev", shortTag, suffix)
	ctrlName := resourceName + "-ctrl"
	nodeName := resourceName + "-node"
	labels := map[string]string{"app": ctrlName}
	nodeLabels := map[string]string{"app": nodeName}

	ctrlDeploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: ctrlName, Namespace: ns},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](1),
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "csi-controller",
						Image: image,
						Args: []string{
							"csidriver",
							"--driver-name=" + driverName,
							fmt.Sprintf("--controller-listen=:%d", csiCtrlPort),
						},
						Ports: []corev1.ContainerPort{{ContainerPort: csiCtrlPort}},
						ReadinessProbe: &corev1.Probe{
							ProbeHandler: corev1.ProbeHandler{
								GRPC: &corev1.GRPCAction{Port: csiCtrlPort},
							},
						},
					}},
				},
			},
		},
	}
	if _, err := clients.K8s.AppsV1().Deployments(ns).Create(ctx, ctrlDeploy, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating CSI controller Deployment %s: %v", ctrlName, err)
	}

	ctrlSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: ctrlName, Namespace: ns},
		Spec: corev1.ServiceSpec{
			Selector: labels,
			Ports: []corev1.ServicePort{{
				Name:       "grpc",
				Port:       csiCtrlPort,
				TargetPort: intstr.FromInt32(csiCtrlPort),
			}},
		},
	}
	if _, err := clients.K8s.CoreV1().Services(ns).Create(ctx, ctrlSvc, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating CSI controller Service %s: %v", ctrlName, err)
	}

	dirOrCreate := corev1.HostPathDirectoryOrCreate
	// testserver csidriver writes csi-publish.json directly into the hostPath
	// target directory without calling mount(2), so Bidirectional mount
	// propagation (and privileged mode) is not needed.
	nodeDS := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: nodeName, Namespace: ns},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: nodeLabels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: nodeLabels},
				Spec: corev1.PodSpec{
					Tolerations: []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
					Containers: []corev1.Container{{
						Name:  "csi-node",
						Image: image,
						Args: []string{
							"csidriver",
							"--driver-name=" + driverName,
							"--node-id=$(NODE_NAME)",
							"--node-socket=/csi/csi.sock",
						},
						Env: []corev1.EnvVar{{
							Name: "NODE_NAME",
							ValueFrom: &corev1.EnvVarSource{
								FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
							},
						}},
						SecurityContext: &corev1.SecurityContext{
							RunAsUser: ptr.To[int64](0),
						},
						VolumeMounts: []corev1.VolumeMount{
							{Name: "socket-dir", MountPath: "/csi"},
							{Name: "ate-base", MountPath: nodepath.BasePath},
						},
					}},
					Volumes: []corev1.Volume{
						{
							Name: "socket-dir",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: "/var/lib/kubelet/plugins/" + driverName,
									Type: &dirOrCreate,
								},
							},
						},
						{
							Name: "ate-base",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: nodepath.BasePath,
									Type: &dirOrCreate,
								},
							},
						},
					},
				},
			},
		},
	}
	if _, err := clients.K8s.AppsV1().DaemonSets(ns).Create(ctx, nodeDS, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating CSI node DaemonSet %s: %v", nodeName, err)
	}

	// Wait for Controller Deployment and Node DaemonSet to become ready.
	if err := wait.PollUntilContextTimeout(ctx, pollInterval, rolloutTimeout, true, func(ctx context.Context) (bool, error) {
		dep, err := clients.K8s.AppsV1().Deployments(ns).Get(ctx, ctrlName, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		if dep.Status.ReadyReplicas < 1 {
			return false, nil
		}
		ds, err := clients.K8s.AppsV1().DaemonSets(ns).Get(ctx, nodeName, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		return ds.Status.DesiredNumberScheduled > 0 && ds.Status.NumberReady == ds.Status.DesiredNumberScheduled, nil
	}); err != nil {
		t.Fatalf("waiting for CSI driver %s pods to be ready: %v", resourceName, err)
	}

	csiDriver := &ateapi.CsiDriver{
		Metadata:   &ateapi.ResourceMetadata{Name: resourceName},
		DriverName: driverName,
		ControllerEndpoint: &ateapi.CsiDriverEndpoint{
			Host: fmt.Sprintf("%s.%s.svc.cluster.local", ctrlName, ns),
			Port: csiCtrlPort,
		},
		ActorToken: actorToken,
	}
	if _, err := clients.SubstrateAPI.CreateCsiDriver(ctx, &ateapi.CreateCsiDriverRequest{CsiDriver: csiDriver}); err != nil {
		t.Fatalf("CreateCsiDriver(%s): %v", resourceName, err)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = clients.SubstrateAPI.DeleteCsiDriver(cleanCtx, &ateapi.DeleteCsiDriverRequest{
			CsiDriver: &ateapi.ObjectRef{Name: resourceName},
		})
	})

	volClass := &ateapi.ExternalVolumeClass{
		Metadata: &ateapi.ResourceMetadata{Name: resourceName},
		Csi: &ateapi.CsiExternalVolumeClass{
			CsiDriver: &ateapi.ObjectRef{Name: resourceName},
		},
	}
	if _, err := clients.SubstrateAPI.CreateExternalVolumeClass(ctx, &ateapi.CreateExternalVolumeClassRequest{
		ExternalVolumeClass: volClass,
	}); err != nil {
		t.Fatalf("CreateExternalVolumeClass(%s): %v", resourceName, err)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = clients.SubstrateAPI.DeleteExternalVolumeClass(cleanCtx, &ateapi.DeleteExternalVolumeClassRequest{
			ExternalVolumeClass: &ateapi.ObjectRef{Name: resourceName},
		})
	})

	return deployedCSIDriver{
		resourceName: resourceName,
		driverName:   driverName,
		className:    resourceName,
	}
}

func readPublishRecord(ctx context.Context, t *testing.T, router *e2e.RouterClient, actorRef resources.ActorRef, mountPath string) publishRecord {
	t.Helper()
	filePath := mountPath + "/" + csiPublishFile
	resp, err := router.Get(ctx, actorRef, "/readfile?path="+filePath)
	if err != nil {
		t.Fatalf("GET /readfile?path=%s: %v", filePath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET /readfile?path=%s: status %d: %s", filePath, resp.StatusCode, body)
	}
	var out map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decoding /readfile response for %s: %v", filePath, err)
	}
	if out["error"] != "" {
		t.Fatalf("probe error reading %s: %s", filePath, out["error"])
	}
	var rec publishRecord
	if err := json.Unmarshal([]byte(out["content"]), &rec); err != nil {
		t.Fatalf("unmarshaling %s (%d bytes): %v", filePath, len(out["content"]), err)
	}
	return rec
}

func ateletClientOnNode(t *testing.T, ctx context.Context, clients *e2e.Clients, node string) ateapi.WorkerServiceClient {
	t.Helper()
	cert, err := podidentity.RequestCertificate(ctx, clients.K8s, node, e2e.SystemNamespace(), installdefaults.AteletServiceAccount, 2*time.Minute)
	if err != nil {
		t.Fatalf("requesting atelet podidentity cert for node %s: %v", node, err)
	}
	tlsCfg, err := e2e.RouterTLSConfig(ctx, &cert)
	if err != nil {
		t.Fatalf("building TLS config: %v", err)
	}
	apiService := installdefaults.APIServiceName
	if n := os.Getenv(ateclient.APIServiceEnv); n != "" {
		apiService = n
	}
	tlsCfg.ServerName = fmt.Sprintf("%s.%s.svc", apiService, e2e.SystemNamespace())
	connectCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	api, err := ateclient.NewClient(connectCtx, e2e.KubeConfig, e2e.KubeContext, "", "", false,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		t.Fatalf("ateclient.NewClient as atelet: %v", err)
	}
	t.Cleanup(api.Close)
	return api.WorkerService()
}

func TestCSIActorToken(t *testing.T) {
	e2e.RequirePreview(t, preview.GateExternalVolumes)
	if _, err := e2e.CheckEnv("KO_DOCKER_REPO"); err != nil {
		t.Fatalf("CheckEnv failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	clients := e2e.GetClients()
	ns := e2e.CreateNamespace(t)

	testServerImage := e2e.ResolveFixtureImage(t, "go.ate.dev/substrate/internal/e2e/fixtures/testserver")

	// Deploy recording CSI drivers: two sharing a custom STS audience,
	// one without actor_token configured, and one with no bound volumes.
	driverA := deployTestCSIDriver(t, ctx, clients, ns.Name, testServerImage, "autha", &ateapi.CsiDriverActorTokenConfig{
		Audience: sharedAudience,
	})
	driverB := deployTestCSIDriver(t, ctx, clients, ns.Name, testServerImage, "authb", &ateapi.CsiDriverActorTokenConfig{
		Audience: sharedAudience,
	})
	driverPlain := deployTestCSIDriver(t, ctx, clients, ns.Name, testServerImage, "plain", nil)
	driverUnused := deployTestCSIDriver(t, ctx, clients, ns.Name, testServerImage, "unused", &ateapi.CsiDriverActorTokenConfig{})

	probeAtespace, _ := e2e.DeployProbe(t, "csiactortoken", e2e.WithProbeImageUser("nonroot:nonroot"))
	src := e2e.SubstrateFixture{
		Atespace:      probeAtespace,
		Name:          probeName,
		PoolNamespace: probeAtespace,
		PoolName:      probeName,
		DeployWith:    "the csiactortoken suite's own DeployProbe",
	}

	tmpl := e2e.CreateSubstrateTemplateFrom(ctx, t, clients, ns.Name, src, e2e.SubstrateTemplateOptions{
		Atespace:     atespace,
		Name:         "probe-" + ns.Name,
		PoolName:     probeName,
		PoolReplicas: 2,
		Labels:       map[string]string{"csiactortoken": ns.Name},
		SnapshotConfig: &ateapi.SnapshotConfig{
			StorageLocation: e2e.SnapshotLocation(t, ns.Name),
		},
		Modify: func(tmpl *ateapi.ActorTemplate) {
			volSpecs := []struct {
				name      string
				mountPath string
				className string
			}{
				{"vol-a1", mountPathA1, driverA.className},
				{"vol-a2", mountPathA2, driverA.className},
				{"vol-b1", mountPathB1, driverB.className},
				{"vol-plain", mountPathPlain, driverPlain.className},
			}
			for _, v := range volSpecs {
				tmpl.Containers[0].VolumeMounts = append(tmpl.Containers[0].VolumeMounts, &ateapi.VolumeMount{
					Name:      v.name,
					MountPath: v.mountPath,
				})
				tmpl.Volumes = append(tmpl.Volumes, &ateapi.Volume{
					Name: v.name,
					External: &ateapi.ExternalVolumeSource{
						Template: &ateapi.ExternalVolumeTemplate{
							CapacityBytes:       extVolumeBytes,
							ExternalVolumeClass: &ateapi.ObjectRef{Name: v.className},
						},
					},
				})
			}
		},
	})

	actorRef := resources.ActorRef{Atespace: atespace, Name: "cat-" + ns.Name}
	if _, err := clients.SubstrateAPI.CreateActor(ctx, &ateapi.CreateActorRequest{
		Actor: &ateapi.Actor{
			Metadata:      &ateapi.ResourceMetadata{Atespace: actorRef.Atespace, Name: actorRef.Name},
			ActorTemplate: e2e.TemplateRef(tmpl),
		},
	}); err != nil {
		t.Fatalf("CreateActor: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_, _ = clients.SubstrateAPI.SuspendActor(cleanCtx, &ateapi.SuspendActorRequest{Actor: actorRef.ToObjectRef()})
		_, _ = clients.SubstrateAPI.DeleteActor(cleanCtx, &ateapi.DeleteActorRequest{Actor: actorRef.ToObjectRef()})
	})

	if _, err := e2e.ResumeActorAwaitCapacity(t, ctx, clients, &ateapi.ResumeActorRequest{Actor: actorRef.ToObjectRef()}); err != nil {
		t.Fatalf("ResumeActor: %v", err)
	}

	actor, err := clients.SubstrateAPI.GetActor(ctx, &ateapi.GetActorRequest{Actor: actorRef.ToObjectRef()})
	if err != nil {
		t.Fatalf("GetActor: %v", err)
	}
	assignedNode := actor.GetStatus().GetWorkerAssignment().GetNodeName()
	if assignedNode == "" {
		t.Fatalf("running actor has no assigned node")
	}

	// Collect provisioned raw CSI storage_volume_id per driver from ExternalVolume records.
	volIDsByDriver := map[string][]string{}
	for _, ev := range actor.GetStatus().GetExternalVolumes() {
		rec, err := clients.SubstrateAPI.GetExternalVolume(ctx, &ateapi.GetExternalVolumeRequest{
			ExternalVolume: ev.GetExternalVolume(),
		})
		if err != nil {
			t.Fatalf("GetExternalVolume(%s): %v", ev.GetExternalVolume(), err)
		}
		csiStatus := rec.GetStatus().GetCsi()
		volIDsByDriver[csiStatus.GetDriverName()] = append(volIDsByDriver[csiStatus.GetDriverName()], csiStatus.GetVolumeId())
	}
	for d := range volIDsByDriver {
		slices.Sort(volIDsByDriver[d])
	}

	router, err := e2e.NewRouterClient(t, ctx)
	if err != nil {
		t.Fatalf("NewRouterClient: %v", err)
	}
	defer router.Close()

	verifier := newClusterJWTVerifier(t, ctx, clients, sharedAudience)

	var firstRecA1 publishRecord
	var firstClaimsA1 *oidcjwt.Claims

	t.Run("ColdMountDeliversVerifiedActorJWT", func(t *testing.T) {
		firstRecA1 = readPublishRecord(ctx, t, router, actorRef, mountPathA1)
		if !firstRecA1.HasActorJWT || firstRecA1.ActorJWT == "" {
			t.Fatalf("vol-a1 publish record missing ate.dev/actor_jwt: %+v", firstRecA1.redacted())
		}
		if firstRecA1.StageCount != 1 || firstRecA1.PublishCount != 1 {
			t.Errorf("vol-a1 stage/publish counts = %d/%d, want 1/1", firstRecA1.StageCount, firstRecA1.PublishCount)
		}
		if firstRecA1.StagingTargetPath == "" {
			t.Errorf("vol-a1 stagingTargetPath is empty")
		}

		claims, err := verifier.Verify(ctx, firstRecA1.ActorJWT, time.Now())
		if err != nil {
			t.Fatalf("verifying driver A JWT: %v", err)
		}
		firstClaimsA1 = claims
		if claims.Kind != actoridjwt.KindWorkerForActor {
			t.Errorf("JWT kind = %v, want KindWorkerForActor", claims.Kind)
		}
		if diff := cmp.Diff([]string{sharedAudience}, claims.Audiences); diff != "" {
			t.Errorf("JWT aud mismatch (-want +got):\n%s", diff)
		}
		wantSub := &actoridjwt.WireSubstrateClaims{
			Atespace:  actorRef.Atespace,
			ActorName: actorRef.Name,
			ActorUID:  actor.GetMetadata().GetUid(),
			Node:      assignedNode,
			CSIDriver: driverA.driverName,
			VolumeIDs: volIDsByDriver[driverA.driverName],
		}
		if diff := cmp.Diff(wantSub, claims.Substrate); diff != "" {
			t.Errorf("driver A substrate claims mismatch (-want +got):\n%s", diff)
		}

		// Driver without actor_token configured must receive no JWT secret.
		plainRec := readPublishRecord(ctx, t, router, actorRef, mountPathPlain)
		if plainRec.HasActorJWT || plainRec.ActorJWT != "" {
			t.Errorf("plain driver unexpectedly received actor_jwt: %+v", plainRec.redacted())
		}
	})

	t.Run("WarmCacheHitReusesTokenAcrossSameDriverVolumes", func(t *testing.T) {
		recA2 := readPublishRecord(ctx, t, router, actorRef, mountPathA2)
		if recA2.ActorJWT != firstRecA1.ActorJWT {
			t.Errorf("vol-a2 got a different JWT than vol-a1 on the same driver (want warm cache hit)")
		}
	})

	t.Run("MultiDriverVolumeFilteringWithSharedAudience", func(t *testing.T) {
		recB1 := readPublishRecord(ctx, t, router, actorRef, mountPathB1)
		if !recB1.HasActorJWT || recB1.ActorJWT == "" {
			t.Fatalf("vol-b1 publish record missing ate.dev/actor_jwt: %+v", recB1.redacted())
		}
		claimsB, err := verifier.Verify(ctx, recB1.ActorJWT, time.Now())
		if err != nil {
			t.Fatalf("verifying driver B JWT: %v", err)
		}
		if firstClaimsA1 != nil && claimsB.JTI == firstClaimsA1.JTI {
			t.Errorf("driver B reused driver A's JWT JTI %q despite distinct driver names", claimsB.JTI)
		}
		if diff := cmp.Diff([]string{sharedAudience}, claimsB.Audiences); diff != "" {
			t.Errorf("driver B aud mismatch (-want +got):\n%s", diff)
		}
		wantSubB := &actoridjwt.WireSubstrateClaims{
			Atespace:  actorRef.Atespace,
			ActorName: actorRef.Name,
			ActorUID:  actor.GetMetadata().GetUid(),
			Node:      assignedNode,
			CSIDriver: driverB.driverName,
			VolumeIDs: volIDsByDriver[driverB.driverName],
		}
		if diff := cmp.Diff(wantSubB, claimsB.Substrate); diff != "" {
			t.Errorf("driver B substrate claims mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("SuspendAndResumeReusesCachedTokenOnSameNode", func(t *testing.T) {
		if _, err := clients.SubstrateAPI.SuspendActor(ctx, &ateapi.SuspendActorRequest{
			Actor:   actorRef.ToObjectRef(),
			Options: &ateapi.SuspendOptions{Mode: ateapi.DurabilityMode_DURABILITY_MODE_SYNCHRONOUS},
		}); err != nil {
			t.Fatalf("SuspendActor: %v", err)
		}
		resumeCtx, cancel := context.WithTimeout(ctx, clusterReadWait)
		defer cancel()
		if _, err := e2e.ResumeActorAwaitCapacity(t, resumeCtx, clients, &ateapi.ResumeActorRequest{Actor: actorRef.ToObjectRef()}); err != nil {
			t.Fatalf("ResumeActor: %v", err)
		}
		resumed, err := clients.SubstrateAPI.GetActor(resumeCtx, &ateapi.GetActorRequest{Actor: actorRef.ToObjectRef()})
		if err != nil {
			t.Fatalf("GetActor after resume: %v", err)
		}
		resumedRec := readPublishRecord(resumeCtx, t, router, actorRef, mountPathA1)
		if !resumedRec.HasActorJWT || resumedRec.ActorJWT == "" {
			t.Fatalf("vol-a1 missing actor_jwt after resume: %+v", resumedRec.redacted())
		}
		if resumed.GetStatus().GetWorkerAssignment().GetNodeName() == assignedNode {
			if resumedRec.ActorJWT != firstRecA1.ActorJWT {
				t.Errorf("same-node resume within TTL minted a new JWT instead of hitting warm cache")
			}
		} else {
			if _, err := verifier.Verify(resumeCtx, resumedRec.ActorJWT, time.Now()); err != nil {
				t.Fatalf("verifying JWT after cross-node resume: %v", err)
			}
		}
	})

	t.Run("ControlPlaneEnforcesAudienceAndBoundVolumes", func(t *testing.T) {
		current, err := clients.SubstrateAPI.GetActor(ctx, &ateapi.GetActorRequest{Actor: actorRef.ToObjectRef()})
		if err != nil {
			t.Fatalf("GetActor: %v", err)
		}
		node := current.GetStatus().GetWorkerAssignment().GetNodeName()
		ws := ateletClientOnNode(t, ctx, clients, node)

		for _, tc := range []struct {
			name     string
			driver   string
			auds     []string
			wantCode codes.Code
		}{
			{"bundled second audience rejected", driverA.driverName, []string{sharedAudience, "extra.aud"}, codes.InvalidArgument},
			{"wrong audience rejected", driverA.driverName, []string{"wrong.aud"}, codes.InvalidArgument},
			{"driver audience without csi_driver_name rejected", "", []string{sharedAudience}, codes.InvalidArgument},
			{"driver without actor_token rejected", driverPlain.driverName, []string{driverPlain.driverName}, codes.FailedPrecondition},
			{"driver with zero bound volumes rejected", driverUnused.driverName, []string{driverUnused.driverName}, codes.FailedPrecondition},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := ws.MintWorkerActorJwt(ctx, &ateapi.MintWorkerActorJwtRequest{
					Actor:         actorRef.ToObjectRef(),
					ActorUid:      current.GetMetadata().GetUid(),
					Audiences:     tc.auds,
					CsiDriverName: tc.driver,
				})
				if got := status.Code(err); got != tc.wantCode {
					t.Errorf("MintWorkerActorJwt(%s) = %v (%v), want %v", tc.name, got, err, tc.wantCode)
				}
			})
		}
	})
}
