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
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/ateapi/internal/apivalidation"
	"go.ate.dev/substrate/cmd/ateapi/internal/ateletauth"
	"go.ate.dev/substrate/cmd/ateapi/internal/controlapi"
	"go.ate.dev/substrate/cmd/ateapi/internal/store"
	"go.ate.dev/substrate/internal/actoridjwt"
	"go.ate.dev/substrate/internal/apierror"
	"go.ate.dev/substrate/internal/resources"
	"go.ate.dev/substrate/pkg/oidcjwt"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// workerActorJWTLifetime is the fixed lifetime of a worker-for-actor JWT. It
// is not chosen by the caller: the token's only consumers are node-side
// plugins that exchange it for short-lived credentials.
const workerActorJWTLifetime = time.Hour

func (s *Server) MintWorkerActorJwt(ctx context.Context, req *ateapi.MintWorkerActorJwtRequest) (*ateapi.MintWorkerActorJwtResponse, error) {
	if errs := apivalidation.ValidateMintWorkerActorJwtRequest(ctx, s.gates, req); len(errs) > 0 {
		return nil, resources.ToAPIError(errs)
	}

	caller, err := ateletauth.Authenticate(ctx, s.ateletSPIFFEID)
	if err != nil {
		return nil, err
	}

	// A token without csi_driver_name is for the object-store plugin only.
	// Any other audience would let a node mint, for an actor it hosts, a token
	// that carries a CSI driver's audience but no csiDriver or volumeIds.
	if req.GetCsiDriverName() == "" && !slices.Equal(req.GetAudiences(), []string{resources.ObjectStorePluginAudience}) {
		return nil, apierror.InvalidArgument("audiences must be [%q] unless csi_driver_name is set", resources.ObjectStorePluginAudience)
	}

	// The actor doesn't need to be running: tokens are needed to fetch a
	// snapshot before resume and to upload a checkpoint during or after suspend.
	dbActor, err := s.store.GetActor(ctx, resources.ActorRefFromObjectRef(req.GetActor()))
	if errors.Is(err, store.ErrNotFound) {
		return nil, apierror.NotFound("actor not found").WithCause(err)
	} else if err != nil {
		return nil, fmt.Errorf("while retrieving actor: %w", err)
	}
	// The node check comes first so a node that does not host the actor gets
	// NotFound whatever UID it sends, and cannot use the UID check to learn
	// that the actor exists.
	if err := s.checkActorOnNode(ctx, dbActor, caller.NodeName, "JWT"); err != nil {
		return nil, err
	}
	// A stale UID is Aborted, as in MintWorkerActorCertificate.
	if dbActor.GetMetadata().GetUid() != req.GetActorUid() {
		return nil, apierror.Aborted("conflict; actor has been deleted and recreated")
	}

	meta := dbActor.GetMetadata()
	var csiDriver string
	var volumeIDs []string
	if name := req.GetCsiDriverName(); name != "" {
		// The node of a suspended actor holds its snapshot. Its volumes are
		// unmounted, so no driver there has a use for a token. NotFound,
		// which ends atelet's refresh.
		if dbActor.GetStatus().GetState() == ateapi.ActorState_ACTOR_STATE_SUSPENDED {
			return nil, apierror.NotFound("actor is suspended, so its volumes are not mounted")
		}
		ids, err := s.resolveCSITokenScope(ctx, dbActor, name, req.GetAudiences())
		if err != nil {
			return nil, err
		}
		csiDriver = name
		volumeIDs = ids
	}

	// JWT timestamps have one-second resolution. Truncating keeps expire_time
	// equal to the exp claim.
	now := time.Now().Truncate(time.Second)
	expiresAt := now.Add(workerActorJWTLifetime)
	claims := &actoridjwt.Claims{
		Kind:       actoridjwt.KindWorkerForActor,
		Issuer:     s.actorJWTIssuer,
		Subject:    fmt.Sprintf("%s/%s/%s", actoridjwt.KindWorkerForActor.SubjectPrefix(), meta.GetAtespace(), meta.GetName()),
		Audiences:  req.GetAudiences(),
		Expiration: expiresAt,
		NotBefore:  now.Add(-5 * time.Minute),
		IssuedAt:   now,
		JTI:        rand.Text(),

		Substrate: actoridjwt.SubstrateClaims{
			Atespace:  meta.GetAtespace(),
			ActorName: meta.GetName(),
			ActorUID:  meta.GetUid(),
			Node:      caller.NodeName,
			CSIDriver: csiDriver,
			VolumeIDs: volumeIDs,
		},
	}
	token, err := s.actorIDJWTPool.SignJWT(claims)
	if err != nil {
		return nil, fmt.Errorf("while signing worker-for-actor JWT: %w", err)
	}
	// volumeIds lists every volume the actor has on the driver, and relying
	// parties refuse a token longer than oidcjwt.MaxJWTSize.
	if csiDriver != "" && len(token) > oidcjwt.MaxJWTSize {
		return nil, apierror.FailedPrecondition("the JWT for actor %s/%s and CSI driver %q would be %d bytes, over the %d-byte limit: the actor has too many or too long volume IDs on this driver",
			meta.GetAtespace(), meta.GetName(), csiDriver, len(token), oidcjwt.MaxJWTSize)
	}
	return &ateapi.MintWorkerActorJwtResponse{
		ActorJwt:   token,
		ExpireTime: timestamppb.New(expiresAt),
	}, nil
}

// resolveCSITokenScope verifies that csiDriverName enables actor_token, checks
// that audiences contains only the driver's effective audience, and collects
// the sorted, unique raw storage volume IDs bound to actor for that driver.
//
// It never answers NotFound or Aborted. MintWorkerActorJwt keeps those for an
// actor that has left the caller's node, where atelet stops refreshing. A
// missing CsiDriver is FailedPrecondition, which atelet retries, so deleting
// and recreating one does not end the refresh of running actors.
func (s *Server) resolveCSITokenScope(ctx context.Context, actor *ateapi.Actor, csiDriverName string, audiences []string) ([]string, error) {
	driver, err := s.csiDrivers.GetByDriverName(ctx, csiDriverName)
	if errors.Is(err, store.ErrNotFound) {
		return nil, apierror.FailedPrecondition("CsiDriver for driver_name %q not found", csiDriverName)
	}
	if err != nil {
		return nil, fmt.Errorf("while retrieving CsiDriver %q: %w", csiDriverName, err)
	}
	if driver.GetActorToken() == nil {
		return nil, apierror.FailedPrecondition("CsiDriver %q does not enable actor_token", csiDriverName)
	}
	effectiveAudience := resources.CSIDriverActorTokenAudience(driver)
	if effectiveAudience == "" || effectiveAudience == resources.ObjectStorePluginAudience {
		return nil, apierror.FailedPrecondition("CsiDriver %q has invalid effective actor_token audience %q", csiDriverName, effectiveAudience)
	}
	if len(audiences) != 1 || audiences[0] != effectiveAudience {
		return nil, apierror.InvalidArgument("audiences must contain only the CsiDriver's effective audience %q", effectiveAudience)
	}

	var volumeIDs []string
	for _, vol := range actor.GetStatus().GetExternalVolumes() {
		ref := vol.GetExternalVolume()
		if ref == nil {
			continue
		}
		// TODO(#4287): allow a volume that a ReferencePolicy shares with the
		// actor's atespace. Until that is enforced, external_volume is in the
		// actor's atespace, and a reference to another one gets no token.
		if ref.GetAtespace() != actor.GetMetadata().GetAtespace() {
			meta := actor.GetMetadata()
			return nil, apierror.FailedPrecondition("actor %s/%s references ExternalVolume %s/%s, which is outside its atespace", meta.GetAtespace(), meta.GetName(), ref.GetAtespace(), ref.GetName())
		}
		ev, err := s.store.GetExternalVolume(ctx, resources.ExternalVolumeRefFromObjectRef(ref))
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("while retrieving ExternalVolume %s/%s: %w", ref.GetAtespace(), ref.GetName(), err)
		}
		csi := ev.GetStatus().GetCsi()
		if csi == nil || csi.GetDriverName() != csiDriverName || csi.GetVolumeId() == "" {
			continue
		}
		volumeIDs = append(volumeIDs, csi.GetVolumeId())
	}
	slices.Sort(volumeIDs)
	volumeIDs = slices.Compact(volumeIDs)
	if len(volumeIDs) == 0 {
		meta := actor.GetMetadata()
		return nil, apierror.FailedPrecondition("actor %s/%s has no bound volumes for CSI driver %q", meta.GetAtespace(), meta.GetName(), csiDriverName)
	}
	return volumeIDs, nil
}

// checkActorOnNode refuses a mint from an atelet whose node does not host the
// actor, as RequestActorSuspend does. Authoritative state decides, never the
// request. The refusal is NotFound, so a node learns nothing about actors it
// does not host. credential names what the caller mints, for the refusal log.
func (s *Server) checkActorOnNode(ctx context.Context, actor *ateapi.Actor, callerNode, credential string) error {
	hostingNode := controlapi.HostingNode(actor)
	if hostingNode == "" || hostingNode != callerNode {
		slog.WarnContext(ctx, "Refusing a worker-for-actor "+credential+" for an actor the caller's node does not host",
			slog.String("actor", resources.ActorRefFromActor(actor).String()),
			slog.String("hosting_node", hostingNode),
			slog.String("caller_node", callerNode))
		return apierror.NotFound("actor not found")
	}
	return nil
}
