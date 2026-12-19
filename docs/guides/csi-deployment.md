---
title: "Deploying CSI Drivers"
linkTitle: "Deploying CSI Drivers"
weight: 6
status: preview
status_note: >
  External CSI volumes are disabled by default behind the `ExternalVolumes`
  preview gate, and APIs or behavior may change.
description: >
  Deploy CSI drivers for use with Agent Substrate.
---

# Deploying CSI Drivers for Agent Substrate

This guide explains how to deploy and configure Container Storage Interface (CSI) drivers to work with Agent Substrate.

> [!IMPORTANT]
> External CSI volumes are a preview feature. Enabling them requires running Substrate with `--preview=ExternalVolumes` and opting in on the client (`kubectl ate --preview`, or the `Ate-Preview-Allowed: true` gRPC metadata header). See [CSI Volumes](csi-volumes.md) for usage details.

In standard Kubernetes, CSI drivers are deployed to interact with asynchronous sidecars and kubelet. Substrate directly orchestrates storage operations from its control plane (`ateapi`) and node daemon (`atelet`), introducing specific deployment and networking requirements for both the **CSI Controller** and the **CSI Node DaemonSet**.

---

## 1. Overview of Deployment Differences

| Component | Standard Kubernetes CSI Deployment | Agent Substrate CSI Deployment |
| :--- | :--- | :--- |
| **CSI Controller Communication** | Controller listens strictly on an in-pod Unix domain socket (`/csi/csi.sock`). Sidecars (`csi-provisioner`, `csi-attacher`) watch `etcd` and talk to the driver locally. | The Substrate control plane (`ateapi`) communicates directly with the CSI Controller via gRPC over the cluster network. The controller must be exposed over TCP via a Kubernetes `Service`. |
| **Controller Authentication** | None (in-pod socket communication only). | Optional but recommended: Mutual TLS (mTLS) authenticated via Substrate's SPIFFE Pod Identity certificates and dynamic CA rotation. |
| **CSI Node Communication** | `kubelet` communicates with the node plugin Unix domain socket. | Substrate's node daemon (`atelet`) connects directly to the CSI node plugin Unix socket at `/var/lib/kubelet/plugins/<driverName>/csi.sock`. |
| **Node Mount Propagation** | `kubelet` manages mounts under `/var/lib/kubelet/pods`. | The CSI Node plugin must mount Substrate target directories on the host (e.g. `/var/lib/ate`) with `mountPropagation: Bidirectional` so that `atelet` can bind-mount them into actor sandboxes. |

---

## 2. CSI Controller Deployment Requirements

Because Substrate's control plane (`ateapi`) invokes CSI Controller methods directly (`CreateVolume`, `ControllerPublishVolume`, `ControllerUnpublishVolume`, `DeleteVolume`), the CSI Controller's gRPC endpoint must be reachable across the cluster network.

### Exposing the Controller Endpoint

Standard CSI controller deployments can be made network-accessible and secured in one of two ways:

1. **TLS Proxy Sidecar with Envoy (Recommended):** Add an Envoy reverse proxy sidecar container to the CSI Controller Deployment/StatefulSet. Envoy terminates incoming TLS/mTLS gRPC connections from `ateapi` and forwards the requests over HTTP/2 to the local Unix domain socket (`/csi/csi.sock`).
2. **Native TCP Endpoint:** If the CSI driver binary natively supports listening on a network socket (e.g. `--endpoint=tcp://0.0.0.0:<port>`), configure the driver container to bind directly to a network port.

### Exposing via a Kubernetes `Service`

Create a Kubernetes `Service` targeting the CSI Controller pods. This provides a stable DNS name for the controller.

`ateapi` spreads controller RPCs across replicas only when the `Service` is headless (`clusterIP: None`), so its DNS name returns each pod's address. With a regular `Service`, every RPC from one `ateapi` replica goes to the same controller pod. Even with a headless `Service`, `ateapi` spreads RPCs only over the pods it resolved when it connected. A controller pod added later gets no RPCs until a connection to the controller fails or drops.

Every `ate-api-server` replica (2 by default) calls the controller directly, with no leader election in front of it. So a driver whose controller can't serve calls on several replicas at the same time must run one controller replica (`replicas: 1`), with either kind of `Service`. A regular `Service` keeps each `ateapi` replica on one controller pod, but two `ateapi` replicas can still reach two different pods. Only run more controller replicas if any of them can serve any call at any time.

A headless `Service` skips kube-proxy, so `ateapi` dials `<pod IP>:<port in controllerEndpoint>`, and the `Service`'s `targetPort` mapping does not apply. Set the `Service` `port` and the port in `controllerEndpoint` to the port the controller pod listens on. In the [`csi-nfs` example](#example-csi-nfs-controller-deployment-with-envoy-tls-proxy) below, that is Envoy's port `10000`, not `50052`.

Create the `Service` before the controller pods when the proxy's serving certificate comes from Substrate's `servicedns.podcert.ate.dev/identity` signer: it issues the certificate for the `<service>.<namespace>.svc` names of the `Service`s selecting the pod, and refuses to issue one for a pod no `Service` selects yet. The `Service` name is also what `tls.serverName` in the `CsiDriver` must be.

### Securing with mTLS and Pod Identity

When exposing the CSI Controller over the network, communication should be secured with mutual TLS (mTLS). In the [`CsiDriver`](csi-volumes.md#2-dynamic-csi-driver-discovery-csidriver) resource, set `tls` to enable pod-identity mTLS (omit `tls` for plaintext gRPC):

* `tls.serverName: <dns-name>`: Specifies the expected Subject Alternative Name (SAN) of the controller for TLS certificate verification. Required when `tls` is set. `ateapi` authenticates with its SPIFFE Pod Identity client certificate (`/run/podidentity.podcert.ate.dev/credential-bundle.pem`) and verifies the controller against Substrate's dynamic Service DNS CA trust bundle (`/run/servicedns.podcert.ate.dev/trust-bundle.pem`).

### Restricting Controller Communication to `ateapi`

Because the CSI Controller executes privileged storage operations (such as creating and deleting volumes), network access should be restricted to the Substrate control plane (`ateapi`). This can be enforced via the Envoy proxy sidecar.

In the Envoy reverse proxy sidecar, enable client certificate validation (`require_client_certificate: true`) and configure the validation context with the Substrate Pod Identity CA (`signerName: podidentity.podcert.ate.dev/identity`). In `match_typed_subject_alt_names`, specify `ateapi`'s exact SPIFFE SAN:
```yaml
match_typed_subject_alt_names:
- san_type: URI
  matcher:
    exact: "spiffe://cluster.local/ns/ate-system/sa/ate-api-server"
```
Envoy will reject any connection from clients that do not present a valid certificate issued to `ateapi`.

### Example: `csi-nfs` Controller Deployment with Envoy TLS Proxy

The following example demonstrates configuring the `csi-nfs-controller` Deployment with an **Envoy sidecar proxy** to terminate mTLS, authenticate with Service DNS certificates, validate `ateapi`'s SPIFFE identity via Pod Identity CA, and forward gRPC traffic to `/csi/csi.sock`:

#### 1. Envoy Proxy ConfigMap

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: csi-nfs-envoy-config
  namespace: kube-system
data:
  envoy.yaml: |
    # SDS (used for the TLS certs below) requires a node id and cluster.
    node:
      id: csi-nfs-envoy
      cluster: csi-nfs-envoy
    static_resources:
      listeners:
      - name: grpc_listener
        address:
          socket_address:
            address: 0.0.0.0
            port_value: 10000
        filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                alpn_protocols:
                - h2
                # Serving cert and trust bundle via filesystem SDS (the
                # sds-*.yaml keys below): watched_directory only works on
                # SDS-delivered secrets.
                tls_certificate_sds_secret_configs:
                - name: servicedns_serving_cert
                  sds_config:
                    resource_api_version: V3
                    path_config_source:
                      path: /etc/envoy/sds-servicedns-cert.yaml
                combined_validation_context:
                  default_validation_context:
                    match_typed_subject_alt_names:
                    - san_type: URI
                      matcher:
                        exact: "spiffe://cluster.local/ns/ate-system/sa/ate-api-server"
                  validation_context_sds_secret_config:
                    name: podidentity_validation_context
                    sds_config:
                      resource_api_version: V3
                      path_config_source:
                        path: /etc/envoy/sds-podidentity-validation.yaml
          filters:
          - name: envoy.filters.network.http_connection_manager
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
              stat_prefix: grpc_csi
              http2_protocol_options: {}
              route_config:
                name: local_route
                virtual_hosts:
                - name: csi_controller
                  domains: ["*"]
                  routes:
                  - match:
                      prefix: "/"
                    route:
                      cluster: csi_unix_socket
              http_filters:
              - name: envoy.filters.http.router
                typed_config:
                  "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
      clusters:
      - name: csi_unix_socket
        connect_timeout: 0.25s
        type: STATIC
        typed_extension_protocol_options:
          envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
            "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
            explicit_http2_config: {}
        load_assignment:
          cluster_name: csi_unix_socket
          endpoints:
          - lb_endpoints:
            - endpoint:
                address:
                  pipe:
                    path: /csi/csi.sock
  # SDS resources referenced by the listener above.
  sds-servicedns-cert.yaml: |
    resources:
    - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
      name: servicedns_serving_cert
      tls_certificate:
        certificate_chain:
          filename: /run/servicedns/credential-bundle.pem
        private_key:
          filename: /run/servicedns/credential-bundle.pem
        watched_directory:
          path: /run/servicedns
  sds-podidentity-validation.yaml: |
    resources:
    - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
      name: podidentity_validation_context
      validation_context:
        trusted_ca:
          filename: /run/podidentity-ca/trust-bundle.pem
        watched_directory:
          path: /run/podidentity-ca
```

> **Note:** `watched_directory` takes effect only on SDS-delivered secrets. Attaching it to an inline `tls_certificates` or `validation_context` entry does nothing: Envoy reads those files once at config load, so a rotated certificate is never picked up and the proxy eventually serves (or trusts) expired material.

#### 2. Envoy Sidecar in `csi-nfs-controller` Deployment

The `envoy-proxy` sidecar shares `socket-dir` (`/csi`) with the CSI driver
container and mounts the Envoy configuration (`envoy-config`), the Service DNS
serving certificate (`servicedns-certs`), and the Pod Identity trust bundle
(`podidentity-ca`). Even when the CSI driver container itself requires elevated
privileges (such as [the upstream `csi-nfs-controller` manifest](../../hack/third_party/csi-driver-nfs/deploy/csi-nfs-controller.yaml)),
the Envoy sidecar runs with a restricted `securityContext`
(`allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, and all
capabilities dropped).

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: csi-nfs-controller
  namespace: kube-system
spec:
  replicas: 1
  selector:
    matchLabels:
      app: csi-nfs-controller
  template:
    metadata:
      labels:
        app: csi-nfs-controller
    spec:
      containers:
      # Upstream CSI NFS driver container listening on local Unix socket
      - name: nfs
        image: registry.k8s.io/sig-storage/nfsplugin:v4.13.4
        securityContext:
          privileged: true
        args:
        - "--nodeid=$(NODE_ID)"
        - "--endpoint=unix:///csi/csi.sock"
        env:
        - name: NODE_ID
          valueFrom:
            fieldRef:
              fieldPath: spec.nodeName
        volumeMounts:
        - name: socket-dir
          mountPath: /csi
      # Envoy proxy sidecar terminating mTLS and forwarding to /csi/csi.sock
      - name: envoy-proxy
        image: envoyproxy/envoy:v1.40.0@sha256:459f2a6404c340fe6afccd69d85527012d47f3c036765493e6f8f3113fa384de
        command:
        - "/usr/local/bin/envoy"
        args:
        - "-c"
        - "/etc/envoy/envoy.yaml"
        # The proxy needs no privilege, only to be able to connect to the
        # driver's socket, which the nfs container creates root-only.
        securityContext:
          runAsUser: 0
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities:
            drop: ["ALL"]
        volumeMounts:
        - name: socket-dir
          mountPath: /csi
        - name: envoy-config
          mountPath: /etc/envoy
        - name: servicedns-certs
          mountPath: /run/servicedns
          readOnly: true
        - name: podidentity-ca
          mountPath: /run/podidentity-ca
          readOnly: true
      volumes:
      - name: socket-dir
        emptyDir: {}
      - name: envoy-config
        configMap:
          name: csi-nfs-envoy-config
      - name: servicedns-certs
        projected:
          sources:
          - podCertificate:
              signerName: servicedns.podcert.ate.dev/identity
              keyType: ECDSAP256
              credentialBundlePath: credential-bundle.pem
      - name: podidentity-ca
        projected:
          sources:
          - clusterTrustBundle:
              signerName: podidentity.podcert.ate.dev/identity
              labelSelector:
                matchLabels:
                  podcert.ate.dev/canarying: live
              path: trust-bundle.pem
```

#### 3. Kubernetes `Service` for the Controller

```yaml
apiVersion: v1
kind: Service
metadata:
  name: csi-nfs-controller
  namespace: kube-system
spec:
  selector:
    app: csi-nfs-controller
  ports:
  - name: grpc
    port: 50052
    targetPort: 10000
```

#### 4. Corresponding `CsiDriver`

Create the `CsiDriver` with `kubectl ate --preview create csi-driver -f -`:

```yaml
metadata:
  name: csi-nfs
driverName: nfs.csi.k8s.io
controllerEndpoint:
  host: csi-nfs-controller.kube-system.svc.cluster.local
  port: 50052
tls:
  # The one DNS name servicednssigner puts in the proxy's certificate is
  # <service>.<namespace>.svc, so that, not the cluster.local form the
  # endpoint dials, is the server name to verify.
  serverName: csi-nfs-controller.kube-system.svc
```

---

## 3. CSI Node DaemonSet Mount Requirements

The CSI Node plugin runs as a DaemonSet on each worker node and handles `NodeStageVolume` and `NodePublishVolume` operations when an actor is resumed.

### Mount Propagation Requirements

When the CSI Node plugin mounts an external volume (such as an NFS share or a formatted block device), the filesystem mount is created inside the plugin container. For Substrate's node supervisor (`atelet`) and worker sandboxes (`ateworker-gvisor`, `ateworker-microvm`) on the host to see this filesystem mount, the following requirements must be met:

1. **Bidirectional Mount Propagation (`mountPropagation: Bidirectional`):** The volume mount on the host Substrate target directory (e.g. `/var/lib/ate`) in the CSI Node plugin container must have `mountPropagation: Bidirectional`. This ensures that any mounts made by the CSI plugin inside the container propagate back to the host filesystem.
2. **Unix Domain Socket Accessibility:** The CSI Node plugin must place its Unix domain socket at `/var/lib/kubelet/plugins/<driverName>/csi.sock`, which is shared with `atelet`.

### Example: `csi-nfs-node` DaemonSet Configuration

In the `csi-nfs` driver deployment (see [`hack/third_party/csi-driver-nfs/deploy/csi-nfs-node.yaml`](../../hack/third_party/csi-driver-nfs/deploy/csi-nfs-node.yaml) and [`hack/setup-csi-nfs-kind.sh`](../../hack/setup-csi-nfs-kind.sh)), the DaemonSet is configured with bidirectional mount propagation to `/var/lib/ate`:

```yaml
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: csi-nfs-node
  namespace: kube-system
spec:
  selector:
    matchLabels:
      app: csi-nfs-node
  template:
    metadata:
      labels:
        app: csi-nfs-node
    spec:
      hostNetwork: true
      dnsPolicy: ClusterFirstWithHostNet
      serviceAccountName: csi-nfs-node-sa
      nodeSelector:
        kubernetes.io/os: linux
      containers:
      - name: nfs
        image: registry.k8s.io/sig-storage/nfsplugin:v4.13.4
        securityContext:
          privileged: true
          capabilities:
            add: ["SYS_ADMIN"]
          allowPrivilegeEscalation: true
        args:
        - "--nodeid=$(NODE_ID)"
        - "--endpoint=unix:///csi/csi.sock"
        env:
        - name: NODE_ID
          valueFrom:
            fieldRef:
              fieldPath: spec.nodeName
        volumeMounts:
        # CSI communication socket shared with host/atelet
        - name: socket-dir
          mountPath: /csi
        # Target directory with bidirectional mount propagation
        - name: ate-base
          mountPath: /var/lib/ate
          mountPropagation: Bidirectional
      volumes:
      - name: socket-dir
        hostPath:
          path: /var/lib/kubelet/plugins/nfs.csi.k8s.io
          type: DirectoryOrCreate
      - name: ate-base
        hostPath:
          path: /var/lib/ate
          type: DirectoryOrCreate
```

---

## 4. Per-Actor Worker JWT Authentication (`actorToken`)

Storage systems that enforce per-actor authorization or exchange OIDC JWTs for short-lived cloud credentials (for example, FUSE or object-storage CSI drivers) can opt into per-actor worker JWTs on their `CsiDriver` resource.

When `actorToken` is configured on a `CsiDriver`, `atelet` mints a short-lived `worker-for-actor.ate.dev` JWT from `ate-api-server` scoped to the actor and driver, passes it to the CSI Node plugin in `NodePublishVolumeRequest.secrets["ate.dev/actor_jwt"]`, and automatically refreshes it before expiry.

### Enabling `actorToken` on `CsiDriver`

The presence of `actorToken` on `CsiDriver` enables both per-actor JWT minting on mount and automatic pre-expiry refresh. There is no separate `enabled` or `requiresRepublish` boolean.

#### Default Audience (`driverName`)

Setting `actorToken: {}` uses the `CsiDriver`'s `driverName` as the JWT `aud` claim:

```yaml
metadata:
  name: csi-my-driver
driverName: my-driver.csi.example.com
controllerEndpoint:
  host: my-driver-controller.kube-system.svc.cluster.local
  port: 50051
tls:
  serverName: my-driver-controller.kube-system.svc
actorToken: {}
```

#### Custom or Shared STS Audience

Set `actorToken.audience` when the driver exchanges the JWT with an external STS or identity provider that expects a fixed audience (such as `api://AzureADTokenExchange` or `sts.amazonaws.com`):

```yaml
metadata:
  name: csi-azure-blob
driverName: blob.csi.azure.com
controllerEndpoint:
  host: csi-blob-controller.kube-system.svc.cluster.local
  port: 50051
actorToken:
  audience: api://AzureADTokenExchange
```

`actorToken.audience` does **not** need to be unique across `CsiDriver` resources: multiple drivers can share the same STS audience while remaining isolated by `driverName` in both `atelet`'s token cache and the minted JWT's `csiDriver` and `volumeIds` claims.

> [!IMPORTANT]
> **YAML presence and immutability:**
> - `actorToken: {}` **enables** per-actor JWTs (non-nil empty config). Omitting `actorToken` or writing `actorToken:` / `actorToken: null` leaves it **disabled**.
> - `actorToken` is **immutable** after `CsiDriver` creation. To enable, disable, or change `actorToken.audience`, delete and recreate the `CsiDriver`. Running actors keep the audience they mounted with: if the recreated `CsiDriver` has a different `actorToken`, their refresh fails and `atelet` retries it until they are suspended, so suspend and resume them to pick up the change. Recreating the `CsiDriver` unchanged only delays their next refresh.
> - `actorToken.audience` is limited to 512 characters, must not contain control characters, and must not equal `"objectstore-plugin.ate.dev"` (reserved for Substrate's object-store node plugin).

### CSI Node Plugin Contract (`secrets["ate.dev/actor_jwt"]`)

1. **`NodePublishVolume` only:** `atelet` attaches `secrets["ate.dev/actor_jwt"]` **only** to `NodePublishVolumeRequest`. `NodeStageVolumeRequest` never receives `ate.dev/actor_jwt` (or any actor credentials).
2. **Warm cache across volumes:** `atelet` caches minted JWTs keyed by `(actorUID, driverName, audience)` and reuses a cached token for mounts while more than 25% of its lifetime remains (15 minutes on a 1-hour token). Multiple volumes mounted by the same actor on the same driver share one mint call.
3. **Automatic pre-expiry refresh (republish):** While the actor is running, `atelet` schedules a background refresh at 25% remaining TTL minus up to 5% lifetime jitter (70%-75% of the 1-hour lifetime, i.e., 42-45 minutes after minting). On refresh, `atelet` mints a fresh JWT and calls `NodePublishVolume` directly for each mounted volume of that driver **without** re-running `NodeStageVolume`. If the driver advertises `STAGE_UNSTAGE_VOLUME`, `atelet` still populates `staging_target_path` on the republish `NodePublishVolumeRequest`. Drivers opting into `actorToken` must handle idempotent `NodePublishVolume` calls on an already-published `target_path` to update their active credentials without disrupting open file handles. If a refresh fails, `atelet` retries it with exponential backoff, from 5 seconds up to once a minute, until it succeeds or the actor leaves the node.
4. **Per-mount isolation on shared volumes:** Multiple actors on the same node can mount the same `volume_id` at different `target_path`s with distinct per-actor JWTs. Key per-mount credentials and handles by `target_path` (or `actorUID`), never solely by `volume_id`.
5. **Race-safe teardown:** Before calling `NodeUnpublishVolume` during actor suspend/checkpoint or termination, `atelet` cancels any pending refresh for the actor and waits for any in-flight `NodePublishVolume` republish call to finish.
6. **Error messages:** When a `NodePublishVolume` that carried `ate.dev/actor_jwt` fails, `atelet` reports the driver's gRPC status code and drops its message, because a message can quote the request. The driver's own logs have the details.

> [!WARNING]
> **Refresh stops when `atelet` restarts.** `atelet` keeps the volumes it refreshes in memory only ([#1372](https://github.com/agent-substrate/substrate/issues/1372)). After `atelet` restarts, as it does in every upgrade, the actors already running on its node get no further refresh: the driver keeps the last JWT it received, which expires within an hour. Suspend and resume an actor to start its refresh again.

### Verifying the JWT

`ate-api-server` signs CSI actor JWTs with the cluster's actor-ID OIDC signing pool (`ATE_API_ACTOR_JWT_ISSUER`). A CSI Node plugin (or downstream STS) verifies the JWT using standard OIDC Discovery (`<issuer>/.well-known/openid-configuration` -> `jwks_uri`).

| Claim | Example / Format | Notes |
| :--- | :--- | :--- |
| `iss` | `https://idp.example.com` | Substrate's actor-ID JWT issuer (`ATE_API_ACTOR_JWT_ISSUER`). |
| `sub` | `worker-for-actor/<atespace>/<actorName>` | Distinguishes node-held worker-for-actor tokens from an actor's own `actor/<atespace>/<actorName>` tokens. |
| `aud` | `["api://AzureADTokenExchange"]` | Always a single-element audience matching the driver's effective `actorToken` audience; `ate-api-server` rejects bundled or mismatched audiences, and mints a token for this audience only for a named CSI driver, so the token always carries `csiDriver` and `volumeIds`. |
| `exp` / `nbf` / `iat` / `jti` | 1-hour lifetime (`nbf = iat - 5m`) | Standard RFC 7519 validity and unique token ID claims. |
| `worker-for-actor.ate.dev.atespace` | `"team-a"` | Actor's atespace. |
| `worker-for-actor.ate.dev.actorName` | `"agent-1"` | Actor's name. |
| `worker-for-actor.ate.dev.actorUID` | `"01234567-..."` | Actor's immutable UID. |
| `worker-for-actor.ate.dev.node` | `"worker-node-1"` | Node hosting the actor when the token was minted. |
| `worker-for-actor.ate.dev.csiDriver` | `"blob.csi.azure.com"` | Exact `CsiDriver.driverName` this token was minted for. |
| `worker-for-actor.ate.dev.volumeIds` | `["vol-1", "vol-2"]` | Sorted, non-empty list of raw CSI `storage_volume_id` handles bound to this actor for `csiDriver` only (no `<atespace>/` prefix; `ate-api-server` refuses to mint if the actor has zero bound volumes for the driver, or if the token would be longer than 8 KiB, the most `pkg/oidcjwt` accepts. With 32 volumes on one driver that is reached at volume IDs of roughly 170 bytes). |

When validating `secrets["ate.dev/actor_jwt"]` in `NodePublishVolume` (or configuring cloud STS / Workload Identity Federation trust policies), a driver must:

1. Verify the JWS signature against the issuer's JWKS and validate `iss`, `aud`, `exp`, and `nbf`.
2. Require the `"worker-for-actor.ate.dev"` claim object and `worker-for-actor/...` subject prefix (rejecting guest `actor/...` tokens carrying `"actor.ate.dev"`; use a separate identity pool if also federating Egress Gateway tokens).
3. Verify `worker-for-actor.ate.dev.csiDriver` equals this driver's own CSI driver name and `worker-for-actor.ate.dev.node` is the Kubernetes name of the node the driver runs on.
4. Verify `NodePublishVolumeRequest.volume_id` is listed in `worker-for-actor.ate.dev.volumeIds`.

A Go driver can verify the token with [`pkg/oidcjwt`](../../pkg/oidcjwt), whose `ActorClaims` carries `CSIDriver` and `VolumeIDs`.
