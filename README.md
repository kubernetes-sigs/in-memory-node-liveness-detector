# in-memory-node-liveness-detector

Reference out-of-band, in-memory external node liveness detector for
[KEP-6371 (Decouple Node Liveness Detection from API Server Storage)](https://github.com/kubernetes/enhancements/issues/6371),
sponsored by SIG Node.

When a cluster runs kubelet with `enableNodeLease: false` and
`kube-controller-manager` with `--node-liveness-source=external` (gated by the
`ExternalNodeLivenessDetection` feature gate), node heartbeats are no longer
persisted to etcd via `coordination.k8s.io/v1` `Lease` objects. Instead, this
detector tracks node liveness purely in memory and marks unreachable nodes
`Ready=Unknown` via guarded `nodes/status` Strategic Merge Patches so
`kube-controller-manager` can apply unreachable taints and trigger pod eviction.

## Architecture

The core KEP-6371 contract engine (`pkg/detector`) is decoupled from the
liveness signal source by a single-method interface:

```go
type Observer interface {
    Observe(ctx context.Context, node *corev1.Node) (healthy bool, err error)
}
```

Two signal adapters are bundled:

1. **Default — Push mode (`--signal-mode=push`, `pkg/heartbeat`)**:
   - A lightweight `hostNetwork` DaemonSet (`cmd/agent`) probes kubelet's local
     loopback `http://127.0.0.1:10248/healthz` (`PingHealthz`) and pushes HTTP
     heartbeats (`POST /v1/heartbeat`) to the detector Deployment.
   - **Zero `TokenReview` QPS, anti-spoofing auth (`--heartbeat-auth-mode=oidc-jwks`)**:
     Each agent mounts an audience-scoped projected ServiceAccount JWT
     (`audience: in-memory-node-liveness-detector`). The detector fetches
     `/.well-known/openid-configuration` and `/openid/v1/jwks` from
     `kube-apiserver` once and verifies JWT signatures locally in memory,
     asserting that `kubernetes.io.node.name` matches the heartbeat's `nodeName`.
     An optional `--heartbeat-auth-mode=shared-secret` mode is also available
     for clusters without OIDC discovery.
   - **Warm-standby HA fan-out**: A headless `Service` (`clusterIP: None`)
     exposes all ready detector Deployment replicas via DNS A/AAAA records.
     Both leader and standby pods report `/readyz` healthy and accept
     heartbeats, so every agent fans out to all replicas concurrently. Standbys
     stay warm across leader failover without leader-gated readiness issues
     (`Available=False`, `RollingUpdate` surge stalls, or PDB deadlocks).
   - **Monitored node membership**: Evaluated from the `Node` informer cache,
     not solely from the in-memory heartbeat map, so nodes that die before a
     failover still expire after grace rather than becoming invisible.
2. **Optional — Pull mode (`--signal-mode=pull`, `pkg/prober`)**:
   - Directly probes kubelet's HTTPS `:10250/healthz` endpoint for each node
     using the detector's `Node` informer and `KubeletHealthzProber`.

## KEP-6371 Safety & Contract Guarantees

- **Demotion-only writes**: Only transitions `Ready` to `Unknown`; never writes
  `Ready=True` (kubelet remains authoritative for recovery) and never writes the
  reserved reason `NodeStatusUnknown`.
- **Preconditioned Strategic Merge Patch**: Includes `metadata.uid` and
  `metadata.resourceVersion` on every `nodes/status` patch to prevent
  overwriting concurrent kubelet recovery or clobbering recreated nodes.
- **Onset-timestamp stale-watch guard**: Performs a live `GET` before patching
  and aborts if `lastHeartbeatTime` advanced after the failure episode started
  or if the node already entered `GracefulNodeShutdown`.
- **Condition preservation**: Preserves kubelet's `Ready.lastHeartbeatTime` and
  leaves pressure/other conditions untouched.
- **No-blind-retry consistency**: Uses `k8s.io/client-go/util/consistency`
  (`AtomicFIFO`) so the detector does not re-evaluate a node from stale cache
  state after its own `nodes/status` patch.
- **Leader fencing**: Uses `leaderelection.LeaderElector.WriteGate()` and
  KEP-6361 `RecoveryConfig` to block in-flight `nodes/status` writes if
  leadership is lost while Lease renewal continues over a separate ungated
  client.
- **Blast-radius bounds**: Configurable startup/failover warm-up
  (`--warmup-duration`), per-node startup grace (`--node-startup-grace`),
  bounded graceful-shutdown grace (`--graceful-shutdown-grace`),
  per-pass demotion cap (`--demotions-per-pass`), mass-failure deferral with a
  hard timeout (`--mass-failure-threshold`, `--max-mass-deferral`), bounded
  monotonic-clock pause resets (`--max-pause-resets`), post-recovery cooldown
  backoff (`--recovery-backoff-base`, `--recovery-backoff-max`), and capped
  exponential write-retry backoff (`--write-retry-backoff-base`,
  `--write-retry-backoff-max`).

## Quickstart

### Prerequisites

Enable KEP-6371 in the safe rollout order:

1. Deploy this detector (`manifests/rbac.yaml`, `manifests/deployment.yaml`,
   `manifests/daemonset.yaml`) and wait for both detector replicas and all
   DaemonSet agents to become Ready.
2. Configure `kube-controller-manager` with
   `--feature-gates=ExternalNodeLivenessDetection=true` and
   `--node-liveness-source=external`.
3. Configure kubelet with `featureGates.ExternalNodeLivenessDetection: true` and
   `enableNodeLease: false`.

For rollback, reverse the order: re-enable kubelet `enableNodeLease: true`
first, verify `kube-node-lease` Leases are being renewed, then switch
`kube-controller-manager` back to `--node-liveness-source=kubelet`.

### Deploy manifests

```bash
kubectl apply -f manifests/rbac.yaml
kubectl apply -f manifests/deployment.yaml
kubectl apply -f manifests/daemonset.yaml
```

For heterogeneous clusters where only a subset of nodes run the agent DaemonSet,
pass `--node-selector=<selector>` (for example, `kubernetes.io/os=linux`) to
`/detector`.

**Small clusters:** With up to about 20 nodes, set the agent's
`--heartbeat-interval` to `1s`. If the detector is starved of CPU or its VM
freezes, frequent heartbeats keep it from mistaking healthy nodes for dead ones.

### Pull mode

For `--signal-mode=pull`, omit the agent DaemonSet and configure the detector
Deployment to use a separate identity for kubelet probes. With fine-grained
kubelet authorization, grant that identity only `get` on `nodes/healthz`.
The detector never falls back to its API server credentials. Mount one of:

- A client certificate and key (`--kubelet-client-certificate` and
  `--kubelet-client-key`, preferred).
- A dedicated token (`--kubelet-bearer-token-file`). Do not reuse the detector's
  ServiceAccount token: each kubelet receives the bearer token.

Set `--kubelet-certificate-authority` if kubelet serving certificates use a
separate CA. Bearer tokens require TLS certificate verification.

**Probe timeout:** The detector treats HTTP `401` and `403` responses and HTTP
`500` responses starting with `Authorization error` as inconclusive. Kubelet
`TokenReview` and `SubjectAccessReview` webhook retries can exceed the default
`5s` timeout. If the probe times out first, the detector counts the node as
unhealthy. Increase `--probe-timeout` to cover webhook backoff and request
latency in your cluster, keeping in mind that longer timeouts can also delay
detection of an unresponsive kubelet.

## Development & Testing

```bash
make verify            # boilerplate, gofmt, go vet
make lint              # golangci-lint (unit + integration build tags)
make test              # unit tests with -race
make test-integration  # integration tests against real etcd + kube-apiserver
make build             # build ./bin/detector and ./bin/agent
make image             # build container image containing /detector and /agent
```

## Community, Discussion, Contribution, and Support

Learn how to engage with the Kubernetes community on the
[community page](http://kubernetes.io/community/).

You can reach the maintainers of this project at:

- [Slack channel](https://kubernetes.slack.com/messages/sig-node)
- [Mailing List](https://groups.google.com/a/kubernetes.io/g/sig-node)

### Code of conduct

Participation in the Kubernetes community is governed by the [Kubernetes Code of Conduct](code-of-conduct.md).
