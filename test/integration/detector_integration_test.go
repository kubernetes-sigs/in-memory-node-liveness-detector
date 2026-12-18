//go:build integration

/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/informers"
	clientset "k8s.io/client-go/kubernetes"
	restclient "k8s.io/client-go/rest"

	"sigs.k8s.io/in-memory-node-liveness-detector/pkg/detector"
	"sigs.k8s.io/in-memory-node-liveness-detector/pkg/heartbeat"
	"sigs.k8s.io/in-memory-node-liveness-detector/pkg/prober"
)

// TestPushModeNodeLivenessDetector exercises the default push path
// against a real kube-apiserver and etcd:
//   - Real projected ServiceAccount TokenRequest JWTs with kubernetes.io/node.name
//   - Local OIDC/JWKS verification fetched from kube-apiserver's
//     /.well-known/openid-configuration and /openid/v1/jwks (zero TokenReview)
//   - Anti-spoofing rejection when node-healthy-1's JWT claims node-failing
//   - DaemonSet Agent probing local /healthz and pushing to heartbeat.Server
//   - Detector Strategic Merge Patch with uid/resourceVersion preconditions,
//     lastHeartbeatTime preservation, and AtomicFIFO ConsistencyStore behavior.
func TestPushModeNodeLivenessDetector(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kubeCfg := startTestAPIServer(ctx, t)
	clientCfg := restclient.CopyConfig(kubeCfg)
	clientCfg.QPS = -1
	cs := clientset.NewForConfigOrDie(clientCfg)

	if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-system"},
	}, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("Create kube-system namespace: %v", err)
	}
	if _, err := cs.CoreV1().ServiceAccounts("kube-system").Create(ctx, &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "in-memory-node-liveness-agent"},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Create agent ServiceAccount: %v", err)
	}

	hbTime := metav1.NewTime(time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second))
	transTime := metav1.NewTime(hbTime.Add(-10 * time.Minute))

	nodeNames := []string{"node-healthy-1", "node-healthy-2", "node-failing"}
	tokens := make(map[string]string, len(nodeNames))
	for _, name := range nodeNames {
		created := createReadyNode(ctx, t, cs, name, "127.0.0.1", hbTime, transTime)

		pod, err := cs.CoreV1().Pods("kube-system").Create(ctx, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "agent-" + name},
			Spec: corev1.PodSpec{
				NodeName:           created.Name,
				ServiceAccountName: "in-memory-node-liveness-agent",
				Containers: []corev1.Container{
					{Name: "agent", Image: "registry.k8s.io/pause:3.10"},
				},
			},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("Create pod for %s: %v", name, err)
		}

		exp := int64(3600)
		tr, err := cs.CoreV1().ServiceAccounts("kube-system").CreateToken(ctx, "in-memory-node-liveness-agent", &authenticationv1.TokenRequest{
			Spec: authenticationv1.TokenRequestSpec{
				Audiences:         []string{heartbeat.DefaultAudience},
				ExpirationSeconds: &exp,
				BoundObjectRef: &authenticationv1.BoundObjectReference{
					Kind:       "Pod",
					APIVersion: "v1",
					Name:       pod.Name,
					UID:        pod.UID,
				},
			},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("CreateToken for %s: %v", name, err)
		}
		tokens[name] = tr.Status.Token
	}

	oidcHC, err := restclient.HTTPClientFor(kubeCfg)
	if err != nil {
		t.Fatalf("rest.HTTPClientFor: %v", err)
	}
	auth, err := heartbeat.NewOIDCJWKSAuthenticator(heartbeat.OIDCJWKSConfig{
		DiscoveryURL:    kubeCfg.Host + "/.well-known/openid-configuration",
		JWKSURL:         kubeCfg.Host + "/openid/v1/jwks",
		Audience:        heartbeat.DefaultAudience,
		AllowedSubjects: []string{heartbeat.DefaultAgentSubject},
		HTTPClient:      oidcHC,
	})
	if err != nil {
		t.Fatalf("NewOIDCJWKSAuthenticator: %v", err)
	}
	if err := auth.Refresh(ctx); err != nil {
		t.Fatalf("OIDCJWKSAuthenticator.Refresh against kube-apiserver: %v", err)
	}

	store, err := heartbeat.NewStore(heartbeat.StoreConfig{
		GracePeriod:      1 * time.Second,
		FailoverWarmUp:   0,
		NodeStartupGrace: 0,
	})
	if err != nil {
		t.Fatalf("heartbeat.NewStore: %v", err)
	}
	store.MarkStarted()

	hbServer, err := heartbeat.NewServer(store, auth)
	if err != nil {
		t.Fatalf("heartbeat.NewServer: %v", err)
	}
	hbHTTP := httptest.NewServer(hbServer.Handler())
	defer hbHTTP.Close()

	// Anti-spoofing check: node-healthy-1's real pod-bound JWT must not be
	// accepted for node-failing.
	spoofReq, err := http.NewRequestWithContext(ctx, http.MethodPost, hbHTTP.URL+heartbeat.HeartbeatPath, bytes.NewBufferString(`{"nodeName":"node-failing"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	spoofReq.Header.Set("Authorization", "Bearer "+tokens["node-healthy-1"])
	spoofResp, err := hbHTTP.Client().Do(spoofReq)
	if err != nil {
		t.Fatalf("spoof POST: %v", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(spoofResp.Body, 4096))
	_ = spoofResp.Body.Close()
	if spoofResp.StatusCode != http.StatusForbidden {
		t.Fatalf("spoofed nodeName HTTP status = %d, want 403 Forbidden", spoofResp.StatusCode)
	}

	// Mock local kubelet 127.0.0.1:10248/healthz endpoints for the 3 agents.
	var failingKubeletDown atomic.Bool
	kubeletHealthz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("node") == "node-failing" && failingKubeletDown.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("[-]syncloop failed\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer kubeletHealthz.Close()

	runCtx, cancelRun := context.WithCancel(ctx)
	var wg sync.WaitGroup
	errCh := make(chan error, len(nodeNames)+1)
	stopRun := func() {
		cancelRun()
		wg.Wait()
	}
	defer stopRun()

	tokenDir := t.TempDir()
	for _, name := range nodeNames {
		tokPath := filepath.Join(tokenDir, name+".jwt")
		if err := os.WriteFile(tokPath, []byte(tokens[name]), 0o600); err != nil {
			t.Fatalf("WriteFile token for %s: %v", name, err)
		}
		ag, err := heartbeat.NewAgent(heartbeat.AgentConfig{
			NodeName:          name,
			KubeletHealthzURL: kubeletHealthz.URL + "/healthz?node=" + name,
			DetectorURLs:      []string{hbHTTP.URL},
			TokenFile:         tokPath,
			HeartbeatInterval: 100 * time.Millisecond,
			KubeletTimeout:    500 * time.Millisecond,
			HeartbeatTimeout:  500 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewAgent(%s): %v", name, err)
		}
		// Seed an initial heartbeat synchronously before starting the detector.
		if err := ag.RunOnce(runCtx); err != nil {
			t.Fatalf("initial Agent.RunOnce(%s): %v", name, err)
		}
		wg.Add(1)
		go func(nodeName string, a *heartbeat.Agent) {
			defer wg.Done()
			if err := a.Run(runCtx); err != nil && !errors.Is(err, context.Canceled) {
				errCh <- fmt.Errorf("agent(%s): %w", nodeName, err)
			}
		}(name, ag)
	}

	factory := informers.NewSharedInformerFactory(cs, 0)
	nodeInformer := factory.Core().V1().Nodes()

	cfg := detector.DefaultConfig()
	cfg.ProbeInterval = 100 * time.Millisecond
	cfg.ProbeTimeout = 1 * time.Second
	cfg.FailureThreshold = 2
	cfg.WarmUpDuration = 0
	cfg.NodeStartupGrace = 0

	det, err := detector.New(cs, nodeInformer, store, cfg)
	if err != nil {
		t.Fatalf("detector.New: %v", err)
	}

	factory.Start(runCtx.Done())
	for typ, synced := range factory.WaitForCacheSync(runCtx.Done()) {
		if !synced {
			t.Fatalf("informer cache %v failed to sync", typ)
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := det.Run(runCtx); err != nil && !errors.Is(err, context.Canceled) {
			errCh <- fmt.Errorf("detector.Run: %w", err)
		}
	}()

	// Steady state: brief window confirming healthy agents keep all nodes Ready=True.
	time.Sleep(400 * time.Millisecond)
	for _, name := range nodeNames {
		assertNodeReadyStatus(ctx, t, cs, name, corev1.ConditionTrue)
	}

	// Simulate local kubelet healthz failure on node-failing; its agent stops
	// pushing heartbeats, the store entry expires, and detector demotes it.
	failingKubeletDown.Store(true)

	demotedNode := waitForNodeReadyStatus(ctx, t, cs, "node-failing", corev1.ConditionUnknown, 10*time.Second)
	assertDemotedConditionsPreserved(t, demotedNode, hbTime, transTime)
	assertNodeReadyStatus(ctx, t, cs, "node-healthy-1", corev1.ConditionTrue)
	assertNodeReadyStatus(ctx, t, cs, "node-healthy-2", corev1.ConditionTrue)

	stopRun()
	close(errCh)
	for runErr := range errCh {
		t.Fatalf("unexpected background error: %v", runErr)
	}

	// Verify real kube-apiserver enforces uid and resourceVersion SMP preconditions.
	assertSMPPreconditions(ctx, t, cs, demotedNode, hbTime)
}

// TestPullModeKubeletHealthzFallback verifies the optional --signal-mode=pull
// KubeletHealthzProber adapter works through the same detector.Observer interface.
func TestPullModeKubeletHealthzFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kubeCfg := startTestAPIServer(ctx, t)
	clientCfg := restclient.CopyConfig(kubeCfg)
	clientCfg.QPS = -1
	cs := clientset.NewForConfigOrDie(clientCfg)

	var failingUnhealthy atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("node") == "node-pull-failing" && failingUnhealthy.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("[-]syncloop failed\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi: %v", err)
	}

	baseRT := srv.Client().Transport
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			if cloned.URL.Path == "/healthz-failing" {
				cloned.URL.Path = "/healthz"
				q := cloned.URL.Query()
				q.Set("node", "node-pull-failing")
				cloned.URL.RawQuery = q.Encode()
			}
			return baseRT.RoundTrip(cloned)
		}),
	}

	healthyProber, err := prober.NewKubeletHealthzProber(prober.KubeletHealthzConfig{
		Port:       port,
		HTTPClient: httpClient,
	})
	if err != nil {
		t.Fatalf("NewKubeletHealthzProber: %v", err)
	}
	failingProber, err := prober.NewKubeletHealthzProber(prober.KubeletHealthzConfig{
		Port:       port,
		Path:       "/healthz-failing",
		HTTPClient: httpClient,
	})
	if err != nil {
		t.Fatalf("NewKubeletHealthzProber(failing): %v", err)
	}

	routingObserver := observerFunc(func(pCtx context.Context, node *corev1.Node) (bool, error) {
		if node.Name == "node-pull-failing" {
			return failingProber.Observe(pCtx, node)
		}
		return healthyProber.Observe(pCtx, node)
	})

	hbTime := metav1.NewTime(time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second))
	transTime := metav1.NewTime(hbTime.Add(-10 * time.Minute))
	for _, name := range []string{"node-pull-healthy-1", "node-pull-healthy-2", "node-pull-failing"} {
		createReadyNode(ctx, t, cs, name, host, hbTime, transTime)
	}

	factory := informers.NewSharedInformerFactory(cs, 0)
	nodeInformer := factory.Core().V1().Nodes()

	cfg := detector.DefaultConfig()
	cfg.ProbeInterval = 100 * time.Millisecond
	cfg.ProbeTimeout = 1 * time.Second
	cfg.FailureThreshold = 2
	cfg.WarmUpDuration = 0
	cfg.NodeStartupGrace = 0

	det, err := detector.New(cs, nodeInformer, routingObserver, cfg)
	if err != nil {
		t.Fatalf("detector.New: %v", err)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	stopRun := func() {
		cancelRun()
		wg.Wait()
	}
	defer stopRun()

	factory.Start(runCtx.Done())
	for typ, synced := range factory.WaitForCacheSync(runCtx.Done()) {
		if !synced {
			t.Fatalf("informer cache %v failed to sync", typ)
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := det.Run(runCtx); err != nil && !errors.Is(err, context.Canceled) {
			errCh <- fmt.Errorf("detector.Run: %w", err)
		}
	}()

	failingUnhealthy.Store(true)

	demotedNode := waitForNodeReadyStatus(ctx, t, cs, "node-pull-failing", corev1.ConditionUnknown, 10*time.Second)
	assertDemotedConditionsPreserved(t, demotedNode, hbTime, transTime)
	assertNodeReadyStatus(ctx, t, cs, "node-pull-healthy-1", corev1.ConditionTrue)
	assertNodeReadyStatus(ctx, t, cs, "node-pull-healthy-2", corev1.ConditionTrue)

	stopRun()
	close(errCh)
	for runErr := range errCh {
		t.Fatalf("unexpected background error: %v", runErr)
	}
}

func createReadyNode(
	ctx context.Context,
	t *testing.T,
	cs clientset.Interface,
	name, internalIP string,
	hbTime, transTime metav1.Time,
) *corev1.Node {
	t.Helper()
	created, err := cs.CoreV1().Nodes().Create(ctx, &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Create(%s): %v", name, err)
	}
	created.Status = corev1.NodeStatus{
		Addresses: []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: internalIP},
		},
		Conditions: []corev1.NodeCondition{
			{
				Type:               corev1.NodeReady,
				Status:             corev1.ConditionTrue,
				Reason:             "KubeletReady",
				Message:            "kubelet is posting ready status",
				LastHeartbeatTime:  hbTime,
				LastTransitionTime: transTime,
			},
			{
				Type:               corev1.NodeDiskPressure,
				Status:             corev1.ConditionFalse,
				Reason:             "KubeletHasNoDiskPressure",
				LastHeartbeatTime:  hbTime,
				LastTransitionTime: transTime,
			},
		},
	}
	updated, err := cs.CoreV1().Nodes().UpdateStatus(ctx, created, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("UpdateStatus(%s): %v", name, err)
	}
	return updated
}

func waitForNodeReadyStatus(
	ctx context.Context,
	t *testing.T,
	cs clientset.Interface,
	name string,
	want corev1.ConditionStatus,
	timeout time.Duration,
) *corev1.Node {
	t.Helper()
	var result *corev1.Node
	err := wait.PollUntilContextTimeout(ctx, 25*time.Millisecond, timeout, true, func(pCtx context.Context) (bool, error) {
		n, gErr := cs.CoreV1().Nodes().Get(pCtx, name, metav1.GetOptions{})
		if gErr != nil {
			return false, gErr
		}
		for i := range n.Status.Conditions {
			c := n.Status.Conditions[i]
			if c.Type == corev1.NodeReady && c.Status == want {
				result = n
				return true, nil
			}
		}
		return false, nil
	})
	if err != nil {
		t.Fatalf("timed out waiting for %s Ready=%s: %v", name, want, err)
	}
	return result
}

func assertNodeReadyStatus(ctx context.Context, t *testing.T, cs clientset.Interface, name string, want corev1.ConditionStatus) {
	t.Helper()
	n, err := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get(%s): %v", name, err)
	}
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			if c.Status != want {
				t.Fatalf("%s Ready = %v, want %v", name, c.Status, want)
			}
			return
		}
	}
	t.Fatalf("%s missing Ready condition", name)
}

func assertDemotedConditionsPreserved(t *testing.T, demoted *corev1.Node, hbTime, transTime metav1.Time) {
	t.Helper()
	var sawReady, sawDiskPressure bool
	for _, c := range demoted.Status.Conditions {
		switch c.Type {
		case corev1.NodeReady:
			sawReady = true
			if c.Status != corev1.ConditionUnknown {
				t.Errorf("Ready.Status = %v, want Unknown", c.Status)
			}
			if c.Reason != detector.DefaultReason {
				t.Errorf("Ready.Reason = %q, want %q", c.Reason, detector.DefaultReason)
			}
			if !c.LastHeartbeatTime.Equal(&hbTime) {
				t.Errorf("Ready.LastHeartbeatTime = %v, want preserved %v", c.LastHeartbeatTime, hbTime)
			}
			if !c.LastTransitionTime.After(transTime.Time) {
				t.Errorf("Ready.LastTransitionTime = %v, expected > %v", c.LastTransitionTime, transTime)
			}
		case corev1.NodeDiskPressure:
			sawDiskPressure = true
			if c.Status != corev1.ConditionFalse {
				t.Errorf("DiskPressure.Status = %v, want False", c.Status)
			}
		}
	}
	if !sawReady {
		t.Errorf("demoted Node missing Ready condition")
	}
	if !sawDiskPressure {
		t.Errorf("demoted Node missing DiskPressure condition")
	}
}

func assertSMPPreconditions(ctx context.Context, t *testing.T, cs clientset.Interface, demoted *corev1.Node, hbTime metav1.Time) {
	t.Helper()
	staleRV := demoted.ResourceVersion
	recovered := demoted.DeepCopy()
	for i := range recovered.Status.Conditions {
		if recovered.Status.Conditions[i].Type == corev1.NodeReady {
			recovered.Status.Conditions[i].Status = corev1.ConditionTrue
			recovered.Status.Conditions[i].Reason = "KubeletReady"
			recovered.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(hbTime.Add(time.Minute))
		}
	}
	afterRecovery, err := cs.CoreV1().Nodes().UpdateStatus(ctx, recovered, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("UpdateStatus recovery: %v", err)
	}

	stalePatch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"uid":             afterRecovery.UID,
			"resourceVersion": staleRV,
		},
		"status": map[string]any{
			"conditions": []map[string]any{
				{
					"type":   "Ready",
					"status": "Unknown",
					"reason": detector.DefaultReason,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	_, err = cs.CoreV1().Nodes().Patch(ctx, demoted.Name, types.StrategicMergePatchType, stalePatch, metav1.PatchOptions{}, "status")
	if !apierrors.IsConflict(err) {
		t.Fatalf("stale resourceVersion patch error = %v, want 409 Conflict", err)
	}

	badUIDPatch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"uid":             "00000000-0000-0000-0000-000000000000",
			"resourceVersion": afterRecovery.ResourceVersion,
		},
		"status": map[string]any{
			"conditions": []map[string]any{
				{
					"type":   "Ready",
					"status": "Unknown",
					"reason": detector.DefaultReason,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	_, err = cs.CoreV1().Nodes().Patch(ctx, demoted.Name, types.StrategicMergePatchType, badUIDPatch, metav1.PatchOptions{}, "status")
	if !apierrors.IsConflict(err) && !apierrors.IsInvalid(err) {
		t.Fatalf("mismatched uid patch error = %v, want 409 Conflict or 422 Invalid", err)
	}
}

// startTestAPIServer launches a local etcd and kube-apiserver from
// KUBEBUILDER_ASSETS (or PATH) and returns a ready cluster-admin *rest.Config.
func startTestAPIServer(ctx context.Context, t *testing.T) *restclient.Config {
	t.Helper()

	etcdBin := resolveBinary(t, "etcd")
	apiserverBin := resolveBinary(t, "kube-apiserver")

	tmpDir := t.TempDir()
	ports := freeLoopbackPorts(t, 3)
	etcdClientPort, etcdPeerPort, apiPort := ports[0], ports[1], ports[2]

	caPEM, certFile, keyFile := generateSelfSignedCert(t, tmpDir)
	token := "test-admin-token"
	tokenFile := filepath.Join(tmpDir, "token.csv")
	if err := os.WriteFile(tokenFile, []byte(fmt.Sprintf("%s,admin,admin,system:masters\n", token)), 0o600); err != nil {
		t.Fatalf("writing token file: %v", err)
	}

	etcdURL := fmt.Sprintf("http://127.0.0.1:%d", etcdClientPort)
	etcdPeerURL := fmt.Sprintf("http://127.0.0.1:%d", etcdPeerPort)
	etcdLog := filepath.Join(tmpDir, "etcd.log")
	etcdDone, etcdExitErr := startLoggedProcess(
		ctx, t, "etcd", etcdLog, etcdBin,
		"--data-dir", filepath.Join(tmpDir, "etcd"),
		"--listen-client-urls", etcdURL,
		"--advertise-client-urls", etcdURL,
		"--listen-peer-urls", etcdPeerURL,
		"--initial-advertise-peer-urls", etcdPeerURL,
		"--initial-cluster", "default="+etcdPeerURL,
	)

	apiLog := filepath.Join(tmpDir, "kube-apiserver.log")
	apiDone, apiExitErr := startLoggedProcess(
		ctx, t, "kube-apiserver", apiLog, apiserverBin,
		"--etcd-servers", etcdURL,
		"--bind-address", "127.0.0.1",
		"--secure-port", strconv.Itoa(apiPort),
		"--cert-dir", tmpDir,
		"--tls-cert-file", certFile,
		"--tls-private-key-file", keyFile,
		"--service-account-issuer", "https://kubernetes.default.svc",
		"--service-account-signing-key-file", keyFile,
		"--service-account-key-file", certFile,
		"--service-cluster-ip-range", "10.96.0.0/16",
		"--token-auth-file", tokenFile,
		"--authorization-mode", "AlwaysAllow",
		"--disable-admission-plugins", "ServiceAccount",
	)

	apiHost := fmt.Sprintf("https://127.0.0.1:%d", apiPort)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	hc := &http.Client{
		Timeout: time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		},
	}
	defer hc.CloseIdleConnections()

	err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 30*time.Second, true, func(pCtx context.Context) (bool, error) {
		select {
		case <-etcdDone:
			return false, fmt.Errorf("etcd exited early: %w", etcdExitErr())
		case <-apiDone:
			return false, fmt.Errorf("kube-apiserver exited early: %w", apiExitErr())
		default:
		}
		req, rErr := http.NewRequestWithContext(pCtx, http.MethodGet, apiHost+"/readyz", nil)
		if rErr != nil {
			return false, rErr
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, dErr := hc.Do(req)
		if dErr != nil {
			return false, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK, nil
	})
	if err != nil {
		logProcessOutput(t, "etcd", etcdLog)
		logProcessOutput(t, "kube-apiserver", apiLog)
		t.Fatalf("waiting for kube-apiserver /readyz: %v", err)
	}

	return &restclient.Config{
		Host:        apiHost,
		BearerToken: token,
		TLSClientConfig: restclient.TLSClientConfig{
			CAData: caPEM,
		},
	}
}

func startLoggedProcess(
	ctx context.Context,
	t *testing.T,
	name, logPath, bin string,
	args ...string,
) (done <-chan struct{}, exitErr func() error) {
	t.Helper()
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("creating %s log file %s: %v", name, logPath, err)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("starting %s: %v", name, err)
	}
	_ = logFile.Close()

	ch := make(chan struct{})
	var (
		mu      sync.Mutex
		errWait error
	)
	go func() {
		wErr := cmd.Wait()
		mu.Lock()
		errWait = wErr
		mu.Unlock()
		close(ch)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-ch
	})
	return ch, func() error {
		mu.Lock()
		defer mu.Unlock()
		return errWait
	}
}

func logProcessOutput(t *testing.T, name, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Logf("%s log (%s) unreadable: %v", name, path, err)
		return
	}
	const maxBytes = 4096
	if len(raw) > maxBytes {
		raw = raw[len(raw)-maxBytes:]
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		t.Logf("%s log (%s) is empty", name, path)
		return
	}
	t.Logf("%s log tail (%s):\n%s", name, path, raw)
}

func resolveBinary(t *testing.T, name string) string {
	t.Helper()
	if assets := os.Getenv("KUBEBUILDER_ASSETS"); assets != "" {
		candidate := filepath.Join(assets, name)
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	p, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("%s not found in KUBEBUILDER_ASSETS or PATH (run `make test-integration`): %v", name, err)
	}
	return p
}

func freeLoopbackPorts(t *testing.T, count int) []int {
	t.Helper()
	listeners := make([]net.Listener, 0, count)
	ports := make([]int, 0, count)
	for range count {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			for _, open := range listeners {
				_ = open.Close()
			}
			t.Fatalf("net.Listen: %v", err)
		}
		listeners = append(listeners, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, ln := range listeners {
		if err := ln.Close(); err != nil {
			t.Fatalf("ln.Close: %v", err)
		}
	}
	return ports
}

func generateSelfSignedCert(t *testing.T, dir string) ([]byte, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "kubernetes", "kubernetes.default", "kubernetes.default.svc"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certFile := filepath.Join(dir, "apiserver.crt")
	keyFile := filepath.Join(dir, "apiserver.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("writing certFile: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("writing keyFile: %v", err)
	}
	return certPEM, certFile, keyFile
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type observerFunc func(context.Context, *corev1.Node) (bool, error)

func (f observerFunc) Observe(ctx context.Context, node *corev1.Node) (bool, error) {
	return f(ctx, node)
}
