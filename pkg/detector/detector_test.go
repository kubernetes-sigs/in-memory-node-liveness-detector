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

package detector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	testingk8s "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/leaderelection"
	consistencyutil "k8s.io/client-go/util/consistency"
	testingclock "k8s.io/utils/clock/testing"
)

type fakeObserver struct {
	mu      sync.Mutex
	results map[string]observeOutcome
	calls   map[string]int
}

func newFakeObserver() *fakeObserver {
	return &fakeObserver{
		results: make(map[string]observeOutcome),
		calls:   make(map[string]int),
	}
}

func (f *fakeObserver) set(nodeName string, healthy bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results[nodeName] = observeOutcome{healthy: healthy, err: err}
}

func (f *fakeObserver) callCount(nodeName string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[nodeName]
}

func (f *fakeObserver) Observe(_ context.Context, node *corev1.Node) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[node.Name]++
	out, ok := f.results[node.Name]
	if !ok {
		return true, nil
	}
	return out.healthy, out.err
}

type fakeRVStore struct {
	mu sync.Mutex
	rv string
}

func (s *fakeRVStore) setRV(rv string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rv = rv
}

func (s *fakeRVStore) LastStoreSyncResourceVersion() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rv
}

type testHarness struct {
	client   *fake.Clientset
	store    cache.Indexer
	rvStore  *fakeRVStore
	observer *fakeObserver
	clk      *testingclock.FakeClock
	detector *Detector
}

func newTestHarness(t *testing.T, modifyCfg func(*Config), nodes ...*corev1.Node) *testHarness {
	t.Helper()

	objs := make([]runtime.Object, len(nodes))
	for i, n := range nodes {
		objs[i] = n.DeepCopy()
	}
	client := fake.NewClientset(objs...)
	factory := informers.NewSharedInformerFactory(client, 0)
	nodeInformer := factory.Core().V1().Nodes()
	store := nodeInformer.Informer().GetIndexer()
	for _, n := range nodes {
		if err := store.Add(n.DeepCopy()); err != nil {
			t.Fatalf("failed to seed node informer store: %v", err)
		}
	}

	rvStore := &fakeRVStore{rv: "100"}
	clk := testingclock.NewFakeClock(time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	obs := newFakeObserver()

	cfg := DefaultConfig()
	cfg.ProbeInterval = 10 * time.Second
	cfg.WarmUpDuration = 0
	cfg.NodeStartupGrace = 0
	cfg.Clock = clk
	cfg.ConsistencyStore = consistencyutil.NewConsistencyStore(map[schema.GroupResource]consistencyutil.LastSyncRVGetter{
		nodeGroupResource: rvStore,
	})
	if modifyCfg != nil {
		modifyCfg(&cfg)
	}

	det, err := New(client, nodeInformer, obs, cfg)
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}

	return &testHarness{
		client:   client,
		store:    store,
		rvStore:  rvStore,
		observer: obs,
		clk:      clk,
		detector: det,
	}
}

func makeReadyNode(name, rv string, hb, trans time.Time) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:            name,
			UID:             types.UID("uid-" + name),
			ResourceVersion: rv,
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{
					Type:               corev1.NodeReady,
					Status:             corev1.ConditionTrue,
					Reason:             "KubeletReady",
					Message:            "kubelet is posting ready status",
					LastHeartbeatTime:  metav1.NewTime(hb),
					LastTransitionTime: metav1.NewTime(trans),
				},
				{
					Type:               corev1.NodeMemoryPressure,
					Status:             corev1.ConditionFalse,
					Reason:             "KubeletHasSufficientMemory",
					LastHeartbeatTime:  metav1.NewTime(hb),
					LastTransitionTime: metav1.NewTime(trans),
				},
			},
		},
	}
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{
			name:    "default config is valid",
			mutate:  func(*Config) {},
			wantErr: false,
		},
		{
			name: "reserved NodeStatusUnknown reason rejected",
			mutate: func(c *Config) {
				c.Reason = ReservedNodeControllerReason
			},
			wantErr: true,
		},
		{
			name: "failureThreshold below 2 rejected",
			mutate: func(c *Config) {
				c.FailureThreshold = 1
			},
			wantErr: true,
		},
		{
			name: "maxConsecutivePauseResets below 1 rejected",
			mutate: func(c *Config) {
				c.MaxConsecutivePauseResets = 0
			},
			wantErr: true,
		},
		{
			name: "negative nodeStartupGrace rejected",
			mutate: func(c *Config) {
				c.NodeStartupGrace = -time.Second
			},
			wantErr: true,
		},
		{
			name: "negative gracefulShutdownGrace rejected",
			mutate: func(c *Config) {
				c.GracefulShutdownGrace = -time.Second
			},
			wantErr: true,
		},
		{
			name: "zero gracefulShutdownGrace disables exemption",
			mutate: func(c *Config) {
				c.GracefulShutdownGrace = 0
			},
			wantErr: false,
		},
		{
			name: "negative recoveryBackoffBase rejected",
			mutate: func(c *Config) {
				c.RecoveryBackoffBase = -time.Second
			},
			wantErr: true,
		},
		{
			name: "recoveryBackoffMax below recoveryBackoffBase rejected",
			mutate: func(c *Config) {
				c.RecoveryBackoffBase = 30 * time.Second
				c.RecoveryBackoffMax = 10 * time.Second
			},
			wantErr: true,
		},
		{
			name: "zero recoveryBackoffBase disables cooldown",
			mutate: func(c *Config) {
				c.RecoveryBackoffBase = 0
			},
			wantErr: false,
		},
		{
			name: "non-positive writeRetryBackoffBase rejected",
			mutate: func(c *Config) {
				c.WriteRetryBackoffBase = 0
			},
			wantErr: true,
		},
		{
			name: "writeRetryBackoffMax below writeRetryBackoffBase rejected",
			mutate: func(c *Config) {
				c.WriteRetryBackoffBase = 10 * time.Second
				c.WriteRetryBackoffMax = 5 * time.Second
			},
			wantErr: true,
		},
		{
			name: "massFailureThreshold above 1 rejected",
			mutate: func(c *Config) {
				c.MassFailureThreshold = 1.1
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestConfirmedFailureDemotesPreservingHeartbeatAndPreconditions(t *testing.T) {
	hb := time.Date(2026, 12, 4, 11, 55, 0, 0, time.UTC)
	trans := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	n1 := makeReadyNode("node-1", "100", hb, trans)

	h := newTestHarness(t, func(c *Config) {
		c.FailureThreshold = 3
	}, n1)
	h.observer.set("node-1", false, nil)

	var rawPatches [][]byte
	h.client.PrependReactor("patch", "nodes", func(action testingk8s.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "status" {
			return false, nil, nil
		}
		patchAction := action.(testingk8s.PatchAction)
		rawPatches = append(rawPatches, append([]byte(nil), patchAction.GetPatch()...))
		return false, nil, nil
	})

	ctx := context.Background()

	// Single blip followed by recovery does not demote.
	h.detector.RunOnePass(ctx)
	h.clk.Step(10 * time.Second)
	h.observer.set("node-1", true, nil)
	h.detector.RunOnePass(ctx)
	if len(rawPatches) != 0 {
		t.Fatalf("expected 0 patches after single blip recovery, got %d", len(rawPatches))
	}

	// Inconclusive error does not advance consecutiveFailures.
	h.observer.set("node-1", false, errors.New("Authorization error (user=detector)"))
	for range 4 {
		h.clk.Step(10 * time.Second)
		h.detector.RunOnePass(ctx)
	}
	if len(rawPatches) != 0 {
		t.Fatalf("expected 0 patches on inconclusive observer errors, got %d", len(rawPatches))
	}

	// Three consecutive unhealthy observations trigger exactly one demotion patch.
	h.observer.set("node-1", false, nil)
	for i := range 2 {
		h.clk.Step(10 * time.Second)
		h.detector.RunOnePass(ctx)
		if len(rawPatches) != 0 {
			t.Fatalf("unexpected patch on failure %d before threshold", i+1)
		}
	}

	h.clk.Step(10 * time.Second)
	patchTime := h.clk.Now().UTC()
	h.detector.RunOnePass(ctx)

	if len(rawPatches) != 1 {
		t.Fatalf("expected 1 demotion patch at threshold, got %d", len(rawPatches))
	}

	var decoded map[string]any
	if err := json.Unmarshal(rawPatches[0], &decoded); err != nil {
		t.Fatalf("failed to decode raw patch JSON: %v", err)
	}
	metaMap := decoded["metadata"].(map[string]any)
	if metaMap["uid"] != string(n1.UID) || metaMap["resourceVersion"] != "100" {
		t.Fatalf("unexpected patch metadata preconditions: %#v", metaMap)
	}
	conds := decoded["status"].(map[string]any)["conditions"].([]any)
	if len(conds) != 1 {
		t.Fatalf("expected 1 condition in patch, got %d", len(conds))
	}
	condMap := conds[0].(map[string]any)
	if _, hasHB := condMap["lastHeartbeatTime"]; hasHB {
		t.Fatalf("patch must omit lastHeartbeatTime, got %#v", condMap)
	}
	if condMap["status"] != string(corev1.ConditionUnknown) || condMap["reason"] != DefaultReason {
		t.Fatalf("unexpected condition payload: %#v", condMap)
	}

	updated, err := h.client.CoreV1().Nodes().Get(ctx, "node-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get(node-1) failed: %v", err)
	}
	ready := getReadyCondition(updated)
	if ready == nil || ready.Status != corev1.ConditionUnknown {
		t.Fatalf("expected Ready=Unknown after patch, got %#v", ready)
	}
	if !ready.LastHeartbeatTime.Time.Equal(hb) {
		t.Fatalf("LastHeartbeatTime mutated: got %v, want %v", ready.LastHeartbeatTime.Time, hb)
	}
	if !ready.LastTransitionTime.Time.Equal(patchTime) {
		t.Fatalf("LastTransitionTime = %v, want %v", ready.LastTransitionTime.Time, patchTime)
	}
	for _, c := range updated.Status.Conditions {
		if c.Type == corev1.NodeMemoryPressure && c.Status != corev1.ConditionFalse {
			t.Fatalf("MemoryPressure condition should remain untouched, got %#v", c)
		}
	}
}

func TestSkipsNeverReadyAlreadyUnknownAndGracefulShutdown(t *testing.T) {
	base := time.Date(2026, 12, 4, 11, 50, 0, 0, time.UTC)

	neverReady := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "never-ready", UID: "uid-nr", ResourceVersion: "100"},
	}
	alreadyUnknown := makeReadyNode("already-unknown", "100", base, base)
	alreadyUnknown.Status.Conditions[0].Status = corev1.ConditionUnknown
	alreadyUnknown.Status.Conditions[0].Reason = DefaultReason

	shuttingDown := makeReadyNode("shutting-down", "100", base, time.Date(2026, 12, 4, 11, 59, 0, 0, time.UTC))
	shuttingDown.Status.Conditions[0].Status = corev1.ConditionFalse
	shuttingDown.Status.Conditions[0].Reason = "KubeletNotReady"
	shuttingDown.Status.Conditions[0].Message = "node is shutting down, pods will be drained"

	h := newTestHarness(t, func(c *Config) {
		c.FailureThreshold = 2
	}, neverReady, alreadyUnknown, shuttingDown)
	h.observer.set("never-ready", false, nil)
	h.observer.set("already-unknown", false, nil)
	h.observer.set("shutting-down", false, nil)

	ctx := context.Background()
	for range 3 {
		h.detector.RunOnePass(ctx)
		h.clk.Step(10 * time.Second)
	}

	for _, action := range h.client.Actions() {
		if action.GetVerb() == "patch" {
			t.Fatalf("expected zero status patches, got %#v", action)
		}
	}
	if h.observer.callCount("already-unknown") != 0 {
		t.Fatalf("expected already-Unknown node not to be observed, got %d calls", h.observer.callCount("already-unknown"))
	}
}

func TestNodeStartupGraceAndNodeSelector(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	hb := now.Add(-5 * time.Minute)

	newLinuxNode := makeReadyNode("linux-new", "100", hb, hb)
	newLinuxNode.CreationTimestamp = metav1.NewTime(now.Add(-10 * time.Second))
	newLinuxNode.Labels = map[string]string{"kubernetes.io/os": "linux"}

	windowsNode := makeReadyNode("windows-old", "100", hb, hb)
	windowsNode.CreationTimestamp = metav1.NewTime(now.Add(-10 * time.Minute))
	windowsNode.Labels = map[string]string{"kubernetes.io/os": "windows"}

	sel, err := labels.Parse("kubernetes.io/os=linux")
	if err != nil {
		t.Fatalf("labels.Parse: %v", err)
	}

	h := newTestHarness(t, func(c *Config) {
		c.FailureThreshold = 2
		c.NodeStartupGrace = 60 * time.Second
		c.NodeSelector = sel
	}, newLinuxNode, windowsNode)
	h.observer.set("linux-new", false, nil)
	h.observer.set("windows-old", false, nil)

	ctx := context.Background()

	// At t=0s..40s, linux-new is within 60s of creation (created at -10s), so
	// it is skipped; windows-old is excluded by NodeSelector.
	for range 4 {
		h.detector.RunOnePass(ctx)
		h.clk.Step(10 * time.Second)
	}
	if h.observer.callCount("windows-old") != 0 {
		t.Fatalf("expected windows-old to be excluded by NodeSelector, got %d calls", h.observer.callCount("windows-old"))
	}
	if h.observer.callCount("linux-new") != 0 {
		t.Fatalf("expected linux-new to be skipped during NodeStartupGrace, got %d calls", h.observer.callCount("linux-new"))
	}

	// At t=50s (age 60s) and t=60s (age 70s), linux-new is now past startup grace
	// and demotes after 2 consecutive failures while windows-old stays untouched.
	h.clk.Step(10 * time.Second) // t=50s
	h.detector.RunOnePass(ctx)
	h.clk.Step(10 * time.Second) // t=60s
	h.detector.RunOnePass(ctx)

	patches := 0
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	if patches != 1 {
		t.Fatalf("expected 1 patch for linux-new after NodeStartupGrace, got %d", patches)
	}
	if h.observer.callCount("windows-old") != 0 {
		t.Fatalf("expected windows-old still excluded, got %d calls", h.observer.callCount("windows-old"))
	}
}

func TestBoundedConsecutivePauseResets(t *testing.T) {
	hb := time.Date(2026, 12, 4, 11, 50, 0, 0, time.UTC)
	n1 := makeReadyNode("node-1", "100", hb, hb)

	h := newTestHarness(t, func(c *Config) {
		c.ProbeInterval = 10 * time.Second
		c.FailureThreshold = 2
		c.MaxConsecutivePauseResets = 2
	}, n1)
	h.observer.set("node-1", false, nil)

	ctx := context.Background()

	// Pass 1 (normal start): consecutiveFailures = 1.
	h.detector.RunOnePass(ctx)

	// Stall 1 (25s > 20s): reset #1 (<= cap 2) clears 1 -> 0, then pass records 1.
	h.clk.Step(25 * time.Second)
	h.detector.RunOnePass(ctx)

	// Stall 2 (25s > 20s): reset #2 (<= cap 2) clears 1 -> 0, then pass records 1.
	h.clk.Step(25 * time.Second)
	h.detector.RunOnePass(ctx)

	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatalf("unexpected patch before exceeding MaxConsecutivePauseResets: %#v", a)
		}
	}

	// Stall 3 (25s > 20s): reset #3 (> cap 2) preserves consecutiveFailures = 1,
	// so this pass advances 1 -> 2 and demotes instead of staying blind forever.
	h.clk.Step(25 * time.Second)
	h.detector.RunOnePass(ctx)

	patches := 0
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	if patches != 1 {
		t.Fatalf("expected 1 demotion once MaxConsecutivePauseResets was exceeded, got %d", patches)
	}
}

// Recurring stalls must not hide a dead node, however late and on-time passes
// are mixed. With these thresholds every possible sequence demotes by pass 9.
func TestRecurringStallsCannotHideDeadNode(t *testing.T) {
	const (
		maxPasses = 9
		onTime    = 10 * time.Second
		late      = 25 * time.Second
	)
	hb := time.Date(2026, 12, 4, 11, 50, 0, 0, time.UTC)

	for seq := range 1 << (maxPasses - 1) {
		h := newTestHarness(t, func(c *Config) {
			c.ProbeInterval = onTime
			c.FailureThreshold = 3
			c.MaxConsecutivePauseResets = 3
		}, makeReadyNode("node-1", "100", hb, hb))
		h.observer.set("node-1", false, nil)

		demoted := false
		h.client.PrependReactor("patch", "nodes", func(testingk8s.Action) (bool, runtime.Object, error) {
			demoted = true
			return false, nil, nil
		})

		h.detector.RunOnePass(context.Background())
		var gaps []time.Duration
		for i := 0; i < maxPasses-1 && !demoted; i++ {
			gap := onTime
			if seq>>i&1 == 1 {
				gap = late
			}
			gaps = append(gaps, gap)
			h.clk.Step(gap)
			h.detector.RunOnePass(context.Background())
		}
		if !demoted {
			t.Errorf("dead node not demoted within %d passes; gaps between passes: %v", maxPasses, gaps)
		}
	}
}

func TestPauseResetsClearOnlyAfterFailureThresholdOnTimePasses(t *testing.T) {
	hb := time.Date(2026, 12, 4, 11, 50, 0, 0, time.UTC)
	h := newTestHarness(t, func(c *Config) {
		c.ProbeInterval = 10 * time.Second
		c.FailureThreshold = 3
	}, makeReadyNode("node-1", "100", hb, hb))

	h.detector.RunOnePass(context.Background())
	for i, step := range []struct {
		gap        time.Duration
		wantResets int
	}{
		{25 * time.Second, 1},
		{10 * time.Second, 1},
		{10 * time.Second, 1},
		{25 * time.Second, 2}, // A stall restarts the on-time streak.
		{10 * time.Second, 2},
		{10 * time.Second, 2},
		{10 * time.Second, 0},
		{25 * time.Second, 1},
	} {
		h.clk.Step(step.gap)
		h.detector.RunOnePass(context.Background())
		if got := h.detector.consecutivePauseResets; got != step.wantResets {
			t.Fatalf("step %d (gap %v): consecutivePauseResets = %d, want %d", i, step.gap, got, step.wantResets)
		}
	}
}

func TestFresherLiveHeartbeatResetsOnsetAndTripsConsistencyCircuitBreaker(t *testing.T) {
	hb1 := time.Date(2026, 12, 4, 11, 50, 0, 0, time.UTC)
	hb2 := hb1.Add(30 * time.Second)
	trans := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

	cachedNode := makeReadyNode("node-1", "100", hb1, trans)
	h := newTestHarness(t, func(c *Config) {
		c.FailureThreshold = 2
	}, cachedNode)
	h.observer.set("node-1", false, nil)

	ctx := context.Background()

	// Pass 1 records onset baseline (hb1) with consecutiveFailures = 1.
	h.detector.RunOnePass(ctx)

	// Meanwhile kubelet writes a fresher heartbeat directly to the apiserver (RV 105),
	// while the informer cache is still lagging at RV 100.
	liveNode := makeReadyNode("node-1", "105", hb2, trans)
	if _, err := h.client.CoreV1().Nodes().UpdateStatus(ctx, liveNode, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("UpdateStatus failed: %v", err)
	}
	h.client.ClearActions()

	// Pass 2 reaches threshold=2 on cachedNode, performs live GET, sees fresher hb2
	// at RV 105, skips demotion, resets consecutiveFailures=1, and records WroteAt(105).
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx)

	gets, patches := 0, 0
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "get" {
			gets++
		}
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	if gets != 1 || patches != 0 {
		t.Fatalf("expected 1 live GET and 0 patches, got gets=%d patches=%d", gets, patches)
	}

	// Pass 3 while informer RV is still 100 (< 105): circuit breaker short-circuits
	// the pass with zero observations and zero live GETs.
	h.client.ClearActions()
	obsCallsBefore := h.observer.callCount("node-1")
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx)
	if len(h.client.Actions()) != 0 {
		t.Fatalf("expected 0 client actions while informer RV lags, got %#v", h.client.Actions())
	}
	if h.observer.callCount("node-1") != obsCallsBefore {
		t.Fatalf("expected 0 observations while informer RV lags")
	}

	// Once informer store catches up to RV 105, the next failed observation advances
	// consecutiveFailures from 1 -> 2 and demotes cleanly.
	if err := h.store.Update(liveNode.DeepCopy()); err != nil {
		t.Fatalf("store.Update failed: %v", err)
	}
	h.rvStore.setRV("105")
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx)

	patches = 0
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	if patches != 1 {
		t.Fatalf("expected 1 patch once informer caught up and second failure confirmed, got %d", patches)
	}
}

func TestGracefulShutdownGraceExpiresAndDemotesHungNode(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	shutdownTransition := now.Add(-30 * time.Second)
	hungNode := makeReadyNode("hung-shutdown", "100", shutdownTransition, shutdownTransition)
	hungNode.Status.Conditions[0].Status = corev1.ConditionFalse
	hungNode.Status.Conditions[0].Reason = "KubeletNotReady"
	hungNode.Status.Conditions[0].Message = "node is shutting down, pods will be drained"

	hb := now.Add(-5 * time.Minute)
	liveTransitionNode := makeReadyNode("live-grace", "100", hb, hb)

	h := newTestHarness(t, func(c *Config) {
		c.ProbeInterval = 10 * time.Second
		c.FailureThreshold = 2
		c.GracefulShutdownGrace = 60 * time.Second
	}, hungNode, liveTransitionNode)
	h.observer.set("hung-shutdown", false, nil)
	h.observer.set("live-grace", true, nil)

	ctx := context.Background()

	// At t=0s, 10s, 20s, hung-shutdown has been shutting down for 30s..50s (< 60s),
	// so it remains skipped.
	for range 3 {
		h.detector.RunOnePass(ctx)
		h.clk.Step(10 * time.Second)
	}
	if h.observer.callCount("hung-shutdown") != 0 {
		t.Fatalf("expected hung-shutdown to be skipped while within GracefulShutdownGrace, got %d calls", h.observer.callCount("hung-shutdown"))
	}

	// At t=30s (age 60s >= 60s) and t=40s (age 70s), grace has expired so
	// hung-shutdown is observed unhealthy twice and demoted to Ready=Unknown.
	h.detector.RunOnePass(ctx) // t=30s: failures=1
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx) // t=40s: failures=2 -> demote

	updatedHung, err := h.client.CoreV1().Nodes().Get(ctx, "hung-shutdown", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get(hung-shutdown) failed: %v", err)
	}
	if ready := getReadyCondition(updatedHung); ready == nil || ready.Status != corev1.ConditionUnknown {
		t.Fatalf("expected hung-shutdown to be demoted after grace expired, got %#v", ready)
	}

	// Verify live-GET graceful shutdown protection also bounds/respects fresh live
	// graceful-shutdown transitions.
	h.observer.set("live-grace", false, nil)
	h.clk.Step(10 * time.Second) // t=50s: failures=1
	h.detector.RunOnePass(ctx)

	liveGraceUpdate := makeReadyNode("live-grace", "105", h.clk.Now().UTC(), h.clk.Now().UTC())
	liveGraceUpdate.Status.Conditions[0].Status = corev1.ConditionFalse
	liveGraceUpdate.Status.Conditions[0].Reason = "KubeletNotReady"
	liveGraceUpdate.Status.Conditions[0].Message = "node is shutting down, pods will be drained"
	if _, err := h.client.CoreV1().Nodes().UpdateStatus(ctx, liveGraceUpdate, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("UpdateStatus(live-grace) failed: %v", err)
	}

	h.client.ClearActions()
	h.clk.Step(10 * time.Second) // t=60s: failures=2 -> live GET sees fresh shutdown within grace
	h.detector.RunOnePass(ctx)

	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatalf("expected 0 patches when live GET sees fresh graceful shutdown, got %#v", a)
		}
	}
	if got := h.detector.states["live-grace"].consecutiveFailures; got != 0 {
		t.Fatalf("expected consecutiveFailures reset to 0 on live graceful shutdown, got %d", got)
	}
}

func TestWatchLagAbortsRemainingCandidatesAndProlongedStallResetsFailures(t *testing.T) {
	hb1 := time.Date(2026, 12, 4, 11, 50, 0, 0, time.UTC)
	hb2 := hb1.Add(30 * time.Second)
	trans := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

	n1 := makeReadyNode("node-1", "100", hb1, trans)
	n2 := makeReadyNode("node-2", "100", hb1, trans)

	h := newTestHarness(t, func(c *Config) {
		c.ProbeInterval = 10 * time.Second
		c.FailureThreshold = 2
		c.DemotionsPerPass = 2
		c.MaxConsecutivePauseResets = 1
	}, n1, n2)
	h.observer.set("node-1", false, nil)
	h.observer.set("node-2", false, nil)

	ctx := context.Background()

	// Pass 1 (t=0s): both nodes record onset baseline with consecutiveFailures = 1.
	h.detector.RunOnePass(ctx)

	// node-1 posts a fresher heartbeat at RV 105 while the informer stays at RV 100.
	liveN1 := makeReadyNode("node-1", "105", hb2, trans)
	if _, err := h.client.CoreV1().Nodes().UpdateStatus(ctx, liveN1, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("UpdateStatus(node-1) failed: %v", err)
	}
	h.client.ClearActions()

	// Pass 2 (t=10s): both reach threshold=2. node-1 detects watch lag (RV 105 > 100),
	// trips cluster-wide ConsistencyStore, and aborts the pass so node-2 receives 0 GETs/PATCHes.
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx)

	gets, patches := 0, 0
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "get" {
			gets++
		}
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	if gets != 1 || patches != 0 {
		t.Fatalf("expected exactly 1 live GET (node-1 only) and 0 patches on watch lag abort, got gets=%d patches=%d", gets, patches)
	}

	// Passes 3..6 (t=20s..50s) are skipped while informer RV remains 100 (< 105).
	// Skipped passes must NOT update lastPassAt or consume MaxConsecutivePauseResets.
	h.client.ClearActions()
	n1ObsBefore := h.observer.callCount("node-1")
	n2ObsBefore := h.observer.callCount("node-2")
	for range 4 {
		h.clk.Step(10 * time.Second)
		h.detector.RunOnePass(ctx)
	}
	if len(h.client.Actions()) != 0 {
		t.Fatalf("expected 0 client actions during watch stall, got %#v", h.client.Actions())
	}
	if h.observer.callCount("node-1") != n1ObsBefore || h.observer.callCount("node-2") != n2ObsBefore {
		t.Fatalf("expected 0 observations during watch stall")
	}
	if h.detector.consecutivePauseResets != 0 {
		t.Fatalf("expected consecutivePauseResets=0 while stalled, got %d", h.detector.consecutivePauseResets)
	}

	// Once informer catches up to RV 105 at t=60s (50s > 2*10s since last real pass at t=10s),
	// the pass-stall detector must trigger once and reset pre-stall failures (1 -> 0 -> 1).
	if err := h.store.Update(liveN1.DeepCopy()); err != nil {
		t.Fatalf("store.Update failed: %v", err)
	}
	h.rvStore.setRV("105")
	h.clk.Step(10 * time.Second) // t=60s
	h.detector.RunOnePass(ctx)

	if h.detector.consecutivePauseResets != 1 {
		t.Fatalf("expected consecutivePauseResets=1 after catching up from prolonged watch stall, got %d", h.detector.consecutivePauseResets)
	}
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatalf("expected 0 patches on first pass after prolonged watch stall reset, got %#v", a)
		}
	}

	// Next pass (t=70s): both reach consecutiveFailures=2 and demote cleanly.
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx)

	patches = 0
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	if patches != 2 {
		t.Fatalf("expected 2 patches on confirmation pass after watch caught up, got %d", patches)
	}
}

func TestPostRecoveryCooldownBackoffAndHealthyReset(t *testing.T) {
	hb := time.Date(2026, 12, 4, 11, 55, 0, 0, time.UTC)
	n1 := makeReadyNode("node-1", "100", hb, hb)

	h := newTestHarness(t, func(c *Config) {
		c.ProbeInterval = 10 * time.Second
		c.FailureThreshold = 2
		c.RecoveryBackoffBase = 30 * time.Second
		c.RecoveryBackoffMax = 60 * time.Second
	}, n1)
	h.observer.set("node-1", false, nil)

	var patchCount int
	var currentRV int64 = 100
	h.client.PrependReactor("patch", "nodes", func(action testingk8s.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "status" {
			return false, nil, nil
		}
		patchCount++
		currentRV += 10
		rvStr := fmt.Sprintf("%d", currentRV)
		patched := makeReadyNode("node-1", rvStr, hb, h.clk.Now().UTC())
		patched.Status.Conditions[0].Status = corev1.ConditionUnknown
		patched.Status.Conditions[0].Reason = DefaultReason
		return true, patched, nil
	})

	recoverNodeInInformer := func() {
		currentRV++
		rvStr := fmt.Sprintf("%d", currentRV)
		nowUTC := h.clk.Now().UTC()
		recovered := makeReadyNode("node-1", rvStr, nowUTC, nowUTC)
		if _, err := h.client.CoreV1().Nodes().UpdateStatus(context.Background(), recovered, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("UpdateStatus failed: %v", err)
		}
		if err := h.store.Update(recovered.DeepCopy()); err != nil {
			t.Fatalf("store.Update failed: %v", err)
		}
		h.rvStore.setRV(rvStr)
	}

	ctx := context.Background()

	// Cycle 1: two failures demote node-1 cleanly (patchCount = 1).
	h.detector.RunOnePass(ctx) // t=0s
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx) // t=10s
	if patchCount != 1 {
		t.Fatalf("expected 1 initial demotion, got %d", patchCount)
	}

	// Simulate kubelet recovering Ready=True at t=20s -> 30s cooldown until t=50s.
	h.clk.Step(10 * time.Second) // t=20s
	recoverNodeInInformer()

	obsBefore := h.observer.callCount("node-1")
	h.detector.RunOnePass(ctx) // t=20s: starts 30s cooldown, still observes node-1
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx) // t=30s: in cooldown
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx) // t=40s: in cooldown
	if h.observer.callCount("node-1") != obsBefore+3 {
		t.Fatalf("expected observer to run during cooldown, got %d calls", h.observer.callCount("node-1")-obsBefore)
	}
	if patchCount != 1 {
		t.Fatalf("expected 0 demotions during 30s cooldown, got patchCount=%d", patchCount)
	}

	// Cooldown expires at t=50s -> two unhealthy passes at t=50s and t=60s trigger demotion #2.
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx) // t=50s: failures=1
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx) // t=60s: failures=2 -> demote #2
	if patchCount != 2 {
		t.Fatalf("expected demotion #2 after 30s cooldown + FailureThreshold passes, got %d", patchCount)
	}

	// Cycle 2: kubelet recovers at t=70s -> backoff doubles to 60s (until t=130s).
	h.clk.Step(10 * time.Second) // t=70s
	recoverNodeInInformer()
	for range 6 { // t=70s, 80s, 90s, 100s, 110s, 120s
		h.detector.RunOnePass(ctx)
		if patchCount != 2 {
			t.Fatalf("expected 0 demotions during 60s cooldown at t=%v, got %d", h.clk.Now(), patchCount)
		}
		h.clk.Step(10 * time.Second)
	}
	h.detector.RunOnePass(ctx) // t=130s: cooldown expired, failures=1
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx) // t=140s: failures=2 -> demote #3
	if patchCount != 3 {
		t.Fatalf("expected demotion #3 after 60s cooldown + FailureThreshold passes, got %d", patchCount)
	}

	// Cycle 3: kubelet recovers at t=150s -> backoff capped at 60s (until t=210s),
	// but a genuine healthy observation mid-cooldown clears recovery backoff immediately.
	h.clk.Step(10 * time.Second) // t=150s
	recoverNodeInInformer()
	h.detector.RunOnePass(ctx) // t=150s: starts 60s cooldown (recoveryCount=3)
	if got := h.detector.states["node-1"].recoveryBackoffCount; got != 3 {
		t.Fatalf("recoveryBackoffCount = %d, want 3", got)
	}

	h.clk.Step(10 * time.Second) // t=160s
	h.observer.set("node-1", true, nil)
	h.detector.RunOnePass(ctx)
	if got := h.detector.states["node-1"].recoveryBackoffCount; got != 0 {
		t.Fatalf("expected healthy observation to reset recoveryBackoffCount, got %d", got)
	}

	// With backoff reset, new unhealthy observations demote at FailureThreshold=2
	// even before t=210s.
	h.observer.set("node-1", false, nil)
	h.clk.Step(10 * time.Second) // t=170s: failures=1
	h.detector.RunOnePass(ctx)
	h.clk.Step(10 * time.Second) // t=180s: failures=2 -> demote #4
	h.detector.RunOnePass(ctx)
	if patchCount != 4 {
		t.Fatalf("expected demotion #4 after healthy reset cleared cooldown, got %d", patchCount)
	}
}

func TestLaggingInformerAfterPatchDoesNotRedemote(t *testing.T) {
	hb := time.Date(2026, 12, 4, 11, 50, 0, 0, time.UTC)
	n1 := makeReadyNode("node-1", "100", hb, hb)

	h := newTestHarness(t, func(c *Config) {
		c.FailureThreshold = 2
	}, n1)
	h.observer.set("node-1", false, nil)

	h.client.PrependReactor("patch", "nodes", func(_ testingk8s.Action) (bool, runtime.Object, error) {
		patched := n1.DeepCopy()
		patched.ResourceVersion = "110"
		patched.Status.Conditions[0].Status = corev1.ConditionUnknown
		patched.Status.Conditions[0].Reason = DefaultReason
		return true, patched, nil
	})

	ctx := context.Background()
	h.detector.RunOnePass(ctx)
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx)

	// Informer cache still holds Ready=True at RV 100 (< WroteRV 110).
	// Subsequent passes must skip node-1 without issuing another GET or PATCH.
	h.client.ClearActions()
	obsBefore := h.observer.callCount("node-1")
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx)

	if len(h.client.Actions()) != 0 {
		t.Fatalf("expected 0 client calls while ReadRV < WroteRV, got %#v", h.client.Actions())
	}
	if h.observer.callCount("node-1") != obsBefore {
		t.Fatalf("expected node-1 not to be re-observed while ReadRV < WroteRV")
	}
}

func TestConflictAndWriteGateClosedDoNotBurnFailedWriteBudget(t *testing.T) {
	hb := time.Date(2026, 12, 4, 11, 50, 0, 0, time.UTC)
	n1 := makeReadyNode("node-1", "100", hb, hb)

	h := newTestHarness(t, func(c *Config) {
		c.ProbeInterval = 10 * time.Second
		c.FailureThreshold = 2
		c.WriteRetryBackoffBase = 20 * time.Second
		c.WriteRetryBackoffMax = 40 * time.Second
	}, n1)
	h.observer.set("node-1", false, nil)

	var patchErr error
	h.client.PrependReactor("patch", "nodes", func(testingk8s.Action) (bool, runtime.Object, error) {
		if patchErr != nil {
			return true, nil, patchErr
		}
		return false, nil, nil
	})

	ctx := context.Background()
	h.detector.RunOnePass(ctx) // t=0s: failures=1

	// WriteGate closed rejections must not increment failedWriteAttempts or start backoff.
	patchErr = fmt.Errorf("wrapped: %w", leaderelection.ErrWriteGateClosed)
	for range 4 { // t=10s..40s
		h.clk.Step(10 * time.Second)
		h.detector.RunOnePass(ctx)
	}
	if got := h.detector.states["node-1"].failedWriteAttempts; got != 0 {
		t.Fatalf("ErrWriteGateClosed incremented failedWriteAttempts to %d, want 0", got)
	}
	if !h.detector.states["node-1"].writeRetryAfter.IsZero() {
		t.Fatalf("ErrWriteGateClosed unexpectedly set writeRetryAfter: %v", h.detector.states["node-1"].writeRetryAfter)
	}

	// 409 Conflict rejections must also not trigger write-retry backoff.
	patchErr = apierrors.NewConflict(nodeGroupResource, "node-1", errors.New("optimistic lock conflict"))
	for range 3 { // t=50s..70s
		h.clk.Step(10 * time.Second)
		h.detector.RunOnePass(ctx)
	}
	if got := h.detector.states["node-1"].failedWriteAttempts; got != 0 {
		t.Fatalf("409 Conflict incremented failedWriteAttempts to %d, want 0", got)
	}
	if !h.detector.states["node-1"].writeRetryAfter.IsZero() {
		t.Fatalf("409 Conflict unexpectedly set writeRetryAfter: %v", h.detector.states["node-1"].writeRetryAfter)
	}

	// Non-conflict write errors back off exponentially (20s -> 40s -> capped 40s)
	// and automatically recover once the API server becomes healthy again.
	patchErr = apierrors.NewInternalError(errors.New("etcd unavailable"))

	// Attempt 1 at t=80s -> writeRetryAfter = t=100s (20s backoff).
	h.clk.Step(10 * time.Second) // t=80s
	h.detector.RunOnePass(ctx)
	if got := h.detector.states["node-1"].failedWriteAttempts; got != 1 {
		t.Fatalf("failedWriteAttempts = %d, want 1", got)
	}

	// Pass at t=90s (< 100s) skips live GET/PATCH while still observing.
	h.client.ClearActions()
	obsBefore := h.observer.callCount("node-1")
	h.clk.Step(10 * time.Second) // t=90s
	h.detector.RunOnePass(ctx)
	if len(h.client.Actions()) != 0 {
		t.Fatalf("expected 0 client calls during 20s write backoff, got %#v", h.client.Actions())
	}
	if h.observer.callCount("node-1") != obsBefore+1 {
		t.Fatalf("expected observer to keep running during write backoff")
	}

	// Attempt 2 at t=100s -> retries and doubles backoff to 40s (writeRetryAfter = t=140s).
	h.clk.Step(10 * time.Second) // t=100s
	h.detector.RunOnePass(ctx)
	if got := h.detector.states["node-1"].failedWriteAttempts; got != 2 {
		t.Fatalf("failedWriteAttempts = %d, want 2", got)
	}

	// Passes at t=110s, 120s, 130s (< 140s) skip client calls.
	h.client.ClearActions()
	for range 3 {
		h.clk.Step(10 * time.Second)
		h.detector.RunOnePass(ctx)
	}
	if len(h.client.Actions()) != 0 {
		t.Fatalf("expected 0 client calls during 40s write backoff, got %#v", h.client.Actions())
	}

	// Attempt 3 at t=140s -> capped at WriteRetryBackoffMax=40s (writeRetryAfter = t=180s).
	h.clk.Step(10 * time.Second) // t=140s
	h.detector.RunOnePass(ctx)
	if got := h.detector.states["node-1"].failedWriteAttempts; got != 3 {
		t.Fatalf("failedWriteAttempts = %d, want 3", got)
	}

	// API outage ends; after the 40s backoff expires at t=180s, the dead node is
	// demoted instead of remaining permanently parked.
	patchErr = nil
	h.client.ClearActions()
	for range 3 { // t=150s, 160s, 170s
		h.clk.Step(10 * time.Second)
		h.detector.RunOnePass(ctx)
	}
	if len(h.client.Actions()) != 0 {
		t.Fatalf("expected 0 client calls before backoff expiry at t=180s, got %#v", h.client.Actions())
	}

	h.clk.Step(10 * time.Second) // t=180s
	h.detector.RunOnePass(ctx)
	patches := 0
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	if patches != 1 {
		t.Fatalf("expected 1 demotion patch once write backoff expired after outage, got %d", patches)
	}
	if got := h.detector.states["node-1"].failedWriteAttempts; got != 0 {
		t.Fatalf("expected failedWriteAttempts reset to 0 after successful demotion, got %d", got)
	}
	if !h.detector.states["node-1"].writeRetryAfter.IsZero() {
		t.Fatalf("expected writeRetryAfter cleared after successful demotion, got %v", h.detector.states["node-1"].writeRetryAfter)
	}
}

func TestWarmUpPauseResetDemotionCapAndMassFailureDeferral(t *testing.T) {
	hb := time.Date(2026, 12, 4, 11, 50, 0, 0, time.UTC)
	nodes := []*corev1.Node{
		makeReadyNode("node-1", "100", hb, hb),
		makeReadyNode("node-2", "100", hb, hb),
		makeReadyNode("node-3", "100", hb, hb),
		makeReadyNode("node-4", "100", hb, hb),
	}

	h := newTestHarness(t, func(c *Config) {
		c.ProbeInterval = 10 * time.Second
		c.FailureThreshold = 2
		c.WarmUpDuration = 20 * time.Second
		c.DemotionsPerPass = 1
		c.MassFailureThreshold = 0.55
		c.MaxMassDeferral = 30 * time.Second
	}, nodes...)

	ctx := context.Background()

	// 1. Warm-up: node-1 fails twice during [0s, 10s], deferred because < 20s warm-up.
	h.observer.set("node-1", false, nil)
	h.detector.RunOnePass(ctx) // t=0s, failures=1
	h.clk.Step(10 * time.Second)
	h.detector.RunOnePass(ctx) // t=10s, failures=2, still in warm-up (< 20s)
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatalf("unexpected patch during warm-up: %#v", a)
		}
	}

	// 2. Process pause (> 2 * 10s = 20s): advancing 25s resets consecutiveFailures
	// from 2 -> 0 before evaluating the pass, so this single post-pause failure sets
	// consecutiveFailures = 1 rather than demoting immediately.
	h.clk.Step(25 * time.Second) // t=35s (elapsed 25s > 20s), warm-up is now over
	h.detector.RunOnePass(ctx)
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatalf("unexpected patch immediately after stalled pass reset: %#v", a)
		}
	}

	// 3. Mass-failure deferral: 3 of 4 nodes failing (75% > 55%) defers demotions
	// until MaxMassDeferral (30s) elapses, then DemotionsPerPass=1 caps writes to 1.
	h.observer.set("node-2", false, nil)
	h.observer.set("node-3", false, nil)

	h.clk.Step(10 * time.Second) // t=45s: node-1=2, node-2=1, node-3=1 -> 3/4 = 75% > 55%, deferral starts at t=45s
	h.detector.RunOnePass(ctx)
	h.clk.Step(10 * time.Second) // t=55s: deferredFor=10s < 30s
	h.detector.RunOnePass(ctx)
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatalf("expected mass-failure deferral to hold demotions before maxMassDeferral: %#v", a)
		}
	}

	// At t=75s (deferredFor=30s >= MaxMassDeferral), deferral expires and
	// DemotionsPerPass=1 allows exactly 1 demotion on this pass.
	h.clk.Step(10 * time.Second) // t=65s: deferredFor=20s
	h.detector.RunOnePass(ctx)
	h.clk.Step(10 * time.Second) // t=75s: deferredFor=30s -> cap=1 demotes node-1 only
	h.detector.RunOnePass(ctx)

	patches := 0
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	if patches != 1 {
		t.Fatalf("expected exactly 1 demotion (DemotionsPerPass=1) once MaxMassDeferral expired, got %d", patches)
	}
}
