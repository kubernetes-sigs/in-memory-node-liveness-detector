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

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
)

func TestOptionsValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*options)
		wantErr bool
	}{
		{
			name:    "default push options are valid",
			mutate:  func(*options) {},
			wantErr: false,
		},
		{
			name: "invalid signal mode rejected",
			mutate: func(o *options) {
				o.signalMode = "unknown"
			},
			wantErr: true,
		},
		{
			name: "shared-secret mode requires secret file",
			mutate: func(o *options) {
				o.heartbeatAuthMode = authModeSharedSecret
				o.heartbeatSharedSecFile = ""
			},
			wantErr: true,
		},
		{
			name: "shared-secret mode with file is valid",
			mutate: func(o *options) {
				o.heartbeatAuthMode = authModeSharedSecret
				o.heartbeatSharedSecFile = "/var/run/secrets/token"
			},
			wantErr: false,
		},
		{
			name: "invalid node selector rejected",
			mutate: func(o *options) {
				o.nodeSelector = "invalid==="
			},
			wantErr: true,
		},
		{
			name: "pull mode requires explicit kubelet credentials",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletBearerTokenFile = "  "
			},
			wantErr: true,
		},
		{
			name: "pull mode rejects bearer token with insecure skip verify",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletInsecureTLS = true
				o.kubeletBearerTokenFile = "/tmp/token"
			},
			wantErr: true,
		},
		{
			name: "pull mode rejects cert without key",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletCertFile = "/tmp/client.crt"
			},
			wantErr: true,
		},
		{
			name: "pull mode rejects port 0",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletBearerTokenFile = "/tmp/token"
				o.kubeletPort = 0
			},
			wantErr: true,
		},
		{
			name: "pull mode rejects port > 65535",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletBearerTokenFile = "/tmp/token"
				o.kubeletPort = 70000
			},
			wantErr: true,
		},
		{
			name: "pull mode rejects blank healthz path",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletBearerTokenFile = "/tmp/token"
				o.kubeletHealthzPath = "  "
			},
			wantErr: true,
		},
		{
			name: "pull mode rejects healthz path with query",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletBearerTokenFile = "/tmp/token"
				o.kubeletHealthzPath = "/healthz?x=1"
			},
			wantErr: true,
		},
		{
			name: "pull mode rejects CA with insecure skip verify",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletCertFile = "/tmp/client.crt"
				o.kubeletKeyFile = "/tmp/client.key"
				o.kubeletCAFile = "/tmp/ca.crt"
				o.kubeletInsecureTLS = true
			},
			wantErr: true,
		},
		{
			name: "pull mode rejects client cert with bearer token file",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletCertFile = "/tmp/client.crt"
				o.kubeletKeyFile = "/tmp/client.key"
				o.kubeletBearerTokenFile = "/tmp/token"
			},
			wantErr: true,
		},
		{
			name: "pull mode allows empty listen addr",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletBearerTokenFile = "/tmp/token"
				o.heartbeatListenAddr = ""
			},
			wantErr: false,
		},
		{
			name: "pull mode rejects invalid listen addr",
			mutate: func(o *options) {
				o.signalMode = signalModePull
				o.kubeletBearerTokenFile = "/tmp/token"
				o.heartbeatListenAddr = ":notaport"
			},
			wantErr: true,
		},
		{
			name: "leader elect rejects sub-second recovery deadline",
			mutate: func(o *options) {
				o.leaderElect = true
				o.leaderElectRecoveryDeadline = 500 * time.Millisecond
			},
			wantErr: true,
		},
		{
			name: "negative resync period rejected",
			mutate: func(o *options) {
				o.resyncPeriod = -time.Second
			},
			wantErr: true,
		},
		{
			name: "listen addr without host:port separator rejected",
			mutate: func(o *options) {
				o.heartbeatListenAddr = "8080"
			},
			wantErr: true,
		},
		{
			name: "listen addr with non-numeric port rejected",
			mutate: func(o *options) {
				o.heartbeatListenAddr = ":abc"
			},
			wantErr: true,
		},
		{
			name: "listen addr with out-of-range port rejected",
			mutate: func(o *options) {
				o.heartbeatListenAddr = ":70000"
			},
			wantErr: true,
		},
		{
			name: "ephemeral loopback listen addr accepted",
			mutate: func(o *options) {
				o.heartbeatListenAddr = "127.0.0.1:0"
			},
			wantErr: false,
		},
		{
			name: "leader elect rejects lease duration <= renew deadline",
			mutate: func(o *options) {
				o.leaderElect = true
				o.leaderElectLeaseDuration = 10 * time.Second
				o.leaderElectRenewDeadline = 10 * time.Second
			},
			wantErr: true,
		},
		{
			name: "leader elect rejects renew deadline <= retry period",
			mutate: func(o *options) {
				o.leaderElect = true
				o.leaderElectRenewDeadline = 2 * time.Second
				o.leaderElectRetryPeriod = 2 * time.Second
			},
			wantErr: true,
		},
		{
			name: "leader elect rejects renew deadline <= retry period * JitterFactor",
			mutate: func(o *options) {
				o.leaderElect = true
				o.leaderElectRetryPeriod = 2 * time.Second
				o.leaderElectRenewDeadline = 2200 * time.Millisecond
			},
			wantErr: true,
		},
		{
			name: "leader elect accepts zero recovery deadline as unlimited",
			mutate: func(o *options) {
				o.leaderElect = true
				o.leaderElectRecoveryDeadline = 0
			},
			wantErr: false,
		},
		{
			name: "leader elect rejects negative recovery deadline",
			mutate: func(o *options) {
				o.leaderElect = true
				o.leaderElectRecoveryDeadline = -time.Second
			},
			wantErr: true,
		},
		{
			name: "leader elect rejects non-positive retry period",
			mutate: func(o *options) {
				o.leaderElect = true
				o.leaderElectRetryPeriod = 0
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := defaultOptions()
			tc.mutate(o)
			err := o.validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("validate() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestAddFlagsParsing(t *testing.T) {
	parse := func(t *testing.T, args ...string) *options {
		t.Helper()
		o := defaultOptions()
		fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
		o.addFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if err := o.validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		return o
	}

	o := parse(t,
		"--signal-mode=push",
		"--heartbeat-listen-addr=:9090",
		"--heartbeat-grace-period=45s",
		"--max-pause-resets=4",
		"--node-startup-grace=30s",
		"--graceful-shutdown-grace=3m",
		"--recovery-backoff-base=20s",
		"--recovery-backoff-max=5m",
		"--write-retry-backoff-base=10s",
		"--write-retry-backoff-max=2m",
		"--node-selector=kubernetes.io/os=linux",
		"--leader-elect=true",
	)
	if o.heartbeatListenAddr != ":9090" || o.heartbeatGracePeriod != 45*time.Second ||
		o.detectorCfg.MaxConsecutivePauseResets != 4 ||
		o.detectorCfg.GracefulShutdownGrace != 3*time.Minute ||
		o.detectorCfg.RecoveryBackoffBase != 20*time.Second ||
		o.detectorCfg.RecoveryBackoffMax != 5*time.Minute ||
		o.detectorCfg.WriteRetryBackoffBase != 10*time.Second ||
		o.detectorCfg.WriteRetryBackoffMax != 2*time.Minute {
		t.Fatalf("unexpected parsed options: %+v", o)
	}

	t.Run("pull with mTLS", func(t *testing.T) {
		o := parse(t, "--signal-mode=pull", "--kubelet-port=10443", "--kubelet-healthz-path=/healthz/ping",
			"--kubelet-certificate-authority=ca.crt", "--kubelet-client-certificate=client.crt", "--kubelet-client-key=client.key")
		if o.signalMode != signalModePull || o.kubeletPort != 10443 || o.kubeletHealthzPath != "/healthz/ping" ||
			o.kubeletCAFile != "ca.crt" || o.kubeletCertFile != "client.crt" || o.kubeletKeyFile != "client.key" || o.kubeletInsecureTLS {
			t.Fatalf("unexpected parsed options: %+v", o)
		}
	})
	t.Run("pull with bearer token file", func(t *testing.T) {
		o := parse(t, "--signal-mode=pull", "--kubelet-bearer-token-file=probe.token")
		if o.kubeletBearerTokenFile != "probe.token" {
			t.Fatalf("kubelet bearer token file = %q, want probe.token", o.kubeletBearerTokenFile)
		}
	})
	t.Run("pull with insecure skip verify", func(t *testing.T) {
		o := parse(t, "--signal-mode=pull", "--kubelet-insecure-skip-verify",
			"--kubelet-client-certificate=client.crt", "--kubelet-client-key=client.key")
		if !o.kubeletInsecureTLS {
			t.Fatal("expected kubelet TLS verification to be disabled")
		}
	})
}

func TestBuildClientsAndElectorWiring(t *testing.T) {
	o := defaultOptions()
	o.leaderElect = true
	o.leaderElectIdentity = "test-pod-1"
	baseCfg := &rest.Config{Host: "https://127.0.0.1:6443"}

	client, elector, err := buildClientsAndElector(o, baseCfg, func(context.Context) {}, func() {})
	if err != nil {
		t.Fatalf("buildClientsAndElector: %v", err)
	}
	if client == nil || elector == nil {
		t.Fatalf("expected non-nil client and elector when leaderElect=true")
	}

	o.leaderElectRecoveryDeadline = 0
	clientUnlimited, electorUnlimited, err := buildClientsAndElector(o, baseCfg, func(context.Context) {}, func() {})
	if err != nil {
		t.Fatalf("buildClientsAndElector (recoveryDeadline=0): %v", err)
	}
	if clientUnlimited == nil || electorUnlimited == nil {
		t.Fatalf("expected non-nil client and elector when recoveryDeadline=0")
	}
}

func TestManifestsDecodeCleanly(t *testing.T) {
	manifestDir := filepath.Join("..", "..", "manifests")
	files := []string{"rbac.yaml", "deployment.yaml", "daemonset.yaml"}

	decode := scheme.Codecs.UniversalDeserializer().Decode
	for _, fn := range files {
		raw, err := os.ReadFile(filepath.Join(manifestDir, fn))
		if err != nil {
			t.Fatalf("reading %s: %v", fn, err)
		}
		dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
		docs := 0
		for {
			var rawObj map[string]any
			if err := dec.Decode(&rawObj); err != nil {
				if err == io.EOF {
					break
				}
				t.Fatalf("decoding YAML in %s: %v", fn, err)
			}
			if len(rawObj) == 0 {
				continue
			}
			docs++
		}
		if docs == 0 {
			t.Fatalf("expected at least 1 manifest document in %s", fn)
		}

		// Also verify typed Kubernetes API decoding for every YAML document.
		for _, part := range bytes.Split(raw, []byte("\n---")) {
			trimmed := bytes.TrimSpace(part)
			if len(trimmed) == 0 {
				continue
			}
			obj, gvk, err := decode(trimmed, nil, nil)
			if err != nil {
				t.Fatalf("typed decode failed in %s: %v", fn, err)
			}
			if obj == nil || gvk == nil {
				t.Fatalf("typed decode returned nil object/gvk in %s", fn)
			}
		}
	}
}

func TestBuildHeartbeatAuthenticatorOIDCAndOriginScoping(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	coordBytes := func(raw []byte) string {
		padded := make([]byte, 32)
		copy(padded[32-len(raw):], raw)
		return base64.RawURLEncoding.EncodeToString(padded)
	}
	jwksPayload, err := json.Marshal(map[string]any{
		"keys": []map[string]string{{
			"kty": "EC",
			"crv": "P-256",
			"use": "sig",
			"alg": "ES256",
			"kid": "k1",
			"x":   coordBytes(privKey.X.Bytes()),
			"y":   coordBytes(privKey.Y.Bytes()),
		}},
	})
	if err != nil {
		t.Fatalf("Marshal JWKS: %v", err)
	}

	var apiDiscoveryHits, apiJWKSHits atomic.Int32
	var extDiscoveryHits, extJWKSHits atomic.Int32

	var extSrv *httptest.Server
	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer k8s-sa-token" {
			t.Errorf("apiSrv %s unexpected Authorization = %q", r.URL.Path, got)
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			apiDiscoveryHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   "https://" + r.Host,
				"jwks_uri": extSrv.URL + "/jwks",
			})
		case "/openid/v1/jwks":
			apiJWKSHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	extSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("extSrv %s leaked Authorization header = %q", r.URL.Path, got)
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			extDiscoveryHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   extSrv.URL,
				"jwks_uri": extSrv.URL + "/jwks",
			})
		case "/jwks":
			extJWKSHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer extSrv.Close()

	apiCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: apiSrv.Certificate().Raw})
	baseCfg := &rest.Config{
		Host:        apiSrv.URL,
		BearerToken: "k8s-sa-token",
		TLSClientConfig: rest.TLSClientConfig{
			CAData: apiCAPEM,
		},
	}

	extPool := x509.NewCertPool()
	extPool.AddCert(extSrv.Certificate())
	extTransport := extSrv.Client().Transport.(*http.Transport).Clone()
	extTransport.TLSClientConfig.RootCAs = extPool

	t.Run("default in-cluster uses apiserver origin and local /openid/v1/jwks", func(t *testing.T) {
		o := defaultOptions()
		auth, err := buildHeartbeatAuthenticatorWithTransport(context.Background(), o, baseCfg, extTransport)
		if err != nil {
			t.Fatalf("buildHeartbeatAuthenticatorWithTransport: %v", err)
		}
		if auth == nil {
			t.Fatalf("expected non-nil authenticator")
		}
		if apiDiscoveryHits.Load() != 1 || apiJWKSHits.Load() != 1 {
			t.Fatalf("unexpected apiSrv hits: discovery=%d jwks=%d", apiDiscoveryHits.Load(), apiJWKSHits.Load())
		}
		if extDiscoveryHits.Load() != 0 || extJWKSHits.Load() != 0 {
			t.Fatalf("unexpected extSrv hits: discovery=%d jwks=%d", extDiscoveryHits.Load(), extJWKSHits.Load())
		}
	})

	t.Run("explicit discovery URL honors external jwks_uri without SA token", func(t *testing.T) {
		o := defaultOptions()
		o.oidcDiscoveryURL = extSrv.URL + "/.well-known/openid-configuration"
		auth, err := buildHeartbeatAuthenticatorWithTransport(context.Background(), o, baseCfg, extTransport)
		if err != nil {
			t.Fatalf("buildHeartbeatAuthenticatorWithTransport: %v", err)
		}
		if auth == nil {
			t.Fatalf("expected non-nil authenticator")
		}
		if extDiscoveryHits.Load() != 1 || extJWKSHits.Load() != 1 {
			t.Fatalf("unexpected extSrv hits: discovery=%d jwks=%d", extDiscoveryHits.Load(), extJWKSHits.Load())
		}
		if apiDiscoveryHits.Load() != 1 || apiJWKSHits.Load() != 1 {
			t.Fatalf("unexpected additional apiSrv hits: discovery=%d jwks=%d", apiDiscoveryHits.Load(), apiJWKSHits.Load())
		}
	})
}

func TestBuildProberConfig(t *testing.T) {
	t.Run("inherits CAData but not the API server token", func(t *testing.T) {
		o := defaultOptions()
		o.kubeletPort = 10250
		o.kubeletHealthzPath = " /healthz "
		origCA := []byte("ca-pem-bytes")
		baseCfg := &rest.Config{
			BearerToken: "sa-token",
			TLSClientConfig: rest.TLSClientConfig{
				CAData: origCA,
			},
		}

		pCfg := buildProberConfig(o, baseCfg)
		if !bytes.Equal(pCfg.CAData, origCA) || pCfg.BearerToken != "" || pCfg.BearerTokenFile != "" || pCfg.Path != "/healthz" {
			t.Fatalf("unexpected prober config: %+v", pCfg)
		}
		origCA[0] = 'X'
		if pCfg.CAData[0] == 'X' {
			t.Fatalf("expected CAData to be cloned")
		}
	})

	t.Run("inherits CAFile but not the API server token file", func(t *testing.T) {
		o := defaultOptions()
		baseCfg := &rest.Config{
			BearerTokenFile: "/var/run/secrets/token",
			TLSClientConfig: rest.TLSClientConfig{
				CAFile: "/var/run/secrets/ca.crt",
			},
		}
		pCfg := buildProberConfig(o, baseCfg)
		if pCfg.CAFile != "/var/run/secrets/ca.crt" || pCfg.BearerTokenFile != "" || pCfg.BearerToken != "" {
			t.Fatalf("unexpected prober config: %+v", pCfg)
		}
	})

	t.Run("explicit kubeletCAFile skips baseCfg CA", func(t *testing.T) {
		o := defaultOptions()
		o.kubeletCAFile = "/etc/kubelet/ca.crt"
		baseCfg := &rest.Config{
			TLSClientConfig: rest.TLSClientConfig{
				CAFile: "/var/run/secrets/ca.crt",
				CAData: []byte("cluster-ca"),
			},
		}
		pCfg := buildProberConfig(o, baseCfg)
		if pCfg.CAFile != "/etc/kubelet/ca.crt" || len(pCfg.CAData) != 0 {
			t.Fatalf("unexpected prober CA config: %+v", pCfg)
		}
	})

	t.Run("insecure TLS inherits neither CA nor API server credentials", func(t *testing.T) {
		o := defaultOptions()
		o.kubeletInsecureTLS = true
		baseCfg := &rest.Config{
			BearerToken:     "sa-token",
			BearerTokenFile: "/var/run/secrets/token",
			TLSClientConfig: rest.TLSClientConfig{
				CAFile: "/var/run/secrets/ca.crt",
				CAData: []byte("cluster-ca"),
			},
		}
		pCfg := buildProberConfig(o, baseCfg)
		if !pCfg.InsecureTLS || pCfg.CAFile != "" || len(pCfg.CAData) != 0 || pCfg.BearerToken != "" || pCfg.BearerTokenFile != "" {
			t.Fatalf("unexpected insecure prober config: %+v", pCfg)
		}
	})

	t.Run("explicit kubeletBearerTokenFile overrides baseCfg token", func(t *testing.T) {
		o := defaultOptions()
		o.kubeletBearerTokenFile = "/etc/kubelet/token"
		baseCfg := &rest.Config{
			BearerToken:     "sa-token",
			BearerTokenFile: "/var/run/secrets/token",
		}
		pCfg := buildProberConfig(o, baseCfg)
		if pCfg.BearerTokenFile != "/etc/kubelet/token" || pCfg.BearerToken != "" {
			t.Fatalf("unexpected bearer token config: %+v", pCfg)
		}
	})

	t.Run("mTLS uses only the explicit kubelet credentials", func(t *testing.T) {
		o := defaultOptions()
		o.kubeletCertFile = "/etc/kubelet/client.crt"
		o.kubeletKeyFile = "/etc/kubelet/client.key"
		baseCfg := &rest.Config{
			BearerToken:     "sa-token",
			BearerTokenFile: "/var/run/secrets/token",
		}
		pCfg := buildProberConfig(o, baseCfg)
		if pCfg.CertFile != "/etc/kubelet/client.crt" || pCfg.KeyFile != "/etc/kubelet/client.key" ||
			pCfg.BearerToken != "" || pCfg.BearerTokenFile != "" {
			t.Fatalf("unexpected mTLS prober config: %+v", pCfg)
		}
	})
}

func TestPullModeHealthzHandler(t *testing.T) {
	h := pullModeHealthzHandler()
	tests := []struct {
		method     string
		path       string
		wantStatus int
		wantBody   string
		wantAllow  string
	}{
		{method: http.MethodGet, path: "/healthz", wantStatus: http.StatusOK, wantBody: "ok\n"},
		{method: http.MethodHead, path: "/healthz", wantStatus: http.StatusOK},
		{method: http.MethodGet, path: "/readyz", wantStatus: http.StatusOK, wantBody: "ok\n"},
		{method: http.MethodPost, path: "/healthz", wantStatus: http.StatusMethodNotAllowed, wantAllow: "GET, HEAD"},
		{method: http.MethodPost, path: "/v1/heartbeat", wantStatus: http.StatusNotFound},
	}

	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if tc.wantBody != "" && rec.Body.String() != tc.wantBody {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tc.wantBody)
			}
			if tc.wantAllow != "" && rec.Header().Get("Allow") != tc.wantAllow {
				t.Fatalf("Allow = %q, want %q", rec.Header().Get("Allow"), tc.wantAllow)
			}
		})
	}
}
