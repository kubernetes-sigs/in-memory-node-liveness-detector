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

package prober

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func nodeWithIP(name, ip string) *corev1.Node {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if ip != "" {
		node.Status.Addresses = []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: ip},
		}
	}
	return node
}

func splitHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", portStr, err)
	}
	return host, port
}

func TestKubeletHealthzProberHTTPResponses(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		body        string
		wantHealthy bool
		wantErr     bool
	}{
		{
			name:        "200 ok returns healthy",
			status:      http.StatusOK,
			body:        "ok",
			wantHealthy: true,
			wantErr:     false,
		},
		{
			name:        "500 syncloop check failure returns unhealthy without error",
			status:      http.StatusInternalServerError,
			body:        "[+]ping ok\n[-]syncloop failed: reason withheld\nhealthz check failed\n",
			wantHealthy: false,
			wantErr:     false,
		},
		{
			name:        "500 SubjectAccessReview webhook failure returns inconclusive error",
			status:      http.StatusInternalServerError,
			body:        "Authorization error (user=system:serviceaccount:kube-system:detector, verb=get, resource=nodes, subresource=healthz)",
			wantHealthy: false,
			wantErr:     true,
		},
		{
			name:        "401 unauthorized returns inconclusive error",
			status:      http.StatusUnauthorized,
			body:        "Unauthorized",
			wantHealthy: false,
			wantErr:     true,
		},
		{
			name:        "403 forbidden returns inconclusive error",
			status:      http.StatusForbidden,
			body:        "Forbidden (user=detector, verb=get, resource=nodes, subresource=healthz)",
			wantHealthy: false,
			wantErr:     true,
		},
		{
			name:        "404 not found returns inconclusive error",
			status:      http.StatusNotFound,
			body:        "404 page not found",
			wantHealthy: false,
			wantErr:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/healthz" {
					t.Errorf("unexpected request path %q", r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			host, port := splitHostPort(t, srv.Listener.Addr().String())
			p, err := NewKubeletHealthzProber(KubeletHealthzConfig{
				Port:       port,
				HTTPClient: srv.Client(),
			})
			if err != nil {
				t.Fatalf("NewKubeletHealthzProber() error: %v", err)
			}

			healthy, err := p.Observe(context.Background(), nodeWithIP("node-1", host))
			if healthy != tc.wantHealthy || (err != nil) != tc.wantErr {
				t.Fatalf("Observe() = (%v, %v), want (%v, wantErr=%v)", healthy, err, tc.wantHealthy, tc.wantErr)
			}
		})
	}
}

func TestKubeletHealthzProberAuthentication(t *testing.T) {
	writeFile := func(t *testing.T, name string, data []byte) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	probe := func(t *testing.T, srv *httptest.Server, cfg KubeletHealthzConfig) {
		t.Helper()
		host, port := splitHostPort(t, srv.Listener.Addr().String())
		cfg.Port = port
		cfg.CAFile = writeFile(t, "ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
		p, err := NewKubeletHealthzProber(cfg)
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber: %v", err)
		}
		if healthy, err := p.Observe(t.Context(), nodeWithIP("node-1", host)); !healthy || err != nil {
			t.Fatalf("Observe() = (%v, %v), want (true, nil)", healthy, err)
		}
	}

	t.Run("client certificate and key", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		client := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "kubelet-prober"},
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, client, client, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(certPEM) {
			t.Fatal("failed to trust test client certificate")
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				t.Error("unexpected Authorization header with mTLS")
			}
			w.WriteHeader(http.StatusOK)
		}))
		srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
		srv.StartTLS()
		defer srv.Close()
		probe(t, srv, KubeletHealthzConfig{
			CertFile: writeFile(t, "client.crt", certPEM),
			KeyFile:  writeFile(t, "client.key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		})
	})

	for _, tc := range []struct {
		name string
		cfg  KubeletHealthzConfig
	}{
		{"inline token", KubeletHealthzConfig{BearerToken: "probe-token"}},
		{"token file", KubeletHealthzConfig{BearerTokenFile: writeFile(t, "token", []byte("probe-token\n"))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer probe-token" {
					t.Error("missing or incorrect bearer token")
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			probe(t, srv, tc.cfg)
		})
	}
}

func TestKubeletHealthzProberTransportAndTLSErrors(t *testing.T) {
	t.Run("missing NodeInternalIP returns inconclusive error", func(t *testing.T) {
		p, err := NewKubeletHealthzProber(KubeletHealthzConfig{InsecureTLS: true})
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber() error: %v", err)
		}
		healthy, err := p.Observe(context.Background(), nodeWithIP("node-no-ip", ""))
		if healthy || err == nil {
			t.Fatalf("expected (false, err) for missing NodeInternalIP, got (%v, %v)", healthy, err)
		}
	})

	t.Run("untrusted TLS serving certificate returns inconclusive error", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		host, port := splitHostPort(t, srv.Listener.Addr().String())
		p, err := NewKubeletHealthzProber(KubeletHealthzConfig{Port: port})
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber() error: %v", err)
		}
		healthy, err := p.Observe(context.Background(), nodeWithIP("node-bad-ca", host))
		if healthy || err == nil {
			t.Fatalf("expected TLS verification failure to return inconclusive (false, err), got (%v, %v)", healthy, err)
		}
	})

	t.Run("mTLS client certificate rejection returns inconclusive error", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv.TLS = &tls.Config{
			ClientAuth: tls.RequireAndVerifyClientCert,
		}
		srv.StartTLS()
		defer srv.Close()

		host, port := splitHostPort(t, srv.Listener.Addr().String())
		p, err := NewKubeletHealthzProber(KubeletHealthzConfig{
			Port:       port,
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber() error: %v", err)
		}
		healthy, err := p.Observe(context.Background(), nodeWithIP("node-mtls-reject", host))
		if healthy || err == nil {
			t.Fatalf("expected mTLS rejection to return inconclusive (false, err), got (%v, %v)", healthy, err)
		}
	})

	t.Run("connection refused returns unhealthy (false, nil)", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		host, port := splitHostPort(t, ln.Addr().String())
		_ = ln.Close()

		p, err := NewKubeletHealthzProber(KubeletHealthzConfig{
			Port:        port,
			InsecureTLS: true,
		})
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber() error: %v", err)
		}
		healthy, err := p.Observe(context.Background(), nodeWithIP("node-down", host))
		if healthy || err != nil {
			t.Fatalf("expected connection refused to return (false, nil), got (%v, %v)", healthy, err)
		}
	})

	t.Run("probe deadline exceeded returns unhealthy (false, nil)", func(t *testing.T) {
		unblock := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			<-unblock
			w.WriteHeader(http.StatusOK)
		}))
		defer func() {
			close(unblock)
			srv.Close()
		}()

		host, port := splitHostPort(t, srv.Listener.Addr().String())
		p, err := NewKubeletHealthzProber(KubeletHealthzConfig{
			Port:       port,
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber() error: %v", err)
		}

		probeCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		healthy, err := p.Observe(probeCtx, nodeWithIP("node-hung", host))
		if healthy || err != nil {
			t.Fatalf("expected probe timeout to return (false, nil), got (%v, %v)", healthy, err)
		}
	})

	t.Run("cancelled context returns inconclusive error", func(t *testing.T) {
		p, err := NewKubeletHealthzProber(KubeletHealthzConfig{InsecureTLS: true})
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber() error: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		healthy, err := p.Observe(ctx, nodeWithIP("node-1", "127.0.0.1"))
		if healthy || err == nil {
			t.Fatalf("expected cancelled context to return (false, err), got (%v, %v)", healthy, err)
		}
	})

	t.Run("nil node returns inconclusive error", func(t *testing.T) {
		p, err := NewKubeletHealthzProber(KubeletHealthzConfig{InsecureTLS: true})
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber() error: %v", err)
		}
		healthy, err := p.Observe(context.Background(), nil)
		if healthy || err == nil {
			t.Fatalf("expected nil node to return (false, err), got (%v, %v)", healthy, err)
		}
	})

	t.Run("302 redirect is not followed and returns inconclusive error", func(t *testing.T) {
		var targetHits atomic.Int32
		targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer targetSrv.Close()

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetSrv.URL+"/healthz", http.StatusFound)
		}))
		defer srv.Close()

		client := srv.Client()
		host, port := splitHostPort(t, srv.Listener.Addr().String())
		p, err := NewKubeletHealthzProber(KubeletHealthzConfig{
			Port:       port,
			HTTPClient: client,
		})
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber() error: %v", err)
		}
		healthy, err := p.Observe(context.Background(), nodeWithIP("node-redirect", host))
		if healthy || err == nil {
			t.Fatalf("expected redirect response to return (false, err), got (%v, %v)", healthy, err)
		}
		if targetHits.Load() != 0 {
			t.Fatalf("expected redirect target not to be requested, got %d hits", targetHits.Load())
		}
		if client.CheckRedirect != nil {
			t.Fatalf("expected caller HTTPClient.CheckRedirect not to be mutated")
		}
	})

	t.Run("valid CAData verifies kubelet serving certificate", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		defer srv.Close()

		caPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: srv.Certificate().Raw,
		})
		host, port := splitHostPort(t, srv.Listener.Addr().String())
		p, err := NewKubeletHealthzProber(KubeletHealthzConfig{
			Port:   port,
			CAData: caPEM,
		})
		if err != nil {
			t.Fatalf("NewKubeletHealthzProber() error: %v", err)
		}
		healthy, err := p.Observe(context.Background(), nodeWithIP("node-cadata", host))
		if !healthy || err != nil {
			t.Fatalf("Observe() = (%v, %v), want (true, nil)", healthy, err)
		}
	})

	t.Run("TLS alert error is classified as inconclusive", func(t *testing.T) {
		if isNodeUnreachableError(tls.AlertError(42)) {
			t.Fatalf("expected tls.AlertError to be inconclusive (false)")
		}
	})
}

func TestNewKubeletHealthzProberValidation(t *testing.T) {
	p, err := NewKubeletHealthzProber(KubeletHealthzConfig{
		Path:        " healthz/ping ",
		InsecureTLS: true,
	})
	if err != nil {
		t.Fatalf("NewKubeletHealthzProber() unexpected error: %v", err)
	}
	if p.port != DefaultKubeletPort || p.path != "/healthz/ping" {
		t.Fatalf("unexpected defaults/normalization: port=%d path=%q", p.port, p.path)
	}

	tests := []struct {
		name string
		cfg  KubeletHealthzConfig
	}{
		{
			name: "negative port",
			cfg:  KubeletHealthzConfig{Port: -1, InsecureTLS: true},
		},
		{
			name: "port above 65535",
			cfg:  KubeletHealthzConfig{Port: 70000, InsecureTLS: true},
		},
		{
			name: "path with query string",
			cfg:  KubeletHealthzConfig{Path: "/healthz?verbose=1", InsecureTLS: true},
		},
		{
			name: "path with fragment",
			cfg:  KubeletHealthzConfig{Path: "/healthz#frag", InsecureTLS: true},
		},
		{
			name: "path with whitespace",
			cfg:  KubeletHealthzConfig{Path: "/health z", InsecureTLS: true},
		},
		{
			name: "cert without key",
			cfg:  KubeletHealthzConfig{CertFile: "/tmp/client.crt"},
		},
		{
			name: "key without cert",
			cfg:  KubeletHealthzConfig{KeyFile: "/tmp/client.key"},
		},
		{
			name: "client cert with inline bearer token",
			cfg:  KubeletHealthzConfig{CertFile: "client.crt", KeyFile: "client.key", BearerToken: "token"},
		},
		{
			name: "client cert with bearer token file",
			cfg:  KubeletHealthzConfig{CertFile: "client.crt", KeyFile: "client.key", BearerTokenFile: "token"},
		},
		{
			name: "inline bearer token with InsecureTLS",
			cfg:  KubeletHealthzConfig{BearerToken: "token", InsecureTLS: true},
		},
		{
			name: "bearer token file with InsecureTLS",
			cfg:  KubeletHealthzConfig{BearerTokenFile: "token", InsecureTLS: true},
		},
		{
			name: "CAFile with InsecureTLS",
			cfg:  KubeletHealthzConfig{CAFile: "/tmp/ca.crt", InsecureTLS: true},
		},
		{
			name: "CAData with InsecureTLS",
			cfg:  KubeletHealthzConfig{CAData: []byte("cert"), InsecureTLS: true},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Missing files must not mask a missing validation check.
			tc.cfg.HTTPClient = http.DefaultClient
			if _, err := NewKubeletHealthzProber(tc.cfg); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
