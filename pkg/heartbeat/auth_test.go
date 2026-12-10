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

package heartbeat

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	testingclock "k8s.io/utils/clock/testing"
)

func signRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	payBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signES256JWT(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	payBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func rsaJWK(kid string, pub *rsa.PublicKey) jwkKey {
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	return jwkKey{
		Kty: "RSA",
		Use: "sig",
		Kid: kid,
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}

func ecP256JWK(t *testing.T, kid string, pub *ecdsa.PublicKey) jwkKey {
	t.Helper()
	raw, err := pub.Bytes()
	if err != nil {
		t.Fatalf("pub.Bytes: %v", err)
	}
	if len(raw) != 65 || raw[0] != 0x04 {
		t.Fatalf("unexpected P-256 uncompressed public key length %d", len(raw))
	}
	return jwkKey{
		Kty: "EC",
		Use: "sig",
		Kid: kid,
		Alg: "ES256",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		Y:   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}
}

func TestOIDCJWKSAuthenticatorVerificationAndAntiSpoofing(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecKey1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecKey2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	var (
		mu          sync.RWMutex
		currentKeys = []jwkKey{rsaJWK("rsa-1", &rsaKey.PublicKey), ecP256JWK(t, "ec-1", &ecKey1.PublicKey)}
		jwksFetches atomic.Int32
		issuer      = "https://kubernetes.default.svc.cluster.local"
	)

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(openIDConfiguration{
				Issuer:  issuer,
				JWKSURI: srv.URL + "/openid/v1/jwks",
			})
		case "/openid/v1/jwks":
			jwksFetches.Add(1)
			mu.RLock()
			keys := append([]jwkKey(nil), currentKeys...)
			mu.RUnlock()
			_ = json.NewEncoder(w).Encode(jwkSet{Keys: keys})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clk := testingclock.NewFakeClock(now)

	auth, err := NewOIDCJWKSAuthenticator(OIDCJWKSConfig{
		DiscoveryURL:    srv.URL + "/.well-known/openid-configuration",
		Audience:        DefaultAudience,
		AllowedSubjects: []string{DefaultAgentSubject},
		MinRefreshGap:   time.Minute,
		ClockSkewLeeway: 30 * time.Second,
		HTTPClient:      srv.Client(),
		Clock:           clk,
	})
	if err != nil {
		t.Fatalf("NewOIDCJWKSAuthenticator: %v", err)
	}

	ctx := context.Background()
	if err := auth.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got := jwksFetches.Load(); got != 1 {
		t.Fatalf("expected 1 initial JWKS fetch, got %d", got)
	}

	baseClaims := func(nodeName string) map[string]any {
		return map[string]any{
			"iss": issuer,
			"sub": DefaultAgentSubject,
			"aud": []string{DefaultAudience},
			"exp": now.Add(time.Hour).Unix(),
			"nbf": now.Add(-time.Minute).Unix(),
			"kubernetes.io": map[string]any{
				"namespace": "kube-system",
				"node": map[string]any{
					"name": nodeName,
					"uid":  "uid-" + nodeName,
				},
			},
		}
	}

	reqWithToken := func(tok string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/heartbeat", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}

	// Valid RS256 and ES256 tokens succeed with zero extra JWKS fetches.
	if err := auth.Authenticate(ctx, reqWithToken(signRS256JWT(t, rsaKey, "rsa-1", baseClaims("node-a"))), "node-a"); err != nil {
		t.Fatalf("RS256 valid token rejected: %v", err)
	}
	if err := auth.Authenticate(ctx, reqWithToken(signES256JWT(t, ecKey1, "ec-1", baseClaims("node-a"))), "node-a"); err != nil {
		t.Fatalf("ES256 valid token rejected: %v", err)
	}
	if got := jwksFetches.Load(); got != 1 {
		t.Fatalf("expected zero steady-state JWKS fetches, got %d", got)
	}

	// Anti-spoofing: valid token bound to node-a cannot heartbeat for node-b.
	if err := auth.Authenticate(ctx, reqWithToken(signES256JWT(t, ecKey1, "ec-1", baseClaims("node-a"))), "node-b"); err == nil {
		t.Fatalf("expected spoofed nodeName heartbeat to be rejected")
	}

	// Wrong audience rejected.
	badAud := baseClaims("node-a")
	badAud["aud"] = "wrong-aud"
	if err := auth.Authenticate(ctx, reqWithToken(signES256JWT(t, ecKey1, "ec-1", badAud)), "node-a"); err == nil {
		t.Fatalf("expected wrong aud to be rejected")
	}

	// Wrong subject rejected.
	badSub := baseClaims("node-a")
	badSub["sub"] = "system:serviceaccount:default:rogue-pod"
	if err := auth.Authenticate(ctx, reqWithToken(signES256JWT(t, ecKey1, "ec-1", badSub)), "node-a"); err == nil {
		t.Fatalf("expected wrong sub to be rejected")
	}

	// Expired token rejected.
	expired := baseClaims("node-a")
	expired["exp"] = now.Add(-2 * time.Minute).Unix()
	if err := auth.Authenticate(ctx, reqWithToken(signES256JWT(t, ecKey1, "ec-1", expired)), "node-a"); err == nil {
		t.Fatalf("expected expired token to be rejected")
	}

	// Missing kubernetes.io node claim rejected.
	noNode := baseClaims("node-a")
	delete(noNode, "kubernetes.io")
	if err := auth.Authenticate(ctx, reqWithToken(signES256JWT(t, ecKey1, "ec-1", noNode)), "node-a"); err == nil {
		t.Fatalf("expected token without kubernetes.io node claim to be rejected")
	}

	// Key rotation: unknown kid within MinRefreshGap is rate-limited (no JWKS hammer).
	mu.Lock()
	currentKeys = append(currentKeys, ecP256JWK(t, "ec-2", &ecKey2.PublicKey))
	mu.Unlock()
	rotatedTok := signES256JWT(t, ecKey2, "ec-2", baseClaims("node-a"))
	if err := auth.Authenticate(ctx, reqWithToken(rotatedTok), "node-a"); err == nil {
		t.Fatalf("expected unknown kid refresh to be rate-limited within MinRefreshGap")
	}
	if got := jwksFetches.Load(); got != 1 {
		t.Fatalf("rate-limited unknown kid must not refetch JWKS, got %d fetches", got)
	}

	// Once MinRefreshGap elapses, unknown kid triggers a JWKS refresh and succeeds.
	clk.Step(2 * time.Minute)
	if err := auth.Authenticate(ctx, reqWithToken(rotatedTok), "node-a"); err != nil {
		t.Fatalf("expected rotated key token to succeed after JWKS refresh: %v", err)
	}
	if got := jwksFetches.Load(); got != 2 {
		t.Fatalf("expected exactly 2 JWKS fetches after rotation, got %d", got)
	}
}

func TestSharedSecretAuthenticatorAndRotation(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "token")
	if err := os.WriteFile(secretPath, []byte("secret-v1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	auth, err := NewSharedSecretAuthenticator(secretPath)
	if err != nil {
		t.Fatalf("NewSharedSecretAuthenticator: %v", err)
	}

	req := func(tok string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/heartbeat", nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		return r
	}

	if err := auth.Authenticate(context.Background(), req("secret-v1"), "node-a"); err != nil {
		t.Fatalf("valid shared secret rejected: %v", err)
	}
	if err := auth.Authenticate(context.Background(), req("wrong"), "node-a"); err == nil {
		t.Fatalf("invalid shared secret accepted")
	}
	if err := auth.Authenticate(context.Background(), req(""), "node-a"); err == nil {
		t.Fatalf("missing bearer header accepted")
	}

	// Rotate secret file with a newer mtime.
	if err := os.WriteFile(secretPath, []byte("secret-v2"), 0o600); err != nil {
		t.Fatalf("WriteFile rotate: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(secretPath, future, future); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	if err := auth.Authenticate(context.Background(), req("secret-v2"), "node-a"); err != nil {
		t.Fatalf("rotated shared secret rejected: %v", err)
	}
	if err := auth.Authenticate(context.Background(), req("secret-v1"), "node-a"); err == nil {
		t.Fatalf("old shared secret still accepted after rotation")
	}
}
