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

// Package heartbeat implements authentication for push-based node heartbeats.
package heartbeat

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/utils/clock"
)

const (
	// DefaultAudience is the projected ServiceAccount token audience expected
	// by the OIDC/JWKS heartbeat authenticator.
	DefaultAudience = "in-memory-node-liveness-detector"
	// DefaultAgentSubject is the default ServiceAccount subject allowed to post
	// node heartbeats.
	DefaultAgentSubject = "system:serviceaccount:kube-system:in-memory-node-liveness-agent"

	defaultJWKSRefreshInterval = time.Hour
	defaultJWKSMinRefreshGap   = time.Minute
	defaultClockSkewLeeway     = 30 * time.Second
	maxOIDCResponseBytes       = 1 << 20
)

// Authenticator validates an incoming heartbeat HTTP request for claimedNode.
type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request, claimedNode string) error
}

// OIDCJWKSConfig configures local OIDC/JWKS verification of pod-bound
// Kubernetes ServiceAccount JWTs without calling kube-apiserver TokenReview.
type OIDCJWKSConfig struct {
	// DiscoveryURL points to /.well-known/openid-configuration. Optional when
	// Issuer and JWKSURL are both set explicitly.
	DiscoveryURL string
	// JWKSURL points to /openid/v1/jwks. When empty, discovered from DiscoveryURL.
	JWKSURL string
	// Issuer overrides the expected JWT "iss" claim. When empty, discovered
	// from DiscoveryURL.
	Issuer string
	// Audience is the required JWT "aud" claim (defaults to DefaultAudience).
	Audience string
	// AllowedSubjects restricts the JWT "sub" claim when non-empty.
	AllowedSubjects []string
	// RefreshInterval controls periodic background/lazy JWKS refresh (defaults to 1h).
	RefreshInterval time.Duration
	// MinRefreshGap rate-limits on-demand JWKS reloads on unknown kid (defaults to 1m).
	MinRefreshGap time.Duration
	// ClockSkewLeeway tolerates small clock skew on exp/nbf checks (defaults to 30s).
	ClockSkewLeeway time.Duration
	// HTTPClient fetches OIDC discovery and JWKS documents.
	HTTPClient *http.Client
	// Clock defaults to clock.RealClock{} when nil.
	Clock clock.PassiveClock
}

// OIDCJWKSAuthenticator verifies Kubernetes pod-bound ServiceAccount JWTs
// locally using cached public keys from the cluster's OIDC JWKS endpoint,
// asserting that kubernetes.io -> node.name matches the heartbeat's nodeName.
type OIDCJWKSAuthenticator struct {
	cfg   OIDCJWKSConfig
	clock clock.PassiveClock

	mu           sync.RWMutex
	issuer       string
	jwksURL      string
	keys         map[string]crypto.PublicKey
	unnamedKeys  []crypto.PublicKey
	lastFetch    time.Time
	refreshMutex sync.Mutex
}

// NewOIDCJWKSAuthenticator validates cfg and builds an OIDCJWKSAuthenticator.
// Callers should invoke Refresh once at startup to fail fast on misconfigured
// discovery/JWKS endpoints.
func NewOIDCJWKSAuthenticator(cfg OIDCJWKSConfig) (*OIDCJWKSAuthenticator, error) {
	if cfg.HTTPClient == nil {
		return nil, fmt.Errorf("OIDC JWKS HTTPClient must not be nil")
	}
	if strings.TrimSpace(cfg.DiscoveryURL) == "" && (strings.TrimSpace(cfg.JWKSURL) == "" || strings.TrimSpace(cfg.Issuer) == "") {
		return nil, fmt.Errorf("either DiscoveryURL or both Issuer and JWKSURL must be set")
	}
	if strings.TrimSpace(cfg.Audience) == "" {
		cfg.Audience = DefaultAudience
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = defaultJWKSRefreshInterval
	}
	if cfg.MinRefreshGap < 0 {
		return nil, fmt.Errorf("minRefreshGap (%v) must not be negative", cfg.MinRefreshGap)
	}
	if cfg.MinRefreshGap == 0 {
		cfg.MinRefreshGap = defaultJWKSMinRefreshGap
	}
	if cfg.ClockSkewLeeway < 0 {
		return nil, fmt.Errorf("clockSkewLeeway (%v) must not be negative", cfg.ClockSkewLeeway)
	}
	if cfg.ClockSkewLeeway == 0 {
		cfg.ClockSkewLeeway = defaultClockSkewLeeway
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}

	return &OIDCJWKSAuthenticator{
		cfg:     cfg,
		clock:   clk,
		issuer:  strings.TrimSpace(cfg.Issuer),
		jwksURL: strings.TrimSpace(cfg.JWKSURL),
		keys:    make(map[string]crypto.PublicKey),
	}, nil
}

type openIDConfiguration struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

type jwkSet struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	// RSA fields
	N string `json:"n"`
	E string `json:"e"`
	// EC fields
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// Refresh fetches OIDC discovery metadata (when needed) and reloads public
// signing keys from the JWKS endpoint.
func (a *OIDCJWKSAuthenticator) Refresh(ctx context.Context) error {
	a.refreshMutex.Lock()
	defer a.refreshMutex.Unlock()
	return a.refreshLocked(ctx)
}

func (a *OIDCJWKSAuthenticator) refreshLocked(ctx context.Context) error {
	issuer := a.cfg.Issuer
	jwksURL := a.cfg.JWKSURL

	if strings.TrimSpace(a.cfg.DiscoveryURL) != "" && (issuer == "" || jwksURL == "") {
		var disc openIDConfiguration
		if err := a.fetchJSON(ctx, a.cfg.DiscoveryURL, &disc); err != nil {
			return fmt.Errorf("fetching OIDC discovery %s: %w", a.cfg.DiscoveryURL, err)
		}
		if issuer == "" {
			issuer = strings.TrimSpace(disc.Issuer)
		}
		if jwksURL == "" {
			jwksURL = strings.TrimSpace(disc.JWKSURI)
		}
	}

	if issuer == "" {
		return fmt.Errorf("OIDC discovery returned an empty issuer")
	}
	if jwksURL == "" {
		return fmt.Errorf("OIDC discovery returned an empty jwks_uri")
	}

	var set jwkSet
	if err := a.fetchJSON(ctx, jwksURL, &set); err != nil {
		return fmt.Errorf("fetching JWKS %s: %w", jwksURL, err)
	}

	keys := make(map[string]crypto.PublicKey, len(set.Keys))
	var unnamed []crypto.PublicKey
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := parseJWKPublicKey(k)
		if err != nil {
			continue
		}
		if k.Kid != "" {
			keys[k.Kid] = pub
		} else {
			unnamed = append(unnamed, pub)
		}
	}
	if len(keys) == 0 && len(unnamed) == 0 {
		return fmt.Errorf("JWKS %s contained no supported RSA/EC signing keys", jwksURL)
	}

	a.mu.Lock()
	a.issuer = issuer
	a.jwksURL = jwksURL
	a.keys = keys
	a.unnamedKeys = unnamed
	a.lastFetch = a.clock.Now()
	a.mu.Unlock()
	return nil
}

func (a *OIDCJWKSAuthenticator) fetchJSON(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := a.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("unexpected HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxOIDCResponseBytes)).Decode(out)
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type jwtAudience []string

func (a *jwtAudience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = jwtAudience{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*a = jwtAudience(multi)
		return nil
	}
	return fmt.Errorf("aud claim must be a string or string array")
}

type k8sTokenClaims struct {
	Issuer     string      `json:"iss"`
	Subject    string      `json:"sub"`
	Audience   jwtAudience `json:"aud"`
	Expiry     *int64      `json:"exp"`
	NotBefore  *int64      `json:"nbf"`
	Kubernetes *struct {
		Namespace string `json:"namespace"`
		Node      *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"node"`
	} `json:"kubernetes.io"`
}

// Authenticate verifies the Bearer JWT in r and asserts that its
// kubernetes.io -> node.name claim equals claimedNode.
func (a *OIDCJWKSAuthenticator) Authenticate(ctx context.Context, r *http.Request, claimedNode string) error {
	rawToken, err := extractBearerToken(r)
	if err != nil {
		return err
	}

	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return fmt.Errorf("malformed JWT: expected 3 segments")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decoding JWT header: %w", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return fmt.Errorf("parsing JWT header: %w", err)
	}
	if !isSupportedAlg(hdr.Alg) {
		return fmt.Errorf("unsupported JWT signing algorithm %q", hdr.Alg)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decoding JWT payload: %w", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decoding JWT signature: %w", err)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	issuer, err := a.verifySignatureWithRefresh(ctx, hdr.Alg, hdr.Kid, signingInput, sigBytes)
	if err != nil {
		return err
	}

	var claims k8sTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return fmt.Errorf("parsing JWT claims: %w", err)
	}

	now := a.clock.Now()
	if claims.Expiry == nil {
		return fmt.Errorf("JWT missing required exp claim")
	}
	if now.After(time.Unix(*claims.Expiry, 0).Add(a.cfg.ClockSkewLeeway)) {
		return fmt.Errorf("JWT has expired")
	}
	if claims.NotBefore != nil && now.Add(a.cfg.ClockSkewLeeway).Before(time.Unix(*claims.NotBefore, 0)) {
		return fmt.Errorf("JWT is not yet valid")
	}
	if claims.Issuer != issuer {
		return fmt.Errorf("JWT issuer %q does not match expected %q", claims.Issuer, issuer)
	}
	if !slices.Contains(claims.Audience, a.cfg.Audience) {
		return fmt.Errorf("JWT audience %v does not include %q", []string(claims.Audience), a.cfg.Audience)
	}
	if len(a.cfg.AllowedSubjects) > 0 && !slices.Contains(a.cfg.AllowedSubjects, claims.Subject) {
		return fmt.Errorf("JWT subject %q is not allowed", claims.Subject)
	}
	if claims.Kubernetes == nil || claims.Kubernetes.Node == nil || strings.TrimSpace(claims.Kubernetes.Node.Name) == "" {
		return fmt.Errorf("JWT missing kubernetes.io node.name claim")
	}
	if claims.Kubernetes.Node.Name != claimedNode {
		return fmt.Errorf("JWT node.name %q does not match heartbeat node %q", claims.Kubernetes.Node.Name, claimedNode)
	}

	return nil
}

func (a *OIDCJWKSAuthenticator) verifySignatureWithRefresh(
	ctx context.Context,
	alg, kid string,
	signingInput, sigBytes []byte,
) (string, error) {
	now := a.clock.Now()

	a.mu.RLock()
	needInitialOrPeriodic := a.lastFetch.IsZero() || now.Sub(a.lastFetch) >= a.cfg.RefreshInterval
	a.mu.RUnlock()

	if needInitialOrPeriodic {
		if err := a.tryRateLimitedRefresh(ctx, false); err != nil {
			// If we already have cached keys, continue attempting verification
			// with them so transient apiserver unavailability does not drop
			// heartbeats.
			a.mu.RLock()
			empty := len(a.keys) == 0 && len(a.unnamedKeys) == 0
			a.mu.RUnlock()
			if empty {
				return "", err
			}
		}
	}

	issuer, matched, verifyErr := a.verifyAgainstCachedKeys(alg, kid, signingInput, sigBytes)
	if verifyErr == nil {
		return issuer, nil
	}
	if matched {
		// Key with matching kid existed but signature was cryptographically invalid.
		return "", verifyErr
	}

	// Unknown kid (possible key rotation): perform a rate-limited JWKS refresh
	// and retry once.
	if err := a.tryRateLimitedRefresh(ctx, true); err != nil {
		return "", verifyErr
	}
	issuer, _, retryErr := a.verifyAgainstCachedKeys(alg, kid, signingInput, sigBytes)
	if retryErr != nil {
		return "", retryErr
	}
	return issuer, nil
}

func (a *OIDCJWKSAuthenticator) tryRateLimitedRefresh(ctx context.Context, enforceMinGap bool) error {
	a.refreshMutex.Lock()
	defer a.refreshMutex.Unlock()

	now := a.clock.Now()
	a.mu.RLock()
	last := a.lastFetch
	a.mu.RUnlock()

	if enforceMinGap && !last.IsZero() && now.Sub(last) < a.cfg.MinRefreshGap {
		return fmt.Errorf("JWKS refresh rate-limited")
	}
	if !enforceMinGap && !last.IsZero() && now.Sub(last) < a.cfg.RefreshInterval {
		return nil
	}
	return a.refreshLocked(ctx)
}

func (a *OIDCJWKSAuthenticator) verifyAgainstCachedKeys(
	alg, kid string,
	signingInput, sigBytes []byte,
) (issuer string, keyFound bool, err error) {
	a.mu.RLock()
	issuer = a.issuer
	if kid != "" {
		pub, ok := a.keys[kid]
		a.mu.RUnlock()
		if !ok {
			return issuer, false, fmt.Errorf("no JWKS key found for kid %q", kid)
		}
		if err := verifyJWSSignature(alg, pub, signingInput, sigBytes); err != nil {
			return issuer, true, err
		}
		return issuer, true, nil
	}
	candidates := make([]crypto.PublicKey, 0, len(a.keys)+len(a.unnamedKeys))
	candidates = append(candidates, a.unnamedKeys...)
	for _, pub := range a.keys {
		candidates = append(candidates, pub)
	}
	a.mu.RUnlock()

	for _, pub := range candidates {
		if verifyJWSSignature(alg, pub, signingInput, sigBytes) == nil {
			return issuer, true, nil
		}
	}
	return issuer, false, fmt.Errorf("JWT signature did not verify against any cached JWKS key")
}

func isSupportedAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "ES256", "ES384", "ES512":
		return true
	default:
		return false
	}
}

func parseJWKPublicKey(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).SetBytes(nBytes)
		e := new(big.Int).SetBytes(eBytes)
		if n.Sign() <= 0 || !e.IsInt64() || e.Int64() <= 1 {
			return nil, fmt.Errorf("invalid RSA JWK parameters")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil

	case "EC":
		var (
			curve    elliptic.Curve
			coordLen int
		)
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
			coordLen = 32
		case "P-384":
			curve = elliptic.P384()
			coordLen = 48
		case "P-521":
			curve = elliptic.P521()
			coordLen = 66
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		if len(xBytes) == 0 || len(yBytes) == 0 || len(xBytes) > coordLen || len(yBytes) > coordLen {
			return nil, fmt.Errorf("invalid EC JWK coordinate lengths (%d, %d) for %s", len(xBytes), len(yBytes), k.Crv)
		}
		uncompressed := make([]byte, 1+2*coordLen)
		uncompressed[0] = 0x04
		copy(uncompressed[1+coordLen-len(xBytes):1+coordLen], xBytes)
		copy(uncompressed[1+2*coordLen-len(yBytes):], yBytes)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, fmt.Errorf("invalid EC JWK public key for %s: %w", k.Crv, err)
		}
		return pub, nil

	default:
		return nil, fmt.Errorf("unsupported JWK key type %q", k.Kty)
	}
}

func verifyJWSSignature(alg string, pub crypto.PublicKey, signingInput, sigBytes []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("key type mismatch for %s", alg)
		}
		var hashAlg crypto.Hash
		switch alg {
		case "RS256":
			hashAlg = crypto.SHA256
		case "RS384":
			hashAlg = crypto.SHA384
		case "RS512":
			hashAlg = crypto.SHA512
		}
		h := hashAlg.New()
		h.Write(signingInput)
		if err := rsa.VerifyPKCS1v15(rsaPub, hashAlg, h.Sum(nil), sigBytes); err != nil {
			return fmt.Errorf("invalid %s signature: %w", alg, err)
		}
		return nil

	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("key type mismatch for %s", alg)
		}
		var (
			hashAlg   crypto.Hash
			wantCurve elliptic.Curve
			keySize   int
		)
		switch alg {
		case "ES256":
			hashAlg = crypto.SHA256
			wantCurve = elliptic.P256()
			keySize = 32
		case "ES384":
			hashAlg = crypto.SHA384
			wantCurve = elliptic.P384()
			keySize = 48
		case "ES512":
			hashAlg = crypto.SHA512
			wantCurve = elliptic.P521()
			keySize = 66
		}
		if ecPub.Curve != wantCurve {
			return fmt.Errorf("EC curve mismatch for %s", alg)
		}
		if len(sigBytes) != 2*keySize {
			return fmt.Errorf("invalid %s signature length %d", alg, len(sigBytes))
		}
		h := hashAlg.New()
		h.Write(signingInput)
		r := new(big.Int).SetBytes(sigBytes[:keySize])
		s := new(big.Int).SetBytes(sigBytes[keySize:])
		if !ecdsa.Verify(ecPub, h.Sum(nil), r, s) {
			return fmt.Errorf("invalid %s signature", alg)
		}
		return nil

	default:
		return fmt.Errorf("unsupported algorithm %q", alg)
	}
}

// SharedSecretAuthenticator authenticates heartbeats against a cluster-internal
// shared bearer token file. This avoids kube-apiserver TokenReview load for
// clusters without OIDC discovery, but unlike OIDCJWKSAuthenticator it does not
// bind a heartbeat to its originating node.
type SharedSecretAuthenticator struct {
	secretFile string

	mu     sync.RWMutex
	secret []byte
	mod    time.Time
}

// NewSharedSecretAuthenticator loads an initial shared bearer token from
// secretFile and reloads it when the file's modification time changes.
func NewSharedSecretAuthenticator(secretFile string) (*SharedSecretAuthenticator, error) {
	if strings.TrimSpace(secretFile) == "" {
		return nil, fmt.Errorf("shared secret file path must not be empty")
	}
	a := &SharedSecretAuthenticator{secretFile: secretFile}
	if _, err := a.currentSecret(); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *SharedSecretAuthenticator) currentSecret() ([]byte, error) {
	info, err := os.Stat(a.secretFile)
	if err != nil {
		return nil, fmt.Errorf("stat shared secret file %q: %w", a.secretFile, err)
	}
	a.mu.RLock()
	if len(a.secret) > 0 && info.ModTime().Equal(a.mod) {
		sec := a.secret
		a.mu.RUnlock()
		return sec, nil
	}
	a.mu.RUnlock()

	raw, err := os.ReadFile(a.secretFile)
	if err != nil {
		return nil, fmt.Errorf("reading shared secret file %q: %w", a.secretFile, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("shared secret file %q is empty", a.secretFile)
	}

	a.mu.Lock()
	a.secret = []byte(trimmed)
	a.mod = info.ModTime()
	sec := a.secret
	a.mu.Unlock()
	return sec, nil
}

// Authenticate verifies the Bearer token in r in constant time.
func (a *SharedSecretAuthenticator) Authenticate(_ context.Context, r *http.Request, _ string) error {
	tok, err := extractBearerToken(r)
	if err != nil {
		return err
	}
	expected, err := a.currentSecret()
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(tok), expected) != 1 {
		return errors.New("invalid shared bearer token")
	}
	return nil
}

func extractBearerToken(r *http.Request) (string, error) {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if authz == "" {
		return "", errors.New("missing Authorization header")
	}
	scheme, token, ok := strings.Cut(authz, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", errors.New("invalid Bearer Authorization header")
	}
	return strings.TrimSpace(token), nil
}
