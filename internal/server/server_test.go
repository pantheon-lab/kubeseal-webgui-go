package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pantheon-lab/kubeseal-webgui-go/internal/auth"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/cluster"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/config"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/crypto"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/k8s"
)

func newTestServer(t *testing.T, mutate func(*config.Config)) (*Server, *rsa.PrivateKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-sealed-secrets"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		ListenAddr:            ":8080",
		BasePath:              "/",
		CertPath:              certPath,
		MaxBodyBytes:          10 * 1024 * 1024,
		MaxFileSizeBytes:      1 * 1024 * 1024,
		DefaultScope:          crypto.ScopeStrict,
		EnableNamespaceList:   true,
		EnableSealedSecretImp: true,
		DisplayName:           "prod-cluster",
		Version:               "1.0.0-test",
	}
	if mutate != nil {
		mutate(cfg)
	}

	mockK8s := &k8s.MockResolver{NamespaceCount: 5}
	store, err := cluster.NewStore(context.Background(), cfg, mockK8s, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, store, mockK8s, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	return srv, priv
}

func TestEndToEndAPIAndUI(t *testing.T) {
	srv, priv := newTestServer(t, nil)

	// 1. UI HTML & security headers
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "kubeseal-webgui") {
		t.Fatalf("GET / missing expected HTML")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatalf("missing X-Request-ID header")
	}

	// 2. Healthz & Readyz
	for _, p := range []string{"/healthz", "/readyz", "/config", "/config.json", "/clusters", "/namespaces", "/sealed-secrets/default"} {
		r := httptest.NewRecorder()
		srv.ServeHTTP(r, httptest.NewRequest(http.MethodGet, p, nil))
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d body=%s", p, r.Code, r.Body.String())
		}
	}

	// 3. POST /secrets (text value + binary file)
	valB64 := base64.StdEncoding.EncodeToString([]byte("my-plaintext-secret"))
	binBytes := []byte{0x00, 0xff, 0x10, 0x20, 0xfe}
	fileB64 := base64.StdEncoding.EncodeToString(binBytes)

	reqBody, _ := json.Marshal(SealRequest{
		Name:      "app-secret",
		Namespace: "production",
		Scope:     "strict",
		Secrets: []SecretEntry{
			{Key: "API_TOKEN", Value: &valB64},
			{Key: "cert.bin", File: &fileB64},
		},
	})
	postRec := httptest.NewRecorder()
	postReq := httptest.NewRequest(http.MethodPost, "/secrets", bytes.NewReader(reqBody))
	postReq.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /secrets status = %d body=%s", postRec.Code, postRec.Body.String())
	}

	var pairs []KeyValuePair
	if err := json.Unmarshal(postRec.Body.Bytes(), &pairs); err != nil {
		t.Fatalf("decode sealed pairs: %v", err)
	}
	if len(pairs) != 2 {
		t.Fatalf("expected 2 pairs, got %d", len(pairs))
	}

	plain1, err := crypto.HybridDecrypt(priv, pairs[0].Value, []byte("production/app-secret"))
	if err != nil || string(plain1) != "my-plaintext-secret" {
		t.Fatalf("decrypt API_TOKEN failed: %q err=%v", string(plain1), err)
	}
	plain2, err := crypto.HybridDecrypt(priv, pairs[1].Value, []byte("production/app-secret"))
	if err != nil || !bytes.Equal(plain2, binBytes) {
		t.Fatalf("decrypt cert.bin failed: %x err=%v", plain2, err)
	}
}

func TestValidationAndHardening(t *testing.T) {
	srv, _ := newTestServer(t, func(c *config.Config) {
		c.EnableNamespaceList = false
		c.EnableSealedSecretImp = false
	})

	// Disabled feature endpoints return 403
	for _, p := range []string{"/namespaces", "/sealed-secrets/default"} {
		r := httptest.NewRecorder()
		srv.ServeHTTP(r, httptest.NewRequest(http.MethodGet, p, nil))
		if r.Code != http.StatusForbidden {
			t.Fatalf("GET %s expected 403 when disabled, got %d", p, r.Code)
		}
	}

	// Reject invalid UTF-8 in `value` (must use `file` for binary)
	badUTF8 := base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe, 0xfd})
	badReq, _ := json.Marshal(SealRequest{
		Name:      "app-secret",
		Namespace: "prod",
		Scope:     "strict",
		Secrets:   []SecretEntry{{Key: "BAD", Value: &badUTF8}},
	})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/secrets", bytes.NewReader(badReq)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-UTF8 value, got %d", rec.Code)
	}

	// Reject duplicate keys
	okB64 := base64.StdEncoding.EncodeToString([]byte("abc"))
	dupReq, _ := json.Marshal(SealRequest{
		Name:      "app-secret",
		Namespace: "prod",
		Scope:     "strict",
		Secrets: []SecretEntry{
			{Key: "DUP", Value: &okB64},
			{Key: "DUP", Value: &okB64},
		},
	})
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/secrets", bytes.NewReader(dupReq)))
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate keys, got %d", rec2.Code)
	}
}

func TestBasePathAndBasicAuth(t *testing.T) {
	srv, _ := newTestServer(t, func(c *config.Config) {
		c.BasePath = "/kubeseal"
		c.BasicAuthUser = "ops"
		c.BasicAuthPassword = "correct-horse-battery-staple"
	})

	// Root and basePath health probes bypass basic auth
	for _, p := range []string{"/healthz", "/readyz", "/kubeseal/healthz", "/kubeseal/readyz"} {
		rHealth := httptest.NewRecorder()
		srv.ServeHTTP(rHealth, httptest.NewRequest(http.MethodGet, p, nil))
		if rHealth.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rHealth.Code)
		}
	}

	// Paths that merely end in /healthz or /readyz MUST NOT bypass basic auth
	for _, p := range []string{"/kubeseal/", "/kubeseal/sealed-secrets/healthz", "/kubeseal/sealed-secrets/readyz"} {
		rUnauth := httptest.NewRecorder()
		srv.ServeHTTP(rUnauth, httptest.NewRequest(http.MethodGet, p, nil))
		if rUnauth.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without auth expected 401, got %d", p, rUnauth.Code)
		}
	}

	// Wrong password length still returns 401
	badAuthReq := httptest.NewRequest(http.MethodGet, "/kubeseal/config.json", nil)
	badAuthReq.SetBasicAuth("ops", "short")
	rBadAuth := httptest.NewRecorder()
	srv.ServeHTTP(rBadAuth, badAuthReq)
	if rBadAuth.Code != http.StatusUnauthorized {
		t.Fatalf("GET /kubeseal/config.json with wrong password expected 401, got %d", rBadAuth.Code)
	}

	// Authenticated request succeeds
	req := httptest.NewRequest(http.MethodGet, "/kubeseal/config.json", nil)
	req.SetBasicAuth("ops", "correct-horse-battery-staple")
	rAuth := httptest.NewRecorder()
	srv.ServeHTTP(rAuth, req)
	if rAuth.Code != http.StatusOK {
		t.Fatalf("GET /kubeseal/config.json with auth expected 200, got %d", rAuth.Code)
	}
}

func TestPBKDF2BasicAuth(t *testing.T) {
	hash, err := auth.HashPassword("my-pbkdf2-password", auth.MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := newTestServer(t, func(c *config.Config) {
		c.BasicAuthUser = "admin"
		c.BasicAuthPasswordHash = hash
	})

	req := httptest.NewRequest(http.MethodGet, "/config.json", nil)
	req.SetBasicAuth("admin", "my-pbkdf2-password")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid PBKDF2 Basic Auth, got %d", rec.Code)
	}

	bad := httptest.NewRequest(http.MethodGet, "/config.json", nil)
	bad.SetBasicAuth("admin", "wrong-password")
	recBad := httptest.NewRecorder()
	srv.ServeHTTP(recBad, bad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong PBKDF2 Basic Auth, got %d", recBad.Code)
	}
}
