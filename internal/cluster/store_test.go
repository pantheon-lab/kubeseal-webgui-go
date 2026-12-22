package cluster

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pantheon-lab/kubeseal-webgui-go/internal/config"
)

func makeCertPEM(t *testing.T, cn string) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestStoreAutoFetchAndRefresh(t *testing.T) {
	cert1 := makeCertPEM(t, "cert-v1")
	cert2 := makeCertPEM(t, "cert-v2")
	var version atomic.Int32
	version.Store(1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if version.Load() == 1 {
			_, _ = w.Write(cert1)
		} else {
			_, _ = w.Write(cert2)
		}
	}))
	defer ts.Close()

	cfg := &config.Config{
		AutoFetch:     true,
		ControllerURL: ts.URL,
	}

	store, err := NewStore(context.Background(), cfg, nil, slog.Default())
	if err != nil {
		t.Fatalf("NewStore autofetch: %v", err)
	}
	if !store.Ready() || store.Count() != 1 || store.IsMultiCluster() {
		t.Fatalf("unexpected store state: ready=%v count=%d multi=%v", store.Ready(), store.Count(), store.IsMultiCluster())
	}
	c1, err := store.Get("")
	if err != nil {
		t.Fatal(err)
	}
	fp1 := c1.Cert.Fingerprint

	version.Store(2)
	if err := store.RefreshInClusterCert(context.Background()); err != nil {
		t.Fatalf("RefreshInClusterCert: %v", err)
	}
	c2, _ := store.Get("")
	if c2.Cert.Fingerprint == fp1 {
		t.Fatalf("expected fingerprint to change after cert rotation")
	}
}

func TestStoreMultiClusterFile(t *testing.T) {
	dir := t.TempDir()
	accPath := filepath.Join(dir, "acc.pem")
	prodPath := filepath.Join(dir, "prod.pem")
	if err := os.WriteFile(accPath, makeCertPEM(t, "acc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prodPath, makeCertPEM(t, "prod"), 0o600); err != nil {
		t.Fatal(err)
	}

	entries := []ClusterEntry{
		{Name: "acc", Cert: accPath, InCluster: true},
		{Name: "prod", Cert: prodPath, InCluster: false},
	}
	raw, _ := json.Marshal(entries)
	clustersFile := filepath.Join(dir, "clusters.json")
	if err := os.WriteFile(clustersFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{ClustersFile: clustersFile}
	store, err := NewStore(context.Background(), cfg, nil, slog.Default())
	if err != nil {
		t.Fatalf("NewStore multi: %v", err)
	}
	if !store.IsMultiCluster() || store.Count() != 2 {
		t.Fatalf("expected 2 clusters in multi-cluster mode")
	}
	def, err := store.Get("")
	if err != nil || def.Name != "acc" {
		t.Fatalf("expected default cluster 'acc', got %+v err=%v", def, err)
	}
	prod, err := store.Get("prod")
	if err != nil || prod.InCluster {
		t.Fatalf("expected prod cluster with inCluster=false, got %+v err=%v", prod, err)
	}
	if _, err := store.Get("unknown"); err == nil {
		t.Fatalf("expected error for unknown cluster")
	}
}
