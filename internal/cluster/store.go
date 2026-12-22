package cluster

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/pantheon-lab/kubeseal-webgui-go/internal/config"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/crypto"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/k8s"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/validation"
)

const (
	DefaultClusterName = "default"
	maxCertResponseLen = 1 * 1024 * 1024 // 1 MiB
)

// ClusterEntry represents one item in KUBESEAL_CLUSTERS_FILE.
type ClusterEntry struct {
	Name      string `json:"name"`
	Cert      string `json:"cert"`
	InCluster bool   `json:"inCluster"`
}

// Cluster holds a configured cluster and its parsed sealing certificate.
type Cluster struct {
	Name      string
	CertPath  string
	InCluster bool
	Cert      *crypto.CertInfo
}

// PublicInfo is the safe public summary returned by GET /clusters.
type PublicInfo struct {
	Name        string `json:"name"`
	InCluster   bool   `json:"inCluster"`
	Fingerprint string `json:"fingerprint,omitempty"`
	NotAfter    string `json:"notAfter,omitempty"`
}

// Store manages one or more clusters and their sealing certificates safely across goroutines.
type Store struct {
	cfg        *config.Config
	k8sClient  k8s.Resolver
	httpClient *http.Client
	logger     *slog.Logger

	mu           sync.RWMutex
	order        []string
	byName       map[string]*Cluster
	inClusterKey string
	multiCluster bool
}

// NewStore builds and validates the cluster store, loading static certs or auto-fetching the in-cluster cert.
func NewStore(ctx context.Context, cfg *config.Config, k8sClient k8s.Resolver, logger *slog.Logger) (*Store, error) {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Store{
		cfg:       cfg,
		k8sClient: k8sClient,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
		logger: logger,
		byName: make(map[string]*Cluster),
	}

	entries, multi, err := loadEntries(cfg)
	if err != nil {
		return nil, err
	}
	s.multiCluster = multi

	for _, entry := range entries {
		c := &Cluster{
			Name:      entry.Name,
			CertPath:  entry.Cert,
			InCluster: entry.InCluster,
		}
		if entry.InCluster {
			s.inClusterKey = entry.Name
		}

		certInfo, err := s.resolveCert(ctx, c)
		if err != nil {
			return nil, fmt.Errorf("cluster %q: %w", entry.Name, err)
		}
		c.Cert = certInfo

		s.order = append(s.order, c.Name)
		s.byName[c.Name] = c

		logger.Info("loaded sealing certificate",
			"cluster", c.Name,
			"in_cluster", c.InCluster,
			"key_bits", c.Cert.KeyBits,
			"fingerprint", c.Cert.Fingerprint,
			"not_after", formatTime(c.Cert.NotAfter),
		)
	}

	return s, nil
}

// IsMultiCluster reports whether more than one cluster (or an explicit clusters file) is configured.
func (s *Store) IsMultiCluster() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.multiCluster
}

// Count returns the number of loaded clusters.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.order)
}

// Ready reports whether all configured clusters have a valid RSA public key loaded.
func (s *Store) Ready() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.order) == 0 {
		return false
	}
	for _, name := range s.order {
		c := s.byName[name]
		if c == nil || c.Cert == nil || c.Cert.PublicKey == nil {
			return false
		}
	}
	return true
}

// List returns public metadata for all configured clusters in configured order (first is default).
func (s *Store) List() []PublicInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PublicInfo, 0, len(s.order))
	for _, name := range s.order {
		c := s.byName[name]
		info := PublicInfo{
			Name:      c.Name,
			InCluster: c.InCluster,
		}
		if c.Cert != nil {
			info.Fingerprint = c.Cert.Fingerprint
			info.NotAfter = formatTime(c.Cert.NotAfter)
		}
		out = append(out, info)
	}
	return out
}

// Get returns a snapshot of the requested cluster (or the default first cluster when name is empty).
func (s *Store) Get(name string) (*Cluster, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.order) == 0 {
		return nil, errors.New("no clusters configured")
	}
	if name == "" {
		c := s.byName[s.order[0]]
		cp := *c
		return &cp, nil
	}
	c, ok := s.byName[name]
	if !ok {
		return nil, fmt.Errorf("unknown cluster %s", validation.SanitizeLogValue(name))
	}
	cp := *c
	return &cp, nil
}

// RefreshInClusterCert re-fetches the in-cluster controller's public certificate and updates it atomically.
func (s *Store) RefreshInClusterCert(ctx context.Context) error {
	if s.cfg.MockEnabled || !s.cfg.AutoFetch || s.inClusterKey == "" {
		return nil
	}
	pemBytes, source, err := s.fetchControllerCert(ctx)
	if err != nil {
		return err
	}
	info, err := crypto.ParsePublicCertPEM(pemBytes)
	if err != nil {
		return fmt.Errorf("parse fetched certificate from %s: %w", source, err)
	}
	if err := s.verifyPinnedFingerprint(info); err != nil {
		return fmt.Errorf("fetched certificate from %s rejected: %w", source, err)
	}

	s.mu.Lock()
	c := s.byName[s.inClusterKey]
	prevFP := ""
	if c != nil && c.Cert != nil {
		prevFP = c.Cert.Fingerprint
	}
	if c != nil {
		c.Cert = info
	}
	s.mu.Unlock()

	if prevFP != "" && prevFP != info.Fingerprint {
		s.logger.Info("sealing certificate rotated",
			"cluster", s.inClusterKey,
			"source", source,
			"old_fingerprint", prevFP,
			"new_fingerprint", info.Fingerprint,
			"not_after", formatTime(info.NotAfter),
		)
	} else {
		s.logger.Debug("refreshed sealing certificate (unchanged)",
			"cluster", s.inClusterKey,
			"source", source,
			"fingerprint", info.Fingerprint,
		)
	}
	return nil
}

// StartRefreshLoop periodically refreshes the in-cluster certificate until ctx is canceled.
func (s *Store) StartRefreshLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 || s.cfg.MockEnabled || !s.cfg.AutoFetch || s.inClusterKey == "" {
		return
	}
	s.logger.Info("starting periodic certificate refresh", "interval", interval.String(), "cluster", s.inClusterKey)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				if err := s.RefreshInClusterCert(reqCtx); err != nil {
					s.logger.Warn("periodic certificate refresh failed; keeping existing certificate", "error", err)
				}
				cancel()
			}
		}
	}()
}

func (s *Store) resolveCert(ctx context.Context, c *Cluster) (*crypto.CertInfo, error) {
	if s.cfg.MockEnabled {
		if c.CertPath != "" {
			if pemBytes, err := os.ReadFile(c.CertPath); err == nil {
				return crypto.ParsePublicCertPEM(pemBytes)
			}
		}
		return generateEphemeralMockCert(c.Name)
	}

	if c.InCluster && s.cfg.AutoFetch {
		pemBytes, source, err := s.fetchControllerCertWithRetry(ctx)
		if err != nil {
			return nil, fmt.Errorf("auto-fetch controller certificate: %w", err)
		}
		info, err := crypto.ParsePublicCertPEM(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("parse auto-fetched certificate from %s: %w", source, err)
		}
		if err := s.verifyPinnedFingerprint(info); err != nil {
			return nil, fmt.Errorf("auto-fetched certificate from %s rejected: %w", source, err)
		}
		s.logger.Info("auto-fetched sealing certificate", "cluster", c.Name, "source", source)
		return info, nil
	}

	if c.CertPath == "" {
		return nil, errors.New("certificate path is empty and auto-fetch is disabled")
	}
	pemBytes, err := os.ReadFile(c.CertPath)
	if err != nil {
		return nil, fmt.Errorf("read certificate file %q: %w", c.CertPath, err)
	}
	info, err := crypto.ParsePublicCertPEM(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate file %q: %w", c.CertPath, err)
	}
	if c.InCluster {
		if err := s.verifyPinnedFingerprint(info); err != nil {
			return nil, fmt.Errorf("certificate file %q rejected: %w", c.CertPath, err)
		}
	}
	return info, nil
}

func (s *Store) verifyPinnedFingerprint(info *crypto.CertInfo) error {
	if s.cfg.CertFingerprint == "" || info == nil {
		return nil
	}
	if info.Fingerprint != s.cfg.CertFingerprint {
		return fmt.Errorf("SHA-256 fingerprint mismatch: got %s, expected pinned %s", info.Fingerprint, s.cfg.CertFingerprint)
	}
	return nil
}

func (s *Store) fetchControllerCertWithRetry(ctx context.Context) ([]byte, string, error) {
	backoffs := []time.Duration{0, 1 * time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second}
	var lastErr error
	for attempt, wait := range backoffs {
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, "", ctx.Err()
			case <-timer.C:
			}
		}
		pemBytes, source, err := s.fetchControllerCert(ctx)
		if err == nil {
			return pemBytes, source, nil
		}
		lastErr = err
		s.logger.Warn("certificate auto-fetch attempt failed",
			"attempt", attempt+1,
			"max_attempts", len(backoffs),
			"error", err,
		)
	}
	return nil, "", lastErr
}

func (s *Store) fetchControllerCert(ctx context.Context) ([]byte, string, error) {
	method := s.cfg.AutoFetchMethod
	if method == "" {
		method = config.DefaultAutoFetchMethod
	}

	// Explicit KUBESEAL_CONTROLLER_URL always uses direct HTTP(S) to that URL.
	if s.cfg.ControllerURL != "" {
		pemBytes, err := s.httpGetCert(ctx, s.cfg.ControllerURL)
		if err != nil {
			return nil, "", err
		}
		return pemBytes, s.cfg.ControllerURL, nil
	}

	// k8s-proxy mode: fetch exclusively via TLS-authenticated Kubernetes API server proxy.
	if method == "k8s-proxy" {
		if s.k8sClient == nil {
			return nil, "", errors.New("k8s-proxy auto-fetch requested, but in-cluster Kubernetes client is unavailable")
		}
		proxyBytes, proxyErr := s.k8sClient.FetchControllerCertViaProxy(
			ctx,
			s.cfg.ControllerNamespace,
			s.cfg.ControllerName,
			s.cfg.ControllerPort,
		)
		if proxyErr != nil {
			return nil, "", fmt.Errorf("k8s API proxy fetch failed: %w", proxyErr)
		}
		return proxyBytes, "k8s-api-proxy", nil
	}

	// 1. Direct cluster-internal Service HTTP.
	hostPort := net.JoinHostPort(
		fmt.Sprintf("%s.%s.svc", s.cfg.ControllerName, s.cfg.ControllerNamespace),
		s.cfg.ControllerPort,
	)
	directURL := "http://" + hostPort + "/v1/cert.pem"

	pemBytes, directErr := s.httpGetCert(ctx, directURL)
	if directErr == nil {
		return pemBytes, directURL, nil
	}

	if method == "direct" {
		return nil, "", directErr
	}

	// 2. Auto mode fallback: Kubernetes API Server service proxy (same path `kubeseal --fetch-cert` uses).
	if s.k8sClient != nil {
		proxyBytes, proxyErr := s.k8sClient.FetchControllerCertViaProxy(
			ctx,
			s.cfg.ControllerNamespace,
			s.cfg.ControllerName,
			s.cfg.ControllerPort,
		)
		if proxyErr == nil {
			return proxyBytes, "k8s-api-proxy", nil
		}
		return nil, "", fmt.Errorf("direct HTTP (%s) failed: %v; k8s API proxy fallback failed: %w", directURL, directErr, proxyErr)
	}

	return nil, "", directErr
}

func (s *Store) httpGetCert(ctx context.Context, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build cert request: %w", err)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", targetURL, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCertResponseLen+1))
	if err != nil {
		return nil, fmt.Errorf("read cert response from %s: %w", targetURL, err)
	}
	if int64(len(body)) > maxCertResponseLen {
		return nil, fmt.Errorf("cert response from %s exceeded %d bytes", targetURL, maxCertResponseLen)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned HTTP %d", targetURL, resp.StatusCode)
	}
	return body, nil
}

func loadEntries(cfg *config.Config) ([]ClusterEntry, bool, error) {
	if cfg.ClustersFile == "" {
		return []ClusterEntry{
			{
				Name:      DefaultClusterName,
				Cert:      cfg.CertPath,
				InCluster: true,
			},
		}, false, nil
	}

	raw, err := os.ReadFile(cfg.ClustersFile)
	if err != nil {
		return nil, false, fmt.Errorf("read clusters file %q: %w", cfg.ClustersFile, err)
	}
	var entries []ClusterEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, false, fmt.Errorf("parse clusters file %q: %w", cfg.ClustersFile, err)
	}
	if len(entries) == 0 {
		return nil, false, errors.New("clusters file must contain at least one cluster entry")
	}

	seen := make(map[string]struct{}, len(entries))
	inClusterCount := 0
	for i := range entries {
		e := &entries[i]
		if err := validation.ValidateClusterName(e.Name); err != nil {
			return nil, false, fmt.Errorf("clusters file entry %d: %w", i+1, err)
		}
		if _, dup := seen[e.Name]; dup {
			return nil, false, fmt.Errorf("duplicate cluster name %q in clusters file", e.Name)
		}
		seen[e.Name] = struct{}{}

		if e.InCluster {
			inClusterCount++
			if e.Cert == "" {
				e.Cert = cfg.CertPath
			}
		} else if e.Cert == "" && !cfg.MockEnabled {
			return nil, false, fmt.Errorf("cluster %q requires a 'cert' file path", e.Name)
		}
	}
	if inClusterCount > 1 {
		return nil, false, errors.New("at most one cluster in clusters file may set 'inCluster': true")
	}
	return entries, true, nil
}

func generateEphemeralMockCert(clusterName string) (*crypto.CertInfo, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate mock RSA key: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "kubeseal-webgui-mock-" + clusterName},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create mock certificate: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return crypto.ParsePublicCertPEM(pemBytes)
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
