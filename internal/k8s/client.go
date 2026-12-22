package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pantheon-lab/kubeseal-webgui-go/internal/validation"
)

const (
	defaultTokenPath    = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultCAFilePath   = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	tokenCacheTTL       = time.Minute
	maxAPIResponseBytes = 16 * 1024 * 1024 // 16 MiB
	maxCertBytes        = 1 * 1024 * 1024  // 1 MiB
)

// ExistingSealedSecret represents a SealedSecret name and its encryptedData keys.
type ExistingSealedSecret struct {
	Name string   `json:"name"`
	Keys []string `json:"keys"`
}

// Resolver queries Kubernetes cluster resources and optionally fetches controller certificates.
type Resolver interface {
	ListNamespaces(ctx context.Context) ([]string, error)
	ListSealedSecrets(ctx context.Context, namespace string) ([]ExistingSealedSecret, error)
	FetchControllerCertViaProxy(ctx context.Context, namespace, serviceName, servicePort string) ([]byte, error)
}

// InClusterClient is a minimal, zero-dependency Kubernetes REST client using in-cluster
// ServiceAccount credentials with automatic projected-token rotation.
type InClusterClient struct {
	baseURL    string
	tokenPath  string
	httpClient *http.Client

	mu          sync.Mutex
	cachedToken string
	tokenReadAt time.Time
}

// NewInClusterClient constructs an in-cluster Kubernetes API client from the pod environment.
func NewInClusterClient() (*InClusterClient, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("not running inside a Kubernetes cluster (KUBERNETES_SERVICE_HOST/PORT unset)")
	}
	return NewClientFromFiles(
		"https://"+net.JoinHostPort(host, port),
		defaultCAFilePath,
		defaultTokenPath,
	)
}

// NewClientFromFiles creates a Kubernetes REST client from explicit URL, CA file, and bearer token file.
func NewClientFromFiles(baseURL, caFile, tokenPath string) (*InClusterClient, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read Kubernetes CA certificate %q: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse Kubernetes CA certificate %q: no valid PEM certs", caFile)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
		MaxIdleConns:        10,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &InClusterClient{
		baseURL:   strings.TrimRight(baseURL, "/"),
		tokenPath: tokenPath,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   15 * time.Second,
		},
	}, nil
}

// NewClientWithHTTP creates a Kubernetes REST client using a custom http.Client (for testing).
func NewClientWithHTTP(baseURL, tokenPath string, httpClient *http.Client) *InClusterClient {
	return &InClusterClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		tokenPath:  tokenPath,
		httpClient: httpClient,
	}
}

func (c *InClusterClient) bearerToken() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cachedToken != "" && time.Since(c.tokenReadAt) < tokenCacheTTL {
		return c.cachedToken, nil
	}
	raw, err := os.ReadFile(c.tokenPath)
	if err != nil {
		return "", fmt.Errorf("read service account token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", errors.New("service account token file is empty")
	}
	c.cachedToken = token
	c.tokenReadAt = time.Now()
	return token, nil
}

func (c *InClusterClient) doGET(ctx context.Context, path, accept string, limit int64) ([]byte, error) {
	token, err := c.bearerToken()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kubernetes API GET %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read Kubernetes API response for %s: %w", path, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("kubernetes API response for %s exceeded %d bytes", path, limit)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kubernetes API GET %s returned HTTP %d", path, resp.StatusCode)
	}
	return body, nil
}

type namespaceList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	} `json:"items"`
}

// ListNamespaces returns sorted cluster namespace names visible to the ServiceAccount.
func (c *InClusterClient) ListNamespaces(ctx context.Context) ([]string, error) {
	body, err := c.doGET(ctx, "/api/v1/namespaces", "application/json", maxAPIResponseBytes)
	if err != nil {
		return nil, err
	}
	var list namespaceList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode namespace list: %w", err)
	}
	names := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		if item.Metadata.Name != "" {
			names = append(names, item.Metadata.Name)
		}
	}
	sort.Strings(names)
	return names, nil
}

type sealedSecretList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			EncryptedData map[string]json.RawMessage `json:"encryptedData"`
		} `json:"spec"`
	} `json:"items"`
}

// ListSealedSecrets returns sorted SealedSecret names and their sorted encryptedData keys in namespace.
func (c *InClusterClient) ListSealedSecrets(ctx context.Context, namespace string) ([]ExistingSealedSecret, error) {
	if err := validation.ValidateNamespace(namespace); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/apis/bitnami.com/v1alpha1/namespaces/%s/sealedsecrets", url.PathEscape(namespace))
	body, err := c.doGET(ctx, path, "application/json", maxAPIResponseBytes)
	if err != nil {
		return nil, err
	}
	var list sealedSecretList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode SealedSecret list: %w", err)
	}
	results := make([]ExistingSealedSecret, 0, len(list.Items))
	for _, item := range list.Items {
		if item.Metadata.Name == "" {
			continue
		}
		keys := make([]string, 0, len(item.Spec.EncryptedData))
		for k := range item.Spec.EncryptedData {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		results = append(results, ExistingSealedSecret{
			Name: item.Metadata.Name,
			Keys: keys,
		})
	}
	sort.Slice(results, func(i, j int) bool {
		return results[i].Name < results[j].Name
	})
	return results, nil
}

// FetchControllerCertViaProxy fetches /v1/cert.pem from the Sealed Secrets controller via the
// Kubernetes API server service proxy (matching `kubeseal --fetch-cert`).
func (c *InClusterClient) FetchControllerCertViaProxy(ctx context.Context, namespace, serviceName, servicePort string) ([]byte, error) {
	if err := validation.ValidateNamespace(namespace); err != nil {
		return nil, fmt.Errorf("invalid controller namespace: %w", err)
	}
	if err := validation.ValidateSecretName(serviceName); err != nil {
		return nil, fmt.Errorf("invalid controller service name: %w", err)
	}

	candidates := []string{
		fmt.Sprintf("/api/v1/namespaces/%s/services/http:%s:%s/proxy/v1/cert.pem", url.PathEscape(namespace), url.PathEscape(serviceName), url.PathEscape(servicePort)),
		fmt.Sprintf("/api/v1/namespaces/%s/services/%s/proxy/v1/cert.pem", url.PathEscape(namespace), url.PathEscape(serviceName)),
	}
	if servicePort == "" {
		candidates = candidates[1:]
	}

	var lastErr error
	for _, p := range candidates {
		pemBytes, err := c.doGET(ctx, p, "application/x-pem-file, text/plain, */*", maxCertBytes)
		if err == nil {
			return pemBytes, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
