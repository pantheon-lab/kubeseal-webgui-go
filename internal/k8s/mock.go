package k8s

import (
	"context"
	"errors"
	"fmt"
)

// MockResolver provides deterministic in-memory cluster data for local development and tests.
type MockResolver struct {
	NamespaceCount int
}

// ListNamespaces returns realistic mock Kubernetes namespaces.
func (m *MockResolver) ListNamespaces(_ context.Context) ([]string, error) {
	base := []string{
		"argocd",
		"default",
		"development",
		"kube-system",
		"monitoring",
		"production",
		"staging",
	}
	count := m.NamespaceCount
	if count <= 0 {
		return []string{}, nil
	}
	if count <= len(base) {
		return base[:count], nil
	}
	out := make([]string, 0, count)
	out = append(out, base...)
	for i := len(base) + 1; i <= count; i++ {
		out = append(out, fmt.Sprintf("team-%03d", i-len(base)))
	}
	return out, nil
}

// ListSealedSecrets returns sample SealedSecrets for any namespace in mock mode.
func (m *MockResolver) ListSealedSecrets(_ context.Context, namespace string) ([]ExistingSealedSecret, error) {
	return []ExistingSealedSecret{
		{
			Name: namespace + "-app-secrets",
			Keys: []string{"API_KEY", "DATABASE_URL", "JWT_SECRET"},
		},
		{
			Name: "smtp-credentials",
			Keys: []string{"SMTP_HOST", "SMTP_PASSWORD", "SMTP_USER"},
		},
	}, nil
}

// FetchControllerCertViaProxy is unused in mock mode.
func (m *MockResolver) FetchControllerCertViaProxy(_ context.Context, _, _, _ string) ([]byte, error) {
	return nil, errors.New("proxy fetch is disabled in mock mode")
}
