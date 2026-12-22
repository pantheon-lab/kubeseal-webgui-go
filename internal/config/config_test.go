package config

import (
	"log/slog"
	"testing"
	"time"

	"github.com/pantheon-lab/kubeseal-webgui-go/internal/crypto"
)

func lookupMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := LoadFromLookup(lookupMap(map[string]string{}), "1.0.0")
	if err != nil {
		t.Fatalf("LoadFromLookup defaults: %v", err)
	}
	if cfg.ListenAddr != ":8080" {
		t.Errorf("expected :8080, got %q", cfg.ListenAddr)
	}
	if cfg.BasePath != "/" {
		t.Errorf("expected /, got %q", cfg.BasePath)
	}
	if cfg.DefaultScope != crypto.ScopeStrict {
		t.Errorf("expected strict, got %q", cfg.DefaultScope)
	}
	if !cfg.EnableNamespaceList {
		t.Errorf("expected namespace listing enabled by default")
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("expected INFO log level, got %v", cfg.LogLevel)
	}
}

func TestLoadCustomAndValidation(t *testing.T) {
	cfg, err := LoadFromLookup(lookupMap(map[string]string{
		"LISTEN_ADDR":                    ":9090",
		"BASE_PATH":                      "/tools/kubeseal/",
		"LOG_LEVEL":                      "debug",
		"LOG_FORMAT":                     "json",
		"ORIGIN_URL":                     "https://example.com/kubeseal/, http://localhost:5173/app",
		"KUBESEAL_AUTOFETCH":             "true",
		"KUBESEAL_AUTOFETCH_METHOD":      "k8s-proxy",
		"KUBESEAL_CERT_FINGERPRINT":      "SHA256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"KUBESEAL_CONTROLLER_NAME":       "sealed-secrets",
		"KUBESEAL_CONTROLLER_NAMESPACE":  "kube-system",
		"KUBESEAL_CONTROLLER_PORT":       "8080",
		"KUBESEAL_CERT_REFRESH_INTERVAL": "30m",
		"DEFAULT_SCOPE":                  "cluster-wide",
		"ENABLE_NAMESPACE_LISTING":       "false",
		"BASIC_AUTH_USER":                "admin",
		"BASIC_AUTH_PASSWORD":            "secret",
	}), "2.0.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.BasePath != "/tools/kubeseal" {
		t.Errorf("expected normalized /tools/kubeseal, got %q", cfg.BasePath)
	}
	if len(cfg.CORSOrigins) != 2 || cfg.CORSOrigins[0] != "https://example.com" || cfg.CORSOrigins[1] != "http://localhost:5173" {
		t.Errorf("unexpected CORS origins: %#v", cfg.CORSOrigins)
	}
	if cfg.CertRefreshInterval != 30*time.Minute {
		t.Errorf("expected 30m refresh, got %v", cfg.CertRefreshInterval)
	}
	if cfg.DefaultScope != crypto.ScopeClusterWide {
		t.Errorf("expected cluster-wide, got %q", cfg.DefaultScope)
	}
	if cfg.AutoFetchMethod != "k8s-proxy" {
		t.Errorf("expected k8s-proxy, got %q", cfg.AutoFetchMethod)
	}
	wantFP := "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"
	if cfg.CertFingerprint != wantFP {
		t.Errorf("expected normalized fingerprint %q, got %q", wantFP, cfg.CertFingerprint)
	}

	badCases := []map[string]string{
		{"LOG_FORMAT": "xml"},
		{"LOG_LEVEL": "TRACE"},
		{"KUBESEAL_AUTOFETCH": "maybe"},
		{"KUBESEAL_AUTOFETCH_METHOD": "ftp"},
		{"KUBESEAL_CERT_FINGERPRINT": "deadbeef"},
		{"KUBESEAL_CERT_FINGERPRINT": "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"},
		{"DEFAULT_SCOPE": "invalid"},
		{"BASE_PATH": "no-leading-slash"},
		{"BASE_PATH": "/bad/../path"},
		{"BASIC_AUTH_USER": "only-user"},
		{"KUBESEAL_CONTROLLER_PORT": "99999"},
		{"KUBESEAL_CONTROLLER_URL": "ftp://invalid"},
	}
	for _, env := range badCases {
		if _, err := LoadFromLookup(lookupMap(env), "test"); err == nil {
			t.Errorf("expected error for invalid env %#v, got nil", env)
		}
	}
}
