package k8s

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestInClusterClientEndpoints(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("test-sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-sa-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"zeta"}},{"metadata":{"name":"alpha"}}]}`))
	})
	mux.HandleFunc("/apis/bitnami.com/v1alpha1/namespaces/prod/sealedsecrets", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[
			{"metadata":{"name":"b-secret"},"spec":{"encryptedData":{"Z":"abc","A":"def"}}},
			{"metadata":{"name":"a-secret"},"spec":{"encryptedData":{"KEY1":"xyz"}}}
		]}`))
	})
	mux.HandleFunc("/api/v1/namespaces/kube-system/services/http:sealed-secrets-controller:8080/proxy/v1/cert.pem", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := NewClientWithHTTP(ts.URL, tokenFile, ts.Client())
	ctx := context.Background()

	ns, err := client.ListNamespaces(ctx)
	if err != nil {
		t.Fatalf("ListNamespaces: %v", err)
	}
	if len(ns) != 2 || ns[0] != "alpha" || ns[1] != "zeta" {
		t.Fatalf("unexpected sorted namespaces: %#v", ns)
	}

	ss, err := client.ListSealedSecrets(ctx, "prod")
	if err != nil {
		t.Fatalf("ListSealedSecrets: %v", err)
	}
	if len(ss) != 2 || ss[0].Name != "a-secret" || ss[1].Name != "b-secret" || ss[1].Keys[0] != "A" || ss[1].Keys[1] != "Z" {
		t.Fatalf("unexpected sealed secrets: %#v", ss)
	}

	pemBytes, err := client.FetchControllerCertViaProxy(ctx, "kube-system", "sealed-secrets-controller", "8080")
	if err != nil {
		t.Fatalf("FetchControllerCertViaProxy: %v", err)
	}
	if len(pemBytes) == 0 {
		t.Fatal("expected non-empty cert PEM bytes")
	}
}
