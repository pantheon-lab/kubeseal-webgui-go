package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestKeyAndCert(t *testing.T, bits int) (*rsa.PrivateKey, []byte, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d key: %v", bits, err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "sealed-secrets-test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER := x509.MarshalPKCS1PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
	return priv, certPEM, keyPEM
}

func TestParsePublicCertPEM(t *testing.T) {
	priv, certPEM, _ := generateTestKeyAndCert(t, 2048)

	info, err := ParsePublicCertPEM(certPEM)
	if err != nil {
		t.Fatalf("ParsePublicCertPEM(cert): %v", err)
	}
	if info.KeyBits != 2048 {
		t.Errorf("expected 2048 bits, got %d", info.KeyBits)
	}
	if len(strings.Split(info.Fingerprint, ":")) != 32 {
		t.Errorf("unexpected SHA-256 fingerprint format: %q", info.Fingerprint)
	}

	// PKIX PUBLIC KEY PEM
	pkixDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pkixPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixDER})
	info2, err := ParsePublicCertPEM(pkixPEM)
	if err != nil {
		t.Fatalf("ParsePublicCertPEM(PKIX): %v", err)
	}
	if info2.KeyBits != 2048 {
		t.Errorf("expected 2048 bits, got %d", info2.KeyBits)
	}

	// PKCS1 RSA PUBLIC KEY PEM
	pkcs1PEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&priv.PublicKey)})
	if _, err := ParsePublicCertPEM(pkcs1PEM); err != nil {
		t.Fatalf("ParsePublicCertPEM(PKCS1): %v", err)
	}

	// Reject weak 1024-bit RSA key
	_, weakCert, _ := generateTestKeyAndCert(t, 1024)
	if _, err := ParsePublicCertPEM(weakCert); err == nil {
		t.Error("expected weak 1024-bit RSA cert to be rejected")
	}

	// Reject ECDSA certificate
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER})
	if _, err := ParsePublicCertPEM(ecPEM); err == nil {
		t.Error("expected non-RSA public key to be rejected")
	}
}

func TestSealAndDecryptRoundTrip(t *testing.T) {
	priv, certPEM, _ := generateTestKeyAndCert(t, 2048)
	info, err := ParsePublicCertPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}

	binaryPayload := make([]byte, 64*1024)
	if _, err := rand.Read(binaryPayload); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		scope     Scope
		ns        string
		secName   string
		label     string
		plaintext []byte
	}{
		{"strict-text", ScopeStrict, "prod", "db-creds", "prod/db-creds", []byte("s3cr3t-p@ssw0rd!")},
		{"strict-empty", ScopeStrict, "prod", "empty-sec", "prod/empty-sec", []byte{}},
		{"strict-unicode", ScopeStrict, "prod", "uni", "prod/uni", []byte("密碼🔐\nline2")},
		{"strict-binary-64k", ScopeStrict, "prod", "bin", "prod/bin", binaryPayload},
		{"ns-wide", ScopeNamespaceWide, "staging", "", "staging", []byte("ns-scoped-value")},
		{"cluster-wide", ScopeClusterWide, "", "", "", []byte("cluster-scoped-value")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := SealValue(info.PublicKey, tc.scope, tc.ns, tc.secName, tc.plaintext)
			if err != nil {
				t.Fatalf("SealValue: %v", err)
			}
			got, err := HybridDecrypt(priv, sealed, []byte(tc.label))
			if err != nil {
				t.Fatalf("HybridDecrypt: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("decrypted mismatch: got %d bytes, want %d bytes", len(got), len(tc.plaintext))
			}

			// Wrong label MUST fail OAEP decryption
			if _, err := HybridDecrypt(priv, sealed, []byte("wrong-label")); err == nil {
				t.Fatalf("expected decryption with wrong label to fail")
			}
		})
	}
}

func TestKubesealCLIInterop(t *testing.T) {
	kubesealBin, err := exec.LookPath("kubeseal")
	if err != nil {
		t.Skip("kubeseal binary not in PATH; skipping CLI interop test")
	}

	priv, certPEM, keyPEM := generateTestKeyAndCert(t, 4096)
	info, err := ParsePublicCertPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Direction 1: Encrypt in Go -> Decrypt with `kubeseal --recovery-unseal`
	interopCases := []struct {
		scope     Scope
		ns        string
		secName   string
		plaintext string
	}{
		{ScopeStrict, "aidol-prod", "app-secret", "super-secret-value\nwith-newline"},
		{ScopeStrict, "aidol-prod", "empty-secret", ""},
		{ScopeNamespaceWide, "aidol-prod", "any-name", "namespace-wide-value"},
		{ScopeClusterWide, "aidol-prod", "any-name", "cluster-wide-value"},
	}

	for _, tc := range interopCases {
		t.Run("go-to-kubeseal-"+string(tc.scope)+"-"+tc.secName, func(t *testing.T) {
			sealed, err := SealValue(info.PublicKey, tc.scope, tc.ns, tc.secName, []byte(tc.plaintext))
			if err != nil {
				t.Fatalf("SealValue: %v", err)
			}

			annotations := map[string]string{}
			if tc.scope == ScopeNamespaceWide {
				annotations["sealedsecrets.bitnami.com/namespace-wide"] = "true"
			} else if tc.scope == ScopeClusterWide {
				annotations["sealedsecrets.bitnami.com/cluster-wide"] = "true"
			}

			manifestObj := map[string]any{
				"apiVersion": "bitnami.com/v1alpha1",
				"kind":       "SealedSecret",
				"metadata": map[string]any{
					"name":        tc.secName,
					"namespace":   tc.ns,
					"annotations": annotations,
				},
				"spec": map[string]any{
					"encryptedData": map[string]string{
						"SECRET_KEY": sealed,
					},
				},
			}
			manifestJSON, err := json.Marshal(manifestObj)
			if err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command(kubesealBin, "--recovery-unseal", "--recovery-private-key", keyFile, "-o", "json")
			cmd.Stdin = bytes.NewReader(manifestJSON)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("kubeseal --recovery-unseal failed: %v\noutput: %s", err, string(out))
			}

			var unsealed struct {
				Data map[string]string `json:"data"`
			}
			if err := json.Unmarshal(out, &unsealed); err != nil {
				t.Fatalf("parse unsealed secret json: %v\nraw: %s", err, string(out))
			}
			decoded, err := base64.StdEncoding.DecodeString(unsealed.Data["SECRET_KEY"])
			if err != nil {
				t.Fatalf("base64 decode unsealed data: %v", err)
			}
			if string(decoded) != tc.plaintext {
				t.Fatalf("unsealed mismatch: got %q, want %q", string(decoded), tc.plaintext)
			}
		})
	}

	// Direction 2: Encrypt with `kubeseal --raw` -> Decrypt in Go
	t.Run("kubeseal-to-go-strict", func(t *testing.T) {
		want := "encrypted-by-kubeseal-cli"
		cmd := exec.Command(kubesealBin, "--raw", "--from-file=/dev/stdin", "--cert", certFile, "--scope", "strict", "--namespace", "my-ns", "--name", "my-sec")
		cmd.Stdin = strings.NewReader(want)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("kubeseal --raw failed: %v\noutput: %s", err, string(out))
		}
		plain, err := HybridDecrypt(priv, string(out), []byte("my-ns/my-sec"))
		if err != nil {
			t.Fatalf("HybridDecrypt: %v", err)
		}
		if string(plain) != want {
			t.Fatalf("got %q, want %q", string(plain), want)
		}
	})
}

func BenchmarkHybridEncryptRSA4096(b *testing.B) {
	priv, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte("postgres://user:supersecretpassword@db.internal:5432/app")
	label := []byte("production/app-secret")

	b.ResetTimer()
	for b.Loop() {
		if _, err := HybridEncrypt(rand.Reader, &priv.PublicKey, payload, label); err != nil {
			b.Fatal(err)
		}
	}
}
