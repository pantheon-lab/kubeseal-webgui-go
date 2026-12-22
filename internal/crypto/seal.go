package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/pantheon-lab/kubeseal-webgui-go/internal/validation"
)

const (
	// sessionKeyBytes is the AES-256 key size used by Bitnami Sealed Secrets.
	sessionKeyBytes = 32
	// minRSAKeyBits rejects weak RSA keys below 2048 bits.
	minRSAKeyBits = 2048
)

// Scope defines where a SealedSecret can be decrypted by the controller.
type Scope string

const (
	ScopeStrict        Scope = "strict"
	ScopeNamespaceWide Scope = "namespace-wide"
	ScopeClusterWide   Scope = "cluster-wide"
)

// ParseScope validates and normalizes a scope string. Empty defaults to strict.
func ParseScope(raw string) (Scope, error) {
	if raw == "" {
		return ScopeStrict, nil
	}
	switch Scope(raw) {
	case ScopeStrict, ScopeNamespaceWide, ScopeClusterWide:
		return Scope(raw), nil
	default:
		return "", fmt.Errorf("invalid scope %s: must be one of strict, namespace-wide, cluster-wide", validation.SanitizeLogValue(raw))
	}
}

// NeedsNamespace reports whether the scope binds the secret to a namespace.
func (s Scope) NeedsNamespace() bool {
	return s != ScopeClusterWide
}

// NeedsName reports whether the scope binds the secret to a specific secret name.
func (s Scope) NeedsName() bool {
	return s == ScopeStrict
}

// Label returns the RSA-OAEP encryption label matching Bitnami Sealed Secrets:
//   - strict:         "<namespace>/<name>"
//   - namespace-wide: "<namespace>"
//   - cluster-wide:   ""
func (s Scope) Label(namespace, name string) ([]byte, error) {
	switch s {
	case ScopeStrict:
		if err := validation.ValidateNamespace(namespace); err != nil {
			return nil, err
		}
		if err := validation.ValidateSecretName(name); err != nil {
			return nil, err
		}
		return []byte(namespace + "/" + name), nil
	case ScopeNamespaceWide:
		if err := validation.ValidateNamespace(namespace); err != nil {
			return nil, err
		}
		if name != "" {
			if err := validation.ValidateSecretName(name); err != nil {
				return nil, err
			}
		}
		return []byte(namespace), nil
	case ScopeClusterWide:
		if namespace != "" {
			if err := validation.ValidateNamespace(namespace); err != nil {
				return nil, err
			}
		}
		if name != "" {
			if err := validation.ValidateSecretName(name); err != nil {
				return nil, err
			}
		}
		return []byte{}, nil
	default:
		return nil, fmt.Errorf("unsupported scope %q", s)
	}
}

// CertInfo holds the parsed RSA public key and metadata of a sealing certificate.
type CertInfo struct {
	PublicKey   *rsa.PublicKey
	Fingerprint string
	NotBefore   time.Time
	NotAfter    time.Time
	Subject     string
	KeyBits     int
}

// ParsePublicCertPEM parses a PEM-encoded X.509 certificate or RSA public key.
func ParsePublicCertPEM(pemBytes []byte) (*CertInfo, error) {
	rest := pemBytes
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse X.509 certificate: %w", err)
			}
			pub, ok := cert.PublicKey.(*rsa.PublicKey)
			if !ok {
				return nil, fmt.Errorf("certificate public key is %T, expected RSA", cert.PublicKey)
			}
			if bits := pub.N.BitLen(); bits < minRSAKeyBits {
				return nil, fmt.Errorf("RSA key size %d bits is below minimum %d bits", bits, minRSAKeyBits)
			}
			return &CertInfo{
				PublicKey:   pub,
				Fingerprint: formatFingerprint(cert.Raw),
				NotBefore:   cert.NotBefore.UTC(),
				NotAfter:    cert.NotAfter.UTC(),
				Subject:     cert.Subject.String(),
				KeyBits:     pub.N.BitLen(),
			}, nil

		case "PUBLIC KEY":
			parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PKIX public key: %w", err)
			}
			pub, ok := parsed.(*rsa.PublicKey)
			if !ok {
				return nil, fmt.Errorf("public key is %T, expected RSA", parsed)
			}
			if bits := pub.N.BitLen(); bits < minRSAKeyBits {
				return nil, fmt.Errorf("RSA key size %d bits is below minimum %d bits", bits, minRSAKeyBits)
			}
			return &CertInfo{
				PublicKey:   pub,
				Fingerprint: formatFingerprint(block.Bytes),
				KeyBits:     pub.N.BitLen(),
			}, nil

		case "RSA PUBLIC KEY":
			pub, err := x509.ParsePKCS1PublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PKCS1 RSA public key: %w", err)
			}
			if bits := pub.N.BitLen(); bits < minRSAKeyBits {
				return nil, fmt.Errorf("RSA key size %d bits is below minimum %d bits", bits, minRSAKeyBits)
			}
			return &CertInfo{
				PublicKey:   pub,
				Fingerprint: formatFingerprint(block.Bytes),
				KeyBits:     pub.N.BitLen(),
			}, nil
		}
	}
	return nil, errors.New("no valid PEM certificate or RSA public key found")
}

// formatFingerprint formats the SHA-256 digest of DER bytes as uppercase colon-separated hex,
// matching `openssl x509 -noout -fingerprint -sha256`.
func formatFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	b.Grow(len(hexStr) + len(sum) - 1)
	for i := 0; i < len(hexStr); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hexStr[i : i+2])
	}
	return b.String()
}

// HybridEncrypt encrypts plaintext using the exact Bitnami Sealed Secrets wire format:
//   [2-byte big-endian len(rsaCipher)] || RSA-OAEP-SHA256(pub, sessionKey, label) || AES-256-GCM(sessionKey, zeroNonce, plaintext)
// and returns the standard base64-encoded ciphertext.
//
// Ephemeral session keys are explicitly zeroed before returning.
func HybridEncrypt(rnd io.Reader, pub *rsa.PublicKey, plaintext, label []byte) (string, error) {
	if pub == nil {
		return "", errors.New("public key is nil")
	}
	if rnd == nil {
		rnd = rand.Reader
	}

	sessionKey := make([]byte, sessionKeyBytes)
	defer clear(sessionKey)

	if _, err := io.ReadFull(rnd, sessionKey); err != nil {
		return "", fmt.Errorf("generate session key: %w", err)
	}

	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		return "", fmt.Errorf("init AES cipher: %w", err)
	}
	aed, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init AES-GCM: %w", err)
	}

	rsaCipher, err := rsa.EncryptOAEP(sha256.New(), rnd, pub, sessionKey, label)
	if err != nil {
		return "", fmt.Errorf("RSA-OAEP encrypt: %w", err)
	}
	if len(rsaCipher) > 0xffff {
		return "", errors.New("RSA ciphertext exceeds uint16 length prefix")
	}

	// Zero nonce is safe here because every encryption generates a fresh 256-bit
	// random sessionKey (identical to bitnami-labs/sealed-secrets/pkg/crypto).
	zeroNonce := make([]byte, aed.NonceSize())

	out := make([]byte, 2+len(rsaCipher), 2+len(rsaCipher)+len(plaintext)+aed.Overhead())
	binary.BigEndian.PutUint16(out[:2], uint16(len(rsaCipher)))
	copy(out[2:], rsaCipher)
	out = aed.Seal(out, zeroNonce, plaintext, nil)

	return base64.StdEncoding.EncodeToString(out), nil
}

// HybridDecrypt decrypts a base64-encoded Sealed Secrets ciphertext using the controller's RSA private key.
// Primarily used in unit tests and compatibility verification.
func HybridDecrypt(priv *rsa.PrivateKey, b64Ciphertext string, label []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("private key is nil")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Ciphertext))
	if err != nil {
		return nil, fmt.Errorf("base64 decode ciphertext: %w", err)
	}
	if len(raw) < 2 {
		return nil, errors.New("ciphertext too short")
	}
	rsaLen := int(binary.BigEndian.Uint16(raw[:2]))
	if len(raw) < 2+rsaLen {
		return nil, errors.New("ciphertext truncated")
	}
	rsaCipher := raw[2 : 2+rsaLen]
	aesCipher := raw[2+rsaLen:]

	sessionKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, rsaCipher, label)
	if err != nil {
		return nil, fmt.Errorf("RSA-OAEP decrypt: %w", err)
	}
	defer clear(sessionKey)

	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	aed, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}
	zeroNonce := make([]byte, aed.NonceSize())
	plain, err := aed.Open(nil, zeroNonce, aesCipher, nil)
	if err != nil {
		return nil, fmt.Errorf("AES-GCM decrypt: %w", err)
	}
	return plain, nil
}

// SealValue validates scope parameters and seals plaintext for the target namespace/name.
func SealValue(pub *rsa.PublicKey, scope Scope, namespace, name string, plaintext []byte) (string, error) {
	label, err := scope.Label(namespace, name)
	if err != nil {
		return "", err
	}
	return HybridEncrypt(rand.Reader, pub, plaintext, label)
}
