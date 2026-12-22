package validation

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	MaxDNSLabelLength     = 63
	MaxDNSSubdomainLength = 253
	MaxSecretKeyLength    = 253
	MaxRequestIDLength    = 64
)

// isLowerAlnum reports whether b is ASCII 'a'-'z' or '0'-'9'.
func isLowerAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// isDNSLabel checks a single RFC 1123 DNS label in O(n) without regex backtracking.
func isDNSLabel(s string) bool {
	if len(s) == 0 || len(s) > MaxDNSLabelLength {
		return false
	}
	if !isLowerAlnum(s[0]) || !isLowerAlnum(s[len(s)-1]) {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		b := s[i]
		if !isLowerAlnum(b) && b != '-' {
			return false
		}
	}
	return true
}

// ValidateNamespace checks that name is a valid Kubernetes namespace (RFC 1123 DNS label).
func ValidateNamespace(name string) error {
	if name == "" {
		return errors.New("namespace must not be empty")
	}
	if !isDNSLabel(name) {
		return fmt.Errorf("invalid Kubernetes namespace name %s", SanitizeLogValue(name))
	}
	return nil
}

// ValidateSecretName checks that name is a valid Kubernetes secret name (RFC 1123 DNS subdomain).
func ValidateSecretName(name string) error {
	if name == "" {
		return errors.New("secret name must not be empty")
	}
	if len(name) > MaxDNSSubdomainLength {
		return fmt.Errorf("invalid Kubernetes secret name %s: exceeds %d characters", SanitizeLogValue(name), MaxDNSSubdomainLength)
	}
	for part := range strings.SplitSeq(name, ".") {
		if !isDNSLabel(part) {
			return fmt.Errorf("invalid Kubernetes secret name %s", SanitizeLogValue(name))
		}
	}
	return nil
}

// ValidateSecretKey checks that key is a valid Kubernetes Secret data key.
// Kubernetes allows [A-Za-z0-9_.-], length 1..253, and rejects "." and "..".
func ValidateSecretKey(key string) error {
	if key == "" {
		return errors.New("secret key must not be empty")
	}
	if len(key) > MaxSecretKeyLength {
		return fmt.Errorf("invalid secret key %s: exceeds %d characters", SanitizeLogValue(key), MaxSecretKeyLength)
	}
	if key == "." || key == ".." {
		return fmt.Errorf("invalid secret key %s", SanitizeLogValue(key))
	}
	for i := 0; i < len(key); i++ {
		b := key[i]
		ok := (b >= 'a' && b <= 'z') ||
			(b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') ||
			b == '-' || b == '_' || b == '.'
		if !ok {
			return fmt.Errorf("invalid secret key %s", SanitizeLogValue(key))
		}
	}
	return nil
}

// ValidateClusterName checks that name is a valid DNS label safe for filenames and ConfigMap keys.
func ValidateClusterName(name string) error {
	if !isDNSLabel(name) {
		return fmt.Errorf("invalid cluster name %s: must be a lowercase DNS label", SanitizeLogValue(name))
	}
	return nil
}

// IsValidRequestID checks whether a client-supplied X-Request-ID is safe to echo and log.
func IsValidRequestID(id string) bool {
	if len(id) == 0 || len(id) > MaxRequestIDLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		ok := (b >= 'a' && b <= 'z') ||
			(b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-'
		if !ok {
			return false
		}
	}
	return true
}

// SanitizeLogValue escapes control characters so untrusted input cannot forge log lines,
// without adding redundant outer quotes (slog handlers quote values as needed).
func SanitizeLogValue(s string) string {
	const maxLen = 128
	truncated := false
	if len(s) > maxLen {
		s = s[:maxLen]
		truncated = true
	}
	quoted := strconv.Quote(s)
	// Strip outer double quotes added by strconv.Quote while keeping escape sequences.
	if len(quoted) >= 2 && quoted[0] == '"' && quoted[len(quoted)-1] == '"' {
		quoted = quoted[1 : len(quoted)-1]
	}
	if truncated {
		return quoted + "...(truncated)"
	}
	return quoted
}
