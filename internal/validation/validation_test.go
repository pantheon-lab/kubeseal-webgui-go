package validation

import (
	"strings"
	"testing"
)

func TestValidateNamespace(t *testing.T) {
	valid := []string{"a", "default", "kube-system", "ns-123", strings.Repeat("a", 63)}
	for _, v := range valid {
		if err := ValidateNamespace(v); err != nil {
			t.Errorf("ValidateNamespace(%q) unexpected error: %v", v, err)
		}
	}

	invalid := []string{
		"",
		"-leading",
		"trailing-",
		"Upper",
		"has.dot",
		"has_underscore",
		"has space",
		"has\nnewline",
		strings.Repeat("a", 64),
	}
	for _, v := range invalid {
		if err := ValidateNamespace(v); err == nil {
			t.Errorf("ValidateNamespace(%q) expected error, got nil", v)
		}
	}
}

func TestValidateSecretName(t *testing.T) {
	valid := []string{"a", "my-secret", "app.v1.secret", "a.b.c", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63)}
	for _, v := range valid {
		if err := ValidateSecretName(v); err != nil {
			t.Errorf("ValidateSecretName(%q) unexpected error: %v", v, err)
		}
	}

	invalid := []string{
		"",
		".leading",
		"trailing.",
		"double..dot",
		"-dash.ok",
		"ok.dash-",
		"Upper.case",
		"under_score",
		strings.Repeat("a.", 127) + "a", // > 253
	}
	for _, v := range invalid {
		if err := ValidateSecretName(v); err == nil {
			t.Errorf("ValidateSecretName(%q) expected error, got nil", v)
		}
	}
}

func TestValidateSecretKey(t *testing.T) {
	valid := []string{"DATABASE_URL", "tls.crt", "config-prod.json", "a", "0_9-A.z"}
	for _, v := range valid {
		if err := ValidateSecretKey(v); err != nil {
			t.Errorf("ValidateSecretKey(%q) unexpected error: %v", v, err)
		}
	}

	invalid := []string{"", ".", "..", "has space", "slash/key", "semi;colon", strings.Repeat("k", 254)}
	for _, v := range invalid {
		if err := ValidateSecretKey(v); err == nil {
			t.Errorf("ValidateSecretKey(%q) expected error, got nil", v)
		}
	}
}

func TestIsValidRequestID(t *testing.T) {
	if !IsValidRequestID("abc-123_XYZ.9") {
		t.Error("expected valid request id")
	}
	if IsValidRequestID("") || IsValidRequestID("bad\nid") || IsValidRequestID("bad id") || IsValidRequestID(strings.Repeat("a", 65)) {
		t.Error("expected invalid request ids to be rejected")
	}
}

func TestSanitizeLogValue(t *testing.T) {
	out := SanitizeLogValue("foo\nbar\r\tbaz")
	if strings.Contains(out, "\n") || strings.Contains(out, "\r") {
		t.Errorf("SanitizeLogValue leaked raw control chars: %q", out)
	}
}
