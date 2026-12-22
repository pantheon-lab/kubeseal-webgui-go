package auth

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPBKDF2(t *testing.T) {
	encoded, err := HashPassword("s3cr3t-passw0rd!", MinIterations)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(encoded, "pbkdf2-sha256$100000$") {
		t.Fatalf("unexpected encoded format: %q", encoded)
	}

	v, err := NewVerifier("admin", "", encoded)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if !v.Verify("admin", "s3cr3t-passw0rd!") {
		t.Fatal("expected valid credentials to pass")
	}
	// Second call hits cache
	if !v.Verify("admin", "s3cr3t-passw0rd!") {
		t.Fatal("expected cached valid credentials to pass")
	}
	if v.Verify("admin", "wrong") {
		t.Fatal("expected wrong password to fail")
	}
	if v.Verify("other", "s3cr3t-passw0rd!") {
		t.Fatal("expected wrong username to fail")
	}
}

func TestParsePasswordHashValidation(t *testing.T) {
	bad := []string{
		"",
		"plain$100000$abc$def",
		"pbkdf2-sha256$10$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"pbkdf2-sha256$100000$short$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$short",
	}
	for _, s := range bad {
		if _, err := ParsePasswordHash(s); err == nil {
			t.Errorf("expected ParsePasswordHash(%q) to fail", s)
		}
	}
}

func TestPlaintextVerifier(t *testing.T) {
	v, err := NewVerifier("ops", "correct-password", "")
	if err != nil {
		t.Fatal(err)
	}
	if !v.Verify("ops", "correct-password") {
		t.Fatal("expected valid plaintext credentials to pass")
	}
	if v.Verify("ops", "short") || v.Verify("wrong", "correct-password") {
		t.Fatal("expected invalid plaintext credentials to fail")
	}
}
