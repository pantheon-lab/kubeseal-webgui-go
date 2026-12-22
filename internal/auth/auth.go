package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	SchemePBKDF2SHA256 = "pbkdf2-sha256"
	DefaultIterations  = 600_000
	MinIterations      = 100_000
	MaxIterations      = 5_000_000
	SaltBytes          = 16
	KeyBytes           = 32

	cacheTTL     = 60 * time.Second
	cacheMaxSize = 64
)

// HashPassword hashes password with salted PBKDF2-HMAC-SHA256 (OWASP default: 600,000 iterations)
// and returns an encoded string: "pbkdf2-sha256$<iterations>$<base64-salt>$<base64-dk>".
func HashPassword(password string, iterations int) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	if iterations == 0 {
		iterations = DefaultIterations
	}
	if iterations < MinIterations || iterations > MaxIterations {
		return "", fmt.Errorf("iterations %d out of range [%d, %d]", iterations, MinIterations, MaxIterations)
	}
	salt := make([]byte, SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, iterations, KeyBytes)
	if err != nil {
		return "", fmt.Errorf("derive key: %w", err)
	}
	defer clear(dk)

	return fmt.Sprintf("%s$%d$%s$%s",
		SchemePBKDF2SHA256,
		iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// ParsedHash holds a validated PBKDF2-HMAC-SHA256 password hash.
type ParsedHash struct {
	Iterations int
	Salt       []byte
	Key        []byte
}

// ParsePasswordHash validates and decodes a "pbkdf2-sha256$<iter>$<salt>$<dk>" string.
func ParsePasswordHash(encoded string) (*ParsedHash, error) {
	parts := strings.Split(strings.TrimSpace(encoded), "$")
	if len(parts) != 4 {
		return nil, errors.New("invalid password hash format: expected pbkdf2-sha256$<iterations>$<salt>$<hash>")
	}
	if parts[0] != SchemePBKDF2SHA256 {
		return nil, fmt.Errorf("unsupported password hash scheme %q (supported: %s)", parts[0], SchemePBKDF2SHA256)
	}
	iters, err := strconv.Atoi(parts[1])
	if err != nil || iters < MinIterations || iters > MaxIterations {
		return nil, fmt.Errorf("invalid PBKDF2 iterations %q: must be between %d and %d", parts[1], MinIterations, MaxIterations)
	}
	salt, err := decodeBase64Flexible(parts[2])
	if err != nil || len(salt) < SaltBytes {
		return nil, fmt.Errorf("invalid PBKDF2 salt: must be base64 encoding at least %d bytes", SaltBytes)
	}
	key, err := decodeBase64Flexible(parts[3])
	if err != nil || len(key) != KeyBytes {
		return nil, fmt.Errorf("invalid PBKDF2 digest: must be base64 encoding %d bytes", KeyBytes)
	}
	return &ParsedHash{
		Iterations: iters,
		Salt:       salt,
		Key:        key,
	}, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// Verifier verifies HTTP Basic Auth credentials in constant time, supporting either
// a plaintext password (pre-hashed to SHA-256) or a salted PBKDF2-HMAC-SHA256 hash.
type Verifier struct {
	wantUserHash [32]byte
	wantPassHash [32]byte
	pbkdf2Hash   *ParsedHash

	mu    sync.Mutex
	cache map[[32]byte]time.Time
}

// NewVerifier creates a Verifier from username and either plaintext password or PBKDF2 hash.
func NewVerifier(username, plaintextPassword, encodedHash string) (*Verifier, error) {
	if username == "" {
		return nil, errors.New("username must not be empty")
	}
	if plaintextPassword != "" && encodedHash != "" {
		return nil, errors.New("set only one of plaintext password or password hash")
	}
	if plaintextPassword == "" && encodedHash == "" {
		return nil, errors.New("either plaintext password or password hash must be set")
	}

	v := &Verifier{
		wantUserHash: sha256.Sum256([]byte(username)),
	}
	if encodedHash != "" {
		parsed, err := ParsePasswordHash(encodedHash)
		if err != nil {
			return nil, err
		}
		v.pbkdf2Hash = parsed
		v.cache = make(map[[32]byte]time.Time)
	} else {
		v.wantPassHash = sha256.Sum256([]byte(plaintextPassword))
	}
	return v, nil
}

// Verify checks username and password in constant time.
// In PBKDF2 mode, successful verifications are briefly cached (60s) keyed by SHA-256(user\0pass)
// so browser asset bursts stay fast, while invalid credentials always pay full PBKDF2 cost.
func (v *Verifier) Verify(username, password string) bool {
	gotUserHash := sha256.Sum256([]byte(username))
	userMatch := subtle.ConstantTimeCompare(gotUserHash[:], v.wantUserHash[:]) == 1

	if v.pbkdf2Hash == nil {
		gotPassHash := sha256.Sum256([]byte(password))
		passMatch := subtle.ConstantTimeCompare(gotPassHash[:], v.wantPassHash[:]) == 1
		return userMatch && passMatch
	}

	// Fast-path cache check for recently verified valid credentials.
	cacheKey := credentialCacheKey(username, password)
	now := time.Now()
	if userMatch && v.checkCache(cacheKey, now) {
		return true
	}

	// Always run PBKDF2 even when username doesn't match to avoid user-enumeration timing leaks.
	dk, err := pbkdf2.Key(sha256.New, password, v.pbkdf2Hash.Salt, v.pbkdf2Hash.Iterations, len(v.pbkdf2Hash.Key))
	if err != nil {
		return false
	}
	defer clear(dk)

	passMatch := subtle.ConstantTimeCompare(dk, v.pbkdf2Hash.Key) == 1
	if userMatch && passMatch {
		v.storeCache(cacheKey, now.Add(cacheTTL))
		return true
	}
	return false
}

func credentialCacheKey(username, password string) [32]byte {
	h := sha256.New()
	h.Write([]byte(username))
	h.Write([]byte{0})
	h.Write([]byte(password))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (v *Verifier) checkCache(key [32]byte, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	exp, ok := v.cache[key]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(v.cache, key)
		return false
	}
	return true
}

func (v *Verifier) storeCache(key [32]byte, exp time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.cache) >= cacheMaxSize {
		now := time.Now()
		for k, t := range v.cache {
			if now.After(t) {
				delete(v.cache, k)
			}
		}
		if len(v.cache) >= cacheMaxSize {
			clear(v.cache)
		}
	}
	v.cache[key] = exp
}
