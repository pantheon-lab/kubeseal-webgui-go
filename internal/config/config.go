package config

import (
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pantheon-lab/kubeseal-webgui-go/internal/auth"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/crypto"
)

const (
	DefaultListenAddr         = ":8080"
	DefaultBasePath           = "/"
	DefaultLogLevel           = "INFO"
	DefaultLogFormat          = "text"
	DefaultCertPath           = "/kubeseal-webgui/cert/kubeseal-cert.pem"
	DefaultControllerName     = "sealed-secrets-controller"
	DefaultControllerNS       = "kube-system"
	DefaultControllerPort     = "8080"
	DefaultAutoFetchMethod    = "auto"
	DefaultCertRefresh        = time.Hour
	DefaultMaxBodyBytes       = 10 * 1024 * 1024 // 10 MiB
	DefaultMaxFileSizeBytes   = 1 * 1024 * 1024  // 1 MiB
	DefaultMockNamespaceCount = 25
)

// Config holds all runtime settings loaded from environment variables.
type Config struct {
	ListenAddr string
	BasePath   string

	LogLevel  slog.Level
	LogFormat string

	OriginURL   string
	CORSOrigins []string

	CertPath              string
	CertFingerprint       string
	ClustersFile          string
	AutoFetch             bool
	AutoFetchMethod       string
	ControllerName        string
	ControllerNamespace   string
	ControllerPort        string
	ControllerURL         string
	CertRefreshInterval   time.Duration
	MockEnabled           bool
	MockNamespaceCount    int
	MaxBodyBytes          int64
	MaxFileSizeBytes      int64
	DisplayName           string
	DefaultScope          crypto.Scope
	EnableNamespaceList   bool
	EnableSealedSecretImp bool
	APIURL                string

	BasicAuthUser         string
	BasicAuthPassword     string
	BasicAuthPasswordHash string

	Version string
}

// Load reads configuration from the process environment and validates it.
func Load(version string) (*Config, error) {
	return LoadFromLookup(os.LookupEnv, version)
}

// LoadFromLookup parses configuration from an arbitrary env lookup function (for testing).
func LoadFromLookup(lookup func(string) (string, bool), version string) (*Config, error) {
	get := func(key, def string) string {
		if v, ok := lookup(key); ok {
			return v
		}
		return def
	}

	logLevel, err := parseLogLevel(get("LOG_LEVEL", DefaultLogLevel))
	if err != nil {
		return nil, err
	}

	logFormat := strings.ToLower(strings.TrimSpace(get("LOG_FORMAT", DefaultLogFormat)))
	if logFormat != "text" && logFormat != "json" {
		return nil, fmt.Errorf("invalid LOG_FORMAT %q: must be 'text' or 'json'", logFormat)
	}

	autoFetch, err := parseBoolEnv(lookup, "KUBESEAL_AUTOFETCH", false)
	if err != nil {
		return nil, err
	}
	mockEnabled, err := parseBoolEnv(lookup, "MOCK_ENABLED", false)
	if err != nil {
		return nil, err
	}
	enableNSList, err := parseBoolEnv(lookup, "ENABLE_NAMESPACE_LISTING", true)
	if err != nil {
		return nil, err
	}
	enableSSImport, err := parseBoolEnv(lookup, "ENABLE_EXISTING_SEALED_SECRET_LOADING", false)
	if err != nil {
		return nil, err
	}

	defaultScope, err := crypto.ParseScope(strings.TrimSpace(get("DEFAULT_SCOPE", string(crypto.ScopeStrict))))
	if err != nil {
		return nil, fmt.Errorf("invalid DEFAULT_SCOPE: %w", err)
	}

	mockNSCount, err := parseIntEnv(lookup, "MOCK_NAMESPACE_COUNT", DefaultMockNamespaceCount)
	if err != nil {
		return nil, err
	}
	if mockNSCount < 0 || mockNSCount > 10000 {
		return nil, fmt.Errorf("invalid MOCK_NAMESPACE_COUNT %d: must be between 0 and 10000", mockNSCount)
	}

	maxBodyBytes, err := parseInt64Env(lookup, "MAX_BODY_BYTES", DefaultMaxBodyBytes)
	if err != nil {
		return nil, err
	}
	if maxBodyBytes < 1024 {
		return nil, fmt.Errorf("invalid MAX_BODY_BYTES %d: must be >= 1024", maxBodyBytes)
	}

	maxFileBytes, err := parseInt64Env(lookup, "MAX_FILE_SIZE_BYTES", DefaultMaxFileSizeBytes)
	if err != nil {
		return nil, err
	}
	if maxFileBytes < 1024 {
		return nil, fmt.Errorf("invalid MAX_FILE_SIZE_BYTES %d: must be >= 1024", maxFileBytes)
	}

	refreshDefault := time.Duration(0)
	if autoFetch {
		refreshDefault = DefaultCertRefresh
	}
	refreshInterval, err := parseDurationEnv(lookup, "KUBESEAL_CERT_REFRESH_INTERVAL", refreshDefault)
	if err != nil {
		return nil, err
	}
	if refreshInterval < 0 {
		return nil, fmt.Errorf("invalid KUBESEAL_CERT_REFRESH_INTERVAL %s: must be >= 0", refreshInterval)
	}

	basePath, err := normalizeBasePath(get("BASE_PATH", DefaultBasePath))
	if err != nil {
		return nil, err
	}

	originURL := strings.TrimSpace(get("ORIGIN_URL", ""))
	corsOrigins := ParseCORSOrigins(originURL)

	controllerPort := strings.TrimSpace(get("KUBESEAL_CONTROLLER_PORT", DefaultControllerPort))
	if controllerPort == "" {
		controllerPort = DefaultControllerPort
	}
	if p, err := strconv.Atoi(controllerPort); err != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("invalid KUBESEAL_CONTROLLER_PORT %q: must be 1..65535", controllerPort)
	}

	controllerURL := strings.TrimSpace(get("KUBESEAL_CONTROLLER_URL", ""))
	if controllerURL != "" {
		u, err := url.Parse(controllerURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid KUBESEAL_CONTROLLER_URL %q: must be an http(s) URL", controllerURL)
		}
	}

	autoFetchMethod := strings.ToLower(strings.TrimSpace(get("KUBESEAL_AUTOFETCH_METHOD", DefaultAutoFetchMethod)))
	if autoFetchMethod == "" {
		autoFetchMethod = DefaultAutoFetchMethod
	}
	switch autoFetchMethod {
	case "auto", "direct", "k8s-proxy":
	default:
		return nil, fmt.Errorf("invalid KUBESEAL_AUTOFETCH_METHOD %q: must be 'auto', 'direct', or 'k8s-proxy'", autoFetchMethod)
	}

	certFingerprint, err := normalizeFingerprint(get("KUBESEAL_CERT_FINGERPRINT", ""))
	if err != nil {
		return nil, fmt.Errorf("invalid KUBESEAL_CERT_FINGERPRINT: %w", err)
	}

	basicUser := get("BASIC_AUTH_USER", "")
	basicPass := get("BASIC_AUTH_PASSWORD", "")
	basicPassHash := strings.TrimSpace(get("BASIC_AUTH_PASSWORD_HASH", ""))
	if basicPass != "" && basicPassHash != "" {
		return nil, fmt.Errorf("BASIC_AUTH_PASSWORD and BASIC_AUTH_PASSWORD_HASH are mutually exclusive")
	}
	if basicUser == "" && (basicPass != "" || basicPassHash != "") {
		return nil, fmt.Errorf("BASIC_AUTH_USER must be set when BASIC_AUTH_PASSWORD or BASIC_AUTH_PASSWORD_HASH is set")
	}
	if basicUser != "" && basicPass == "" && basicPassHash == "" {
		return nil, fmt.Errorf("BASIC_AUTH_PASSWORD or BASIC_AUTH_PASSWORD_HASH must be set when BASIC_AUTH_USER is set")
	}
	if basicPassHash != "" {
		if _, err := auth.ParsePasswordHash(basicPassHash); err != nil {
			return nil, fmt.Errorf("invalid BASIC_AUTH_PASSWORD_HASH: %w", err)
		}
	}

	listenAddr := strings.TrimSpace(get("LISTEN_ADDR", DefaultListenAddr))
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}

	return &Config{
		ListenAddr:            listenAddr,
		BasePath:              basePath,
		LogLevel:              logLevel,
		LogFormat:             logFormat,
		OriginURL:             originURL,
		CORSOrigins:           corsOrigins,
		CertPath:              strings.TrimSpace(get("KUBESEAL_CERT", DefaultCertPath)),
		CertFingerprint:       certFingerprint,
		ClustersFile:          strings.TrimSpace(get("KUBESEAL_CLUSTERS_FILE", "")),
		AutoFetch:             autoFetch,
		AutoFetchMethod:       autoFetchMethod,
		ControllerName:        strings.TrimSpace(get("KUBESEAL_CONTROLLER_NAME", DefaultControllerName)),
		ControllerNamespace:   strings.TrimSpace(get("KUBESEAL_CONTROLLER_NAMESPACE", DefaultControllerNS)),
		ControllerPort:        controllerPort,
		ControllerURL:         controllerURL,
		CertRefreshInterval:   refreshInterval,
		MockEnabled:           mockEnabled,
		MockNamespaceCount:    mockNSCount,
		MaxBodyBytes:          maxBodyBytes,
		MaxFileSizeBytes:      maxFileBytes,
		DisplayName:           strings.TrimSpace(get("DISPLAY_NAME", "")),
		DefaultScope:          defaultScope,
		EnableNamespaceList:   enableNSList,
		EnableSealedSecretImp: enableSSImport,
		APIURL:                strings.TrimSpace(get("API_URL", "")),
		BasicAuthUser:         basicUser,
		BasicAuthPassword:     basicPass,
		BasicAuthPasswordHash: basicPassHash,
		Version:               version,
	}, nil
}

// ParseCORSOrigins extracts scheme://host[:port] from a comma-separated list of URLs.
// Non-absolute entries (such as empty strings or path-only values) are ignored.
func ParseCORSOrigins(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var origins []string
	seen := make(map[string]struct{})
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		u, err := url.Parse(part)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		origin := u.Scheme + "://" + u.Host
		if _, dup := seen[origin]; !dup {
			seen[origin] = struct{}{}
			origins = append(origins, origin)
		}
	}
	return origins
}

func normalizeBasePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return "/", nil
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("invalid BASE_PATH %q: must start with '/'", raw)
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/", nil
	}
	for seg := range strings.SplitSeq(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid BASE_PATH %q: empty or relative segment", raw)
		}
		for i := 0; i < len(seg); i++ {
			b := seg[i]
			ok := (b >= 'a' && b <= 'z') ||
				(b >= 'A' && b <= 'Z') ||
				(b >= '0' && b <= '9') ||
				b == '.' || b == '_' || b == '~' || b == '-'
			if !ok {
				return "", fmt.Errorf("invalid BASE_PATH %q: unsupported character %q", raw, b)
			}
		}
	}
	return p, nil
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "DEBUG":
		return slog.LevelDebug, nil
	case "INFO", "":
		return slog.LevelInfo, nil
	case "WARN", "WARNING":
		return slog.LevelWarn, nil
	case "ERROR":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid LOG_LEVEL %q: must be DEBUG, INFO, WARN, or ERROR", raw)
	}
}

func parseBoolEnv(lookup func(string) (string, bool), key string, def bool) (bool, error) {
	v, ok := lookup(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean for %s: %q", key, v)
	}
}

func parseIntEnv(lookup func(string) (string, bool), key string, def int) (int, error) {
	v, ok := lookup(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("invalid integer for %s: %q", key, v)
	}
	return n, nil
}

func parseInt64Env(lookup func(string) (string, bool), key string, def int64) (int64, error) {
	v, ok := lookup(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid integer for %s: %q", key, v)
	}
	return n, nil
}

func parseDurationEnv(lookup func(string) (string, bool), key string, def time.Duration) (time.Duration, error) {
	v, ok := lookup(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	s := strings.TrimSpace(v)
	if s == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration for %s: %q", key, v)
	}
	return d, nil
}

// normalizeFingerprint normalizes an optional SHA-256 fingerprint (64 hex chars, with or without colons)
// into uppercase colon-separated form (AA:BB:...) matching crypto.CertInfo.Fingerprint.
func normalizeFingerprint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	// Accept optional "SHA256:" or "sha256=" prefixes (e.g. copied from openssl output).
	upper := strings.ToUpper(s)
	upper = strings.TrimPrefix(upper, "SHA256 FINGERPRINT=")
	upper = strings.TrimPrefix(upper, "SHA256:")
	upper = strings.TrimSpace(upper)

	var hexOnly strings.Builder
	hexOnly.Grow(64)
	for i := 0; i < len(upper); i++ {
		c := upper[i]
		if c == ':' || c == ' ' {
			continue
		}
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') {
			hexOnly.WriteByte(c)
			continue
		}
		return "", fmt.Errorf("unexpected character %q in SHA-256 fingerprint", c)
	}
	h := hexOnly.String()
	if len(h) != 64 {
		return "", fmt.Errorf("expected 64 hex characters (SHA-256), got %d", len(h))
	}
	var out strings.Builder
	out.Grow(64 + 31)
	for i := 0; i < 64; i += 2 {
		if i > 0 {
			out.WriteByte(':')
		}
		out.WriteString(h[i : i+2])
	}
	return out.String(), nil
}
