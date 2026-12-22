package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pantheon-lab/kubeseal-webgui-go/internal/cluster"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/config"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/crypto"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/k8s"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/validation"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/web"
)

const requestIDHeader = "X-Request-ID"

type ctxKeyRequestID struct{}

// Server serves both the REST API and the embedded zero-dependency web UI from one binary.
type Server struct {
	cfg        *config.Config
	store      *cluster.Store
	k8sClient  k8s.Resolver
	logger     *slog.Logger
	handler    http.Handler
	cspHeader  string
	corsOrigin map[string]struct{}
}

// New constructs the HTTP server handler with all routes and security middleware.
func New(cfg *config.Config, store *cluster.Store, k8sClient k8s.Resolver, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	staticFS, err := fs.Sub(web.Assets, "static")
	if err != nil {
		return nil, fmt.Errorf("load embedded web assets: %w", err)
	}

	corsMap := make(map[string]struct{}, len(cfg.CORSOrigins))
	connectSrc := "'self'"
	for _, o := range cfg.CORSOrigins {
		corsMap[o] = struct{}{}
		connectSrc += " " + o
	}

	s := &Server{
		cfg:        cfg,
		store:      store,
		k8sClient:  k8sClient,
		logger:     logger,
		corsOrigin: corsMap,
		cspHeader: "default-src 'self'; " +
			"script-src 'self'; " +
			"style-src 'self'; " +
			"img-src 'self' data:; " +
			"font-src 'self'; " +
			"connect-src " + connectSrc + "; " +
			"frame-ancestors 'none'; " +
			"base-uri 'self'; " +
			"form-action 'self'",
	}

	appMux := http.NewServeMux()
	// Health & readiness
	appMux.HandleFunc("GET /healthz", s.handleHealthz)
	appMux.HandleFunc("GET /readyz", s.handleReadyz)
	// API endpoints (drop-in compatible with Jaydee94/kubeseal-webgui)
	appMux.HandleFunc("GET /config", s.handleAPIConfig)
	appMux.HandleFunc("GET /config.json", s.handleUIConfig)
	appMux.HandleFunc("GET /clusters", s.handleListClusters)
	appMux.HandleFunc("GET /namespaces", s.handleListNamespaces)
	appMux.HandleFunc("GET /sealed-secrets/{namespace}", s.handleListSealedSecrets)
	appMux.HandleFunc("POST /secrets", s.handleSealSecrets)

	// Embedded UI static files
	appMux.Handle("GET /", s.uiHandler(staticFS))

	var routed http.Handler = appMux
	if cfg.BasePath != "/" {
		rootMux := http.NewServeMux()
		// Keep root health probes reachable regardless of BASE_PATH so kubelet probes never break.
		rootMux.HandleFunc("GET /healthz", s.handleHealthz)
		rootMux.HandleFunc("GET /readyz", s.handleReadyz)
		rootMux.HandleFunc("GET "+cfg.BasePath, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, cfg.BasePath+"/", http.StatusMovedPermanently)
		})
		rootMux.Handle(cfg.BasePath+"/", http.StripPrefix(cfg.BasePath, appMux))
		routed = rootMux
	}

	// Outermost -> innermost: recover -> requestID -> accessLog -> securityHeaders -> cors -> basicAuth -> router
	h := s.basicAuthMiddleware(routed)
	h = s.corsMiddleware(h)
	h = s.securityHeadersMiddleware(h)
	h = s.accessLogMiddleware(h)
	h = s.requestIDMiddleware(h)
	h = s.recoverMiddleware(h)

	s.handler = h
	return s, nil
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) uiHandler(staticFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(staticFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/" || p == "/index.html" {
			data, err := fs.ReadFile(staticFS, "index.html")
			if err != nil {
				s.writeError(w, r, http.StatusInternalServerError, "Failed to load UI")
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
			return
		}
		clean := strings.TrimPrefix(p, "/")
		if clean == "" || strings.Contains(clean, "..") {
			http.NotFound(w, r)
			return
		}
		if _, err := fs.Stat(staticFS, clean); err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if !s.store.Ready() {
		s.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not ready"})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ready",
		"clusters": s.store.Count(),
	})
}

func (s *Server) handleAPIConfig(w http.ResponseWriter, r *http.Request) {
	ver := s.cfg.Version
	if ver == "" {
		ver = "dev"
	}
	s.writeJSON(w, http.StatusOK, APIConfigResponse{
		KubesealVersion: "native-go " + ver,
		Engine:          "native-go",
		Version:         ver,
	})
}

func (s *Server) handleUIConfig(w http.ResponseWriter, r *http.Request) {
	ver := s.cfg.Version
	if ver == "" {
		ver = "dev"
	}
	s.writeJSON(w, http.StatusOK, UIConfigResponse{
		APIURL:                            s.cfg.APIURL,
		DisplayName:                       s.cfg.DisplayName,
		EnableExistingSealedSecretLoading: s.cfg.EnableSealedSecretImp,
		DefaultScope:                      string(s.cfg.DefaultScope),
		EnableNamespaceListing:            s.cfg.EnableNamespaceList,
		MultipleClusters:                  s.store.IsMultiCluster(),
		MaxFileSizeBytes:                  s.cfg.MaxFileSizeBytes,
		AppVersion:                        ver,
		Engine:                            "native-go",
	})
}

func (s *Server) handleListClusters(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, s.store.List())
}

func (s *Server) handleListNamespaces(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.EnableNamespaceList {
		s.writeError(w, r, http.StatusForbidden, "Namespace listing is disabled.")
		return
	}
	if s.k8sClient == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "Kubernetes client is not configured.")
		return
	}
	namespaces, err := s.k8sClient.ListNamespaces(r.Context())
	if err != nil {
		s.logger.Error("failed to list namespaces from cluster",
			"request_id", getRequestID(r.Context()),
			"error", err,
		)
		s.writeError(w, r, http.StatusInternalServerError, "Can't get namespaces from cluster.")
		return
	}
	s.writeJSON(w, http.StatusOK, namespaces)
}

func (s *Server) handleListSealedSecrets(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.EnableSealedSecretImp {
		s.writeError(w, r, http.StatusForbidden, "Existing SealedSecret import is disabled.")
		return
	}
	namespace := r.PathValue("namespace")
	if err := validation.ValidateNamespace(namespace); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "Invalid namespace name.")
		return
	}
	if s.k8sClient == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "Kubernetes client is not configured.")
		return
	}
	items, err := s.k8sClient.ListSealedSecrets(r.Context(), namespace)
	if err != nil {
		s.logger.Error("failed to list SealedSecrets from cluster",
			"request_id", getRequestID(r.Context()),
			"namespace", validation.SanitizeLogValue(namespace),
			"error", err,
		)
		s.writeError(w, r, http.StatusInternalServerError, "Can't get SealedSecrets from cluster.")
		return
	}
	s.writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleSealSecrets(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	reqID := getRequestID(r.Context())

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var req SealRequest
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.logger.Warn("rejected oversized sealing request", "request_id", reqID, "limit", maxErr.Limit)
			s.writeError(w, r, http.StatusRequestEntityTooLarge, "Request body exceeds maximum allowed size.")
			return
		}
		// Never log raw JSON decode details that might echo a cleartext secret field.
		s.logger.Warn("rejected malformed sealing request JSON", "request_id", reqID)
		s.writeError(w, r, http.StatusBadRequest, "Invalid JSON request payload.")
		return
	}
	// Reject trailing garbage after the JSON object.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		s.logger.Warn("rejected request with trailing JSON tokens", "request_id", reqID)
		s.writeError(w, r, http.StatusBadRequest, "Invalid JSON request payload.")
		return
	}

	if len(req.Secrets) == 0 {
		s.writeError(w, r, http.StatusBadRequest, "At least one secret entry is required.")
		return
	}

	scope, err := crypto.ParseScope(req.Scope)
	if err != nil {
		s.logger.Warn("rejected sealing request with invalid scope",
			"request_id", reqID,
			"scope", validation.SanitizeLogValue(req.Scope),
		)
		s.writeError(w, r, http.StatusBadRequest, "Invalid data for sealing secrets: "+err.Error())
		return
	}

	label, err := scope.Label(req.Namespace, req.Name)
	if err != nil {
		s.logger.Warn("rejected sealing request with invalid metadata",
			"request_id", reqID,
			"name", validation.SanitizeLogValue(req.Name),
			"namespace", validation.SanitizeLogValue(req.Namespace),
			"scope", string(scope),
			"reason", err.Error(),
		)
		s.writeError(w, r, http.StatusBadRequest, "Invalid data for sealing secrets: "+err.Error())
		return
	}

	targetCluster, err := s.store.Get(req.Cluster)
	if err != nil {
		s.logger.Warn("rejected sealing request with unknown cluster",
			"request_id", reqID,
			"cluster", validation.SanitizeLogValue(req.Cluster),
		)
		s.writeError(w, r, http.StatusBadRequest, "Invalid data for sealing secrets: "+err.Error())
		return
	}
	if targetCluster.Cert == nil || targetCluster.Cert.PublicKey == nil {
		s.logger.Error("target cluster has no loaded certificate",
			"request_id", reqID,
			"cluster", targetCluster.Name,
		)
		s.writeError(w, r, http.StatusInternalServerError, "Target cluster certificate is unavailable.")
		return
	}

	// Validate all keys and check duplicates before encrypting.
	seenKeys := make(map[string]struct{}, len(req.Secrets))
	for _, entry := range req.Secrets {
		if err := validation.ValidateSecretKey(entry.Key); err != nil {
			s.writeError(w, r, http.StatusBadRequest, "Invalid data for sealing secrets: "+err.Error())
			return
		}
		if _, dup := seenKeys[entry.Key]; dup {
			s.writeError(w, r, http.StatusBadRequest, fmt.Sprintf("Duplicate secret key %s.", validation.SanitizeLogValue(entry.Key)))
			return
		}
		seenKeys[entry.Key] = struct{}{}

		if (entry.Value == nil && entry.File == nil) || (entry.Value != nil && entry.File != nil) {
			s.writeError(w, r, http.StatusBadRequest, fmt.Sprintf("Secret key %s must set exactly one of 'value' or 'file'.", validation.SanitizeLogValue(entry.Key)))
			return
		}
	}

	sealed := make([]KeyValuePair, 0, len(req.Secrets))
	keyNames := make([]string, 0, len(req.Secrets))

	for _, entry := range req.Secrets {
		cleartext, err := decodeEntryCleartext(entry, s.cfg.MaxFileSizeBytes)
		if err != nil {
			s.logger.Warn("rejected sealing request with invalid entry encoding",
				"request_id", reqID,
				"key", validation.SanitizeLogValue(entry.Key),
				"reason", err.Error(),
			)
			s.writeError(w, r, http.StatusBadRequest, "Invalid data for sealing secrets: "+err.Error())
			return
		}
		encrypted, sealErr := crypto.HybridEncrypt(rand.Reader, targetCluster.Cert.PublicKey, cleartext, label)
		// Immediately wipe cleartext bytes from memory after sealing.
		clear(cleartext)

		if sealErr != nil {
			s.logger.Error("failed to seal secret entry",
				"request_id", reqID,
				"name", validation.SanitizeLogValue(req.Name),
				"namespace", validation.SanitizeLogValue(req.Namespace),
				"cluster", targetCluster.Name,
				"scope", string(scope),
				"error", sealErr,
			)
			s.writeError(w, r, http.StatusInternalServerError, "Failed to seal secrets. See server logs for details.")
			return
		}
		sealed = append(sealed, KeyValuePair{
			Key:   entry.Key,
			Value: encrypted,
		})
		keyNames = append(keyNames, entry.Key)
	}

	// Only metadata is ever logged; never log secret values.
	s.logger.Info("sealed secret",
		"request_id", reqID,
		"cluster", targetCluster.Name,
		"namespace", validation.SanitizeLogValue(req.Namespace),
		"name", validation.SanitizeLogValue(req.Name),
		"scope", string(scope),
		"key_count", len(sealed),
		"keys", keyNames,
		"duration_ms", time.Since(started).Milliseconds(),
	)

	s.writeJSON(w, http.StatusOK, sealed)
}

// decodeEntryCleartext decodes base64 value (must be valid UTF-8) or file (arbitrary binary bytes).
// Error messages never quote any part of the secret content.
func decodeEntryCleartext(entry SecretEntry, maxFileBytes int64) ([]byte, error) {
	if entry.Value != nil {
		raw, err := base64.StdEncoding.DecodeString(*entry.Value)
		if err != nil {
			return nil, fmt.Errorf("key %s value is not valid base64", validation.SanitizeLogValue(entry.Key))
		}
		if int64(len(raw)) > maxFileBytes {
			clear(raw)
			return nil, fmt.Errorf("key %s value exceeds maximum size of %d bytes", validation.SanitizeLogValue(entry.Key), maxFileBytes)
		}
		if !utf8.Valid(raw) {
			clear(raw)
			return nil, fmt.Errorf("key %s value is not valid UTF-8", validation.SanitizeLogValue(entry.Key))
		}
		return raw, nil
	}
	raw, err := base64.StdEncoding.DecodeString(*entry.File)
	if err != nil {
		return nil, fmt.Errorf("key %s file is not valid base64", validation.SanitizeLogValue(entry.Key))
	}
	if int64(len(raw)) > maxFileBytes {
		clear(raw)
		return nil, fmt.Errorf("key %s file exceeds maximum size of %d bytes", validation.SanitizeLogValue(entry.Key), maxFileBytes)
	}
	return raw, nil
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, status int, detail string) {
	s.writeJSON(w, status, ErrorResponse{
		Detail:    detail,
		RequestID: getRequestID(r.Context()),
	})
}

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Error("panic recovered in HTTP handler",
					"request_id", getRequestID(r.Context()),
					"method", r.Method,
					"path", r.URL.Path,
				)
				s.writeError(w, r, http.StatusInternalServerError, "Internal server error.")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get(requestIDHeader)
		if !validation.IsValidRequestID(reqID) {
			reqID = generateRequestID()
		}
		w.Header().Set(requestIDHeader, reqID)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID{}, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += n
	return n, err
}

func (s *Server) isHealthProbePath(path string) bool {
	if path == "/healthz" || path == "/readyz" {
		return true
	}
	if s.cfg.BasePath != "" && s.cfg.BasePath != "/" {
		if path == s.cfg.BasePath+"/healthz" || path == s.cfg.BasePath+"/readyz" {
			return true
		}
	}
	return false
}

func (s *Server) accessLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		// Suppress noisy successful healthcheck probes (exact paths only).
		if r.Method == http.MethodGet &&
			s.isHealthProbePath(r.URL.Path) &&
			rec.status >= 200 && rec.status < 300 {
			return
		}

		s.logger.Info("http request",
			"request_id", getRequestID(r.Context()),
			"method", r.Method,
			"path", validation.SanitizeLogValue(r.URL.Path),
			"status", rec.status,
			"bytes", rec.bytes,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", s.cspHeader)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	if len(s.corsOrigin) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if _, allowed := s.corsOrigin[origin]; allowed {
				h := w.Header()
				h.Set("Access-Control-Allow-Origin", origin)
				h.Add("Vary", "Origin")
				h.Set("Access-Control-Allow-Credentials", "true")
				h.Set("Access-Control-Expose-Headers", requestIDHeader)
				h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, "+requestIDHeader)

				if r.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) basicAuthMiddleware(next http.Handler) http.Handler {
	if s.cfg.BasicAuthUser == "" {
		return next
	}
	// Compare fixed-length SHA-256 digests in constant time so credential length is not leaked.
	wantUserHash := sha256.Sum256([]byte(s.cfg.BasicAuthUser))
	wantPassHash := sha256.Sum256([]byte(s.cfg.BasicAuthPassword))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow exact kubelet probe endpoints without credentials.
		if r.Method == http.MethodGet && s.isHealthProbePath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		user, pass, ok := r.BasicAuth()
		gotUserHash := sha256.Sum256([]byte(user))
		gotPassHash := sha256.Sum256([]byte(pass))
		userMatch := subtle.ConstantTimeCompare(gotUserHash[:], wantUserHash[:]) == 1
		passMatch := subtle.ConstantTimeCompare(gotPassHash[:], wantPassHash[:]) == 1
		if !ok || !userMatch || !passMatch {
			w.Header().Set("WWW-Authenticate", `Basic realm="kubeseal-webgui"`)
			s.writeError(w, r, http.StatusUnauthorized, "Authentication required.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func getRequestID(ctx context.Context) string {
	if id, ok := ctx.Value(ctxKeyRequestID{}).(string); ok && id != "" {
		return id
	}
	return "-"
}

func generateRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
