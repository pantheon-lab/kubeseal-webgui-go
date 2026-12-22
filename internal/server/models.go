package server

// SealRequest mirrors the upstream POST /secrets JSON contract for drop-in compatibility.
type SealRequest struct {
	Name      string        `json:"secret"`
	Namespace string        `json:"namespace"`
	Cluster   string        `json:"cluster,omitempty"`
	Scope     string        `json:"scope,omitempty"`
	Secrets   []SecretEntry `json:"secrets"`
}

// SecretEntry carries one secret key and either a base64-encoded UTF-8 `value` or arbitrary base64 `file`.
type SecretEntry struct {
	Key   string  `json:"key"`
	Value *string `json:"value,omitempty"`
	File  *string `json:"file,omitempty"`
}

// KeyValuePair is one sealed key-value entry returned by POST /secrets.
type KeyValuePair struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// APIConfigResponse is returned by GET /config.
type APIConfigResponse struct {
	KubesealVersion string `json:"kubesealVersion"`
	Engine          string `json:"engine"`
	Version         string `json:"version"`
}

// UIConfigResponse is dynamically served at GET /config.json for the embedded web UI.
type UIConfigResponse struct {
	APIURL                            string `json:"api_url"`
	DisplayName                       string `json:"display_name"`
	EnableExistingSealedSecretLoading bool   `json:"enable_existing_sealed_secret_loading"`
	DefaultScope                      string `json:"default_scope"`
	EnableNamespaceListing            bool   `json:"enable_namespace_listing"`
	MultipleClusters                  bool   `json:"multiple_clusters"`
	MaxFileSizeBytes                  int64  `json:"max_file_size_bytes"`
	AppVersion                        string `json:"app_version"`
	Engine                            string `json:"engine"`
}

// ErrorResponse is the standard JSON error envelope (compatible with FastAPI's `detail` field).
type ErrorResponse struct {
	Detail    string `json:"detail"`
	RequestID string `json:"requestId,omitempty"`
}
