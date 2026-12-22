{{- define "kubeseal-webgui.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "kubeseal-webgui.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "kubeseal-webgui.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "kubeseal-webgui.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kubeseal-webgui.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "kubeseal-webgui.labels" -}}
helm.sh/chart: {{ include "kubeseal-webgui.chart" . }}
{{ include "kubeseal-webgui.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "kubeseal-webgui.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "kubeseal-webgui.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "kubeseal-webgui.needsClusterRole" -}}
{{- if and .Values.rbac.create (or .Values.enableNamespaceListing .Values.enableExistingSealedSecretLoading) -}}
true
{{- end -}}
{{- end -}}

{{- define "kubeseal-webgui.validateDefaultScope" -}}
{{- $scope := .Values.defaultScope | default "strict" -}}
{{- if not (has $scope (list "strict" "namespace-wide" "cluster-wide")) -}}
{{- fail (printf "Invalid defaultScope %q: must be 'strict', 'namespace-wide', or 'cluster-wide'" $scope) -}}
{{- end -}}
{{- $scope -}}
{{- end -}}

{{- define "kubeseal-webgui.validateAutoFetchMethod" -}}
{{- $method := .Values.sealedSecrets.autoFetchMethod | default "auto" -}}
{{- if not (has $method (list "auto" "direct" "k8s-proxy")) -}}
{{- fail (printf "Invalid sealedSecrets.autoFetchMethod %q: must be 'auto', 'direct', or 'k8s-proxy'" $method) -}}
{{- end -}}
{{- $method -}}
{{- end -}}

{{- define "kubeseal-webgui.automountToken" -}}
{{- $mode := .Values.serviceAccount.automountServiceAccountToken -}}
{{- if kindIs "bool" $mode -}}
{{- $mode -}}
{{- else -}}
{{- $method := .Values.sealedSecrets.autoFetchMethod | default "auto" -}}
{{- $needsK8sForCert := and .Values.sealedSecrets.autoFetchCert (ne $method "direct") (empty .Values.sealedSecrets.controllerUrl) -}}
{{- if or .Values.enableNamespaceListing .Values.enableExistingSealedSecretLoading $needsK8sForCert -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "kubeseal-webgui.validateClusters" -}}
{{- $certs := .Values.sealedSecrets.certs -}}
{{- if $certs -}}
{{- $seen := dict -}}
{{- $inCluster := 0 -}}
{{- range $i, $c := $certs -}}
  {{- if not (kindIs "string" $c.name) -}}
    {{- fail (printf "sealedSecrets.certs[%d]: 'name' must be a string" $i) -}}
  {{- end -}}
  {{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" $c.name) -}}
    {{- fail (printf "sealedSecrets.certs[%d]: invalid cluster name %q (must be a lowercase DNS label)" $i $c.name) -}}
  {{- end -}}
  {{- if hasKey $seen $c.name -}}
    {{- fail (printf "sealedSecrets.certs: duplicate cluster name %q" $c.name) -}}
  {{- end -}}
  {{- $_ := set $seen $c.name true -}}
  {{- if $c.inCluster -}}
    {{- $inCluster = add $inCluster 1 -}}
    {{- if and (not $.Values.sealedSecrets.autoFetchCert) (not $c.cert) -}}
      {{- fail (printf "sealedSecrets.certs[%d] (%s): 'cert' is required when autoFetchCert is false" $i $c.name) -}}
    {{- end -}}
  {{- else -}}
    {{- if not $c.cert -}}
      {{- fail (printf "sealedSecrets.certs[%d] (%s): 'cert' is required for external clusters" $i $c.name) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if gt $inCluster 1 -}}
  {{- fail "sealedSecrets.certs: at most one cluster may set inCluster=true" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "kubeseal-webgui.clustersJson" -}}
{{- $list := list -}}
{{- range .Values.sealedSecrets.certs -}}
  {{- $item := dict "name" .name "inCluster" (default false .inCluster) -}}
  {{- if .cert -}}
    {{- $_ := set $item "cert" (printf "/kubeseal-webgui/clusters/%s.pem" .name) -}}
  {{- end -}}
  {{- $list = append $list $item -}}
{{- end -}}
{{- $list | toJson -}}
{{- end -}}
