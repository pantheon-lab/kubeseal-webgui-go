# kubeseal-webgui Helm Chart

Deploy `kubeseal-webgui-go` as a hardened, single-container scratch pod.

## Quickstart

### From OCI registry (GHCR)

```bash
helm install kubeseal-webgui \
  oci://ghcr.io/pantheon-lab/kubeseal-webgui-go/charts/kubeseal-webgui \
  --namespace kubeseal-webgui \
  --create-namespace \
  --set displayName="my-cluster" \
  --set sealedSecrets.autoFetchCert=true \
  --set sealedSecrets.controllerName=sealed-secrets-controller \
  --set sealedSecrets.controllerNamespace=kube-system
```

### From local chart

```bash
helm upgrade --install kubeseal-webgui ./chart/kubeseal-webgui \
  --namespace kubeseal-webgui \
  --create-namespace
```

## Key Values

| Value | Default | Description |
|---|---|---|
| `image.repository` | `ghcr.io/pantheon-lab/kubeseal-webgui-go` | Container image repository |
| `image.tag` | `""` (`Chart.appVersion`) | Container image tag |
| `displayName` | `""` | Cluster label displayed in the UI header |
| `defaultScope` | `strict` | Initial scope (`strict`, `namespace-wide`, `cluster-wide`) |
| `enableNamespaceListing` | `true` | Populate namespace picker from cluster (`list namespaces` RBAC) |
| `enableExistingSealedSecretLoading` | `false` | Allow importing key names from existing `SealedSecret` objects |
| `sealedSecrets.autoFetchCert` | `true` | Fetch controller public certificate in-memory on startup |
| `sealedSecrets.autoFetchMethod` | `auto` | Auto-fetch transport: `auto`, `direct`, or `k8s-proxy` |
| `sealedSecrets.certFingerprint` | `""` | Optional expected SHA-256 certificate fingerprint pin |
| `sealedSecrets.controllerName` | `sealed-secrets-controller` | Sealed Secrets controller Service name |
| `sealedSecrets.controllerNamespace` | `kube-system` | Sealed Secrets controller namespace |
| `sealedSecrets.controllerPort` | `8080` | Sealed Secrets controller HTTP port |
| `sealedSecrets.certRefreshInterval` | `1h` | Periodic certificate refresh interval (`0` to disable) |
| `sealedSecrets.cert` | `""` | Inline PEM certificate when `autoFetchCert=false` |
| `sealedSecrets.certs` | `[]` | Multi-cluster list (`name`, `cert`, optional `inCluster: true`) |
| `serviceAccount.automountServiceAccountToken` | `auto` | Automatically `false` when no Kubernetes API access is needed (or explicit `true`/`false`) |
| `basicAuth.enabled` | `false` | Enable built-in HTTP Basic Auth (`existingSecret` OR `username` + PBKDF2 `passwordHash`) |
| `ingress.enabled` | `false` | Create a Kubernetes `Ingress` |
| `route.enabled` | `false` | Create an OpenShift `Route` |
| `rbac.create` | `true` | Create least-privilege `ClusterRole` / `ClusterRoleBinding` |
| `rbac.createServiceProxyRole` | `false` | Create namespaced `Role` for `services/proxy` fallback in `controllerNamespace` |
