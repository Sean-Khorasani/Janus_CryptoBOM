This Helm chart deploys Janus CryptoBOM on Kubernetes.

## Quick Start

### Prerequisites
- Kubernetes 1.19+
- Helm 3.2+
- PV provisioner for persistent storage (if using bundled PostgreSQL)

### Linux Validation

Run the chart validation from the repository root:

```bash
./scripts/verify-helm-linux.sh
```

The script always checks Linux runtime, volume, port, and configuration
invariants. When Helm is installed, it also runs `helm lint` and renders the
default, agent-disabled, ephemeral-PostgreSQL, and external-database variants.

### Installing the Chart

```bash
# Add the Helm repository (if available) or install from local path
helm install janus ./deploy/helm/janus

# For a production deployment with custom values:
helm install janus ./deploy/helm/janus -f my-values.yaml
```

### Configuration

The following table lists common configurable parameters:

| Parameter | Description | Default |
|-----------|-------------|---------|
| `replicaCount` | Number of server replicas | `1` |
| `image.repository` | Server image repository | `janus-cbom/server` |
| `image.tag` | Server image tag | chart/release version (`Chart.AppVersion`) |
| `image.agent.repository` | Agent image repository | `janus-cbom/agent` |
| `image.agent.tag` | Agent image tag | chart/release version (`Chart.AppVersion`) |
| `autoscaling.enabled` | Create a CPU-based HPA for server pods | `false` |
| `autoscaling.minReplicas` / `maxReplicas` | HPA bounds | `2` / `10` |
| `backup.enabled` | Create a scheduled `pg_dump` CronJob | `false` |
| `backup.schedule` | Cron schedule for dumps | `0 2 * * *` |
| `backup.retentionDays` | Delete dumps older than N days | `7` |
| `backup.storage.enabled` | Persist dumps on a PVC (else emptyDir) | `true` |
| `tls.enabled` | Mount an existing TLS Secret into the server | `false` |
| `tls.secretName` | Existing Secret with certificate/key (required when enabled) | `""` |
| `tls.clientCA.enabled` | Also mount a client CA key for mTLS | `false` |
| `server.port` | HTTP API port | `8080` |
| `server.grpcPort` | gRPC telemetry port | `9443` |
| `server.logLevel` | Log level (debug/info/warn/error) | `info` |
| `server.disableAuth` | Disable authentication (dev only) | `false` |
| `postgresql.enabled` | Deploy bundled PostgreSQL | `true` |
| `postgresql.persistence.enabled` | Persist bundled PostgreSQL data | `true` |
| `postgresql.persistence.size` | PostgreSQL volume size | `10Gi` |
| `ingress.enabled` | Enable ingress | `false` |

The server root filesystem remains read-only. Writable temporary files and
runtime policy updates use pod-local `emptyDir` volumes. Agent state is also
pod-local; redeploying or rescheduling an agent recreates its local state.

### Using External PostgreSQL

When using an external PostgreSQL instance:

```yaml
postgresql:
  enabled: false

externalDatabase:
  host: my-postgres.example.com
  port: 5432
  database: janus
  username: janus
  password: secure-password
  sslmode: require
```

### Secrets

Login and signing are fail-closed: the chart requires non-empty
`secrets.commandSigningKey`, `secrets.jwtSecret`, `auth.adminPassword`, and a
PostgreSQL password (bundled or external). For production prefer an existing
Kubernetes `Secret` (managed by External Secrets/Vault/Sealed Secrets) to avoid
putting secret values in Helm release storage:

```yaml
secrets:
  existingSecret: janus-prod-secrets   # keys: commandSigningKey, jwtSecret,
                                        # databaseUrl, adminPassword, hsmModulePath,
                                        # hsmPin, hsmSlot, postgresPassword (if bundled DB)
```

Or provide values directly for evaluation:

```bash
helm install janus ./deploy/helm/janus \
  --set secrets.commandSigningKey="<32-byte-hex-key>" \
  --set secrets.jwtSecret="<jwt-secret>" \
  --set auth.adminPassword="<strong-password>" \
  --set postgresql.auth.password="<strong-db-password>"
```

Optional: `auth.operatorPassword`, `auth.viewerPassword`, `server.hsm.mode=pkcs11`
with `secrets.hsmModulePath`/`hsmPin`/`hsmSlot`, and `networkPolicy.enabled=true`.
Server replicas >= 2 get a PodDisruptionBudget automatically when enabled.

### Autoscaling, TLS and backups

```yaml
# HPA scales the server deployment on CPU (replicaCount still sets initial/static pods)
autoscaling:
  enabled: true
  minReplicas: 2
  maxReplicas: 10

# Mount an operator-managed TLS Secret; chart fails closed without secretName.
tls:
  enabled: true
  secretName: janus-prod-tls   # keys: tls.crt, tls.key (default names)
  requireTLS: true
  clientCA:
    enabled: true
    key: ca.crt                # optional mTLS client CA

# Scheduled logical dump using the databaseUrl secret key; mount a PVC and
# adjust backup.podSecurityContext if your PostgreSQL image uses another UID.
backup:
  enabled: true
  schedule: "0 2 * * *"
  retentionDays: 7
  storage:
    enabled: true
    size: 20Gi
```

The backup CronJob writes custom-format dumps (`pg_dump --format=custom`) to
`/backups` on its PVC and deletes dumps older than `retentionDays`; copy or
archive them off-cluster for real disaster recovery. TLS secret keys are
mounted read-only at `/run/janus-tls`; agents must also be configured with the
matching CA/certificate values when mTLS is enabled.

### Uninstalling

```bash
helm uninstall janus
```

This will NOT delete PVCs by default. To delete PVCs:

```bash
kubectl delete pvc -l app.kubernetes.io/instance=janus
```
