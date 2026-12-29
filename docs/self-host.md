# Self-hosting: Helm, Compose, Air-Gap, FIPS, and Enterprise Identity

> **Status: Design (Slice S0)** — Hub task `#3006` (parent Epic `#2996`).
> Grounded on `origin/main` (`8716146e`). Implementation slices `S1`–`S6`
> begin once the upfront decisions (`D-1`–`D-4`) are confirmed.

This document specifies the production self-hosting deliverables for `ua-rust`:
a Kubernetes Helm chart, composable Docker Compose override files, a
zero-network air-gap bundle with the pinned embedding model included, a FIPS
TLS build (`rustls` on `aws-lc-rs` FIPS), and the boundary for enterprise
identity and provisioning (OIDC profiles, SAML 2.0, and SCIM 2.0).

All deployment templates and examples use neutral placeholders (`hub.example.com`,
`replace-with-your-bucket`, `operator`, `builder-1`) and preserve the security
boundaries documented in [SECURITY.md](../SECURITY.md) and
[docs/operations.md](operations.md).

---

## Upfront operator / maintainer decisions (`D-1`–`D-4`)

Resolve these four decisions before starting slices `S2`–`S5`:

| ID | Decision | Options | Default recommendation | Blocks |
|---|---|---|---|---|
| **D-1** | **FIPS validation scope & Linux target** | **(A)** Ship **TLS backed by a FIPS 140-3 validated module** (`rustls` on `aws-lc-rs/fips` CMVP module, glibc Linux target) in Q2 `S4`, with a tracked follow-up task to migrate non-TLS primitives (`sha2`, `aes-gcm`, `hmac`, `ed25519-dalek`, cookie AEAD) before claiming full FIPS 140-3 application mode. **(B)** Block `S4` until every workspace crypto primitive runs inside the CMVP boundary. **(C)** FIPS-compatible (`aws-lc-rs` without CMVP `fips` self-test) only. | **(A)** Ship verified FIPS-module TLS (`aws-lc-rs/fips` + startup `fips() == true` assertion) on pinned Debian/glibc Linux in `S4`; document the exact CMVP boundary honestly and never claim full FIPS 140-3 mode until the tracked non-TLS primitive migration closes. Avoid static musl for `aws-lc-fips-sys` due to CMVP module build/integrity constraints. | `S4` |
| **D-2** | **Helm backup & replication default + encryption responsibility** | **(A)** Litestream continuous WAL sidecar opt-in (`litestream.enabled: false`), scheduled `ua backup --dir` opt-in (`backup.enabled: false`), with chart validation refusing plaintext offsite replication unless the operator explicitly acknowledges bucket SSE-KMS or configures client-side `age` encryption. **(B)** Enable Litestream by default (requires object-storage credentials at install time). | **(A)** Keep both opt-in at chart install so air-gapped or local evaluations start cleanly, provide a hardened `values-prod.yaml` enabling Litestream (with mandatory SSE-KMS / CSE acknowledgement) plus periodic verified `ua backup --dir` snapshots, and require out-of-band backup of `UA_MANAGED_SECRET_KEY`. | `S2` |
| **D-3** | **SAML 2.0 relying-party architecture** | **(A)** OIDC-first in Q2 (`S5a` building on `#3007`) + native in-hub Rust SAML 2.0 SP (`S5b`) as a dedicated, isolated slice with strict XMLDSig/XSW test corpus. **(B)** OIDC-only inside `ua-server`; support SAML 2.0 strictly via a documented external SAML-to-OIDC broker (Dex / Keycloak) so XML parsing stays out of the hub binary. | **(A)** with `S5a` (Enterprise OIDC) shipping first and `S5b` gated on selecting an audited XMLDSig/SAML Rust crate (or falling back to **(B)** if no crate meets security review criteria). | `S5b` |
| **D-4** | **Helm chart hosting & release distribution** | **(A)** Publish the Helm chart as an OCI artifact on GHCR alongside the container image (`oci://ghcr.io/<org>/charts/ua-hub`) and include the signed `.tgz` inside the air-gap bundle. **(B)** Host a separate `helm-charts` GitHub Pages repository. | **(A)** OCI chart on GHCR, version-locked with `ua` releases and signed with cosign alongside the container image (`#2999`), plus `.tgz` vendored in the air-gap bundle. | `S2`, `S3` |

---

## 1. Baseline & alignment (`main` at `8716146e`)

Self-hosting builds directly on the existing hardened control-plane-only
container and operational invariants:

- **Control-plane-only container (`deploy/docker/Dockerfile:1-55`,
  `deploy/docker/compose.yaml:1-46`):** multi-stage build (`rust:1.100.1-trixie`,
  the toolchain CI pins; the workspace MSRV is Rust 1.99
  → `debian:trixie-slim`) carrying only `/usr/local/bin/ua`, `ca-certificates`,
  `curl`, and `tini`. No `git`, coding-agent harnesses, or language toolchains
  are installed; executors run on separate hosts as registered nodes
  ([docs/nodes.md](nodes.md)).
  - Process hardening: non-root `uid/gid 10001` (`ua:ua`), `read_only: true`,
    `/tmp` tmpfs (`rw,noexec,nosuid,size=64m`), `cap_drop: [ALL]`,
    `no-new-privileges: true`, `/usr/bin/tini` PID 1 reaping, `STOPSIGNAL SIGTERM`,
    `stop_grace_period: 20s`, and `UA_ENFORCE_AUTH=true`.
- **Sibling-workspace invariant (`docs/operations.md:30-34,78`):**
  `$UA_HOME` is `/var/lib/ua-rust` and the workspace is its sibling
  `/var/lib/ua-rust-workspace` (`deploy/docker/Dockerfile:16-17,34-36,45`,
  `deploy/docker/compose.yaml:30-32`). `ua doctor`'s `workspace_location` check
  fails whenever the workspace (or an `agent_workspaces` root) is inside or
  contains `$UA_HOME`. Every Compose override and Helm manifest preserves two
  distinct mounts.
- **Concrete drift to fix in `S1` (`deploy/docker/Dockerfile:42-43`):**
  `Dockerfile` currently sets `FASTEMBED_CACHE_DIR=/var/lib/ua-rust/models` and
  `HF_HOME=/var/lib/ua-rust/models`. Runtime ignores both variables: `ua-memory`
  deliberately omits `hf-hub` (`crates/ua-memory/Cargo.toml:17-20`) so save,
  search, and `system_doctor` never download models at runtime, and loads
  verified files strictly from `$UA_HOME/models/<slug>/<revision>/`
  (`crates/ua-memory/src/models.rs:91-93`). `S1` removes those dead environment
  variables and updates comments to reference `$UA_HOME/models/<slug>/<revision>/`.
- **Liveness (`/healthz`) vs. missing readiness (`/readyz`) gap:**
  - Today `GET /healthz` (`crates/ua-server/src/api.rs:31,38-40`) returns an
    in-memory JSON payload (`{"ok":true,"version":...,"tools":...}`), is exempt
    from auth in `is_public_path` (`crates/ua-server/src/auth.rs:371-372`), and
    bypasses `guard::protect`'s host-header check (`crates/ua-server/src/guard.rs:160-171`,
    which guards only `/api`, `/ui`, `/login`, `/logout`, and `/oauth`).
  - `GET /healthz` does not check SQLite availability or shutdown state. During
    shutdown (`crates/ua-cli/src/main.rs:319-470`), `SIGINT`/`SIGTERM` cancels
    the shared `CancellationToken` stored on `AppState::shutdown`
    (`crates/ua-server/src/lib.rs:47-50`), starting a `SHUTDOWN_GRACE = 10s`
    drain (`crates/ua-cli/src/main.rs:319`), followed by WAL
    `checkpoint_truncate()` (`crates/ua-cli/src/main.rs:422-435`),
    `RUNTIME_SHUTDOWN = 3s` (`crates/ua-cli/src/main.rs:346,468`), and lock
    release (`drop(held)`, `crates/ua-cli/src/main.rs:469`).
  - **`S1` adds `GET /readyz`:**
    1. Exempt from auth in `is_public_path` (`crates/ua-server/src/auth.rs:371-382`)
       and outside `guard::protect` so kubelet pod-IP probes succeed without
       needing pod IPs in `allowed_hosts`.
    2. Checks `state.shutdown.is_cancelled()` first; returns
       `503 Service Unavailable` (`{"ok":false,"ready":false,"reason":"draining"}`)
       as soon as shutdown begins. Note that Kubernetes already marks a
       terminating pod `NotReady` and removes it from `Service` endpoints upon
       `SIGTERM` before a periodic probe runs; `/readyz`'s value is exposing the
       `draining` state immediately to external load balancers and probes *and*
       continuously gating readiness on SQLite store health below.
    3. Runs a bounded lightweight SQLite read (`SELECT 1` on a pooled reader
       with a short timeout, e.g. `500ms`) and returns `503`
       (`{"ok":false,"ready":false,"reason":"store_unavailable"}`) if the store
       is unavailable or wedged. Never leaks paths, SQL errors, or config on
       unauthenticated responses.
    4. Returns `200 OK` (`{"ok":true,"ready":true}`) when ready.
- **Structured JSON logging (`UA_LOG_FORMAT=json`):**
  - The workspace already enables `tracing-subscriber`'s `json` feature
    (`Cargo.toml:47`), while `crates/ua-cli/src/main.rs:291-303,486-491` installs
    only a plain-text `fmt::layer()` (as noted in [docs/stack.md](stack.md)).
  - `S1` adds `UA_LOG_FORMAT=text|json` (default `text`, fail-closed on
    unrecognized values) for K8s/SIEM ingestion, strictly preserving the
    `CAPPED_TARGETS` filter (`rmcp`, `tungstenite`, `tokio_tungstenite` never
    below `info`, `crates/ua-cli/src/main.rs:280-303`) so credentials in wire
    debug logs cannot leak into JSON log streams.
  - **No double export with `[telemetry]`:** `docs/telemetry.md` defers OTLP log
    records to its S3 slice, so enabling both `UA_LOG_FORMAT=json` and
    `[telemetry]` sends structured JSON logs strictly to stderr (for container
    log collectors) and traces/spans to the OTLP collector without duplicating
    log lines.

---

## 2. Kubernetes Helm chart (`deploy/helm/ua-hub/`)

### 2.1 Why `StatefulSet` (`replicas: 1`) + `ReadWriteOnce` PVC is mandatory

`ua-rust` uses embedded SQLite in WAL mode (`PRAGMA journal_mode = WAL`,
`crates/ua-store/src/db.rs:245`) with a single writer connection and pooled
readers (`docs/stack.md:16`). Multiple on-disk safety mechanisms assume a
strictly single-writer, zero-overlap serving lifecycle:

1. **Exclusive serve lock (`<canonical db>.serve.lock`):** `ua serve` holds
   `ServeLock` exclusively for its lifetime (`crates/ua-store/src/lock.rs:10-14,78-83`,
   `docs/operations.md:429-478`). A second `ua serve` on the same database exits
   immediately before binding its port, because two serving processes would
   treat each other's in-flight inbound webhook deliveries as stale.
2. **Shared/exclusive hub lock (`<canonical db>.hub.lock`):** Every opening
   command takes a shared `HubLock`; `ua restore` and `ua import` require it
   exclusively (`crates/ua-store/src/lock.rs:29-74`).
3. **Schema & rollback fences:** `Db::open_with` runs `check_fence` inside the
   first migration transaction (`crates/ua-store/src/db.rs:85-113,214-236`),
   refusing unknown newer schema parts and refusing any migration while another
   process holds `ServeLock` (`refuse_if_served`). Separately, the ledger
   enforces a `hash_v` rollback fence (`crates/ua-store/src/ledger.rs:88-136`).

**Never deploy `ua-hub` as a `Deployment` with `RollingUpdate` (`maxSurge >= 1`)
on a shared PVC.** Overlap between old and new pods either causes the new pod to
crash-loop on `ServeLock` refusal or, on network filesystems lacking POSIX
`flock` semantics, risks SQLite WAL corruption.

The Helm chart therefore enforces:

- **Workload:** `StatefulSet` with `replicas: 1` (the template fails `helm
  template` / `helm install` via `fail` if `.Values.replicaCount != 1`).
- **Storage:** One `ReadWriteOnce` PVC (`volumeClaimTemplates` or existing claim)
  mounted at `/var/lib/ua-rust`, plus a separate sibling mount at
  `/var/lib/ua-rust-workspace` (`emptyDir` by default for control-plane-only
  deployments, or a second `ReadWriteOnce` PVC when workspace persistence is
  explicitly enabled). Never mount the workspace beneath `/var/lib/ua-rust`.
- **Update strategy:** `StatefulSet` `updateStrategy.type: RollingUpdate` with
  `podManagementPolicy: OrderedReady` (for a 1-replica `StatefulSet`, Kubernetes
  fully terminates pod `-0` before creating its replacement — zero overlap) or
  `OnDelete` for operator-gated upgrades (recommended when upgrading across
  schema migrations, paired with a pre-upgrade `ua backup`). Note: Kubernetes
  `StatefulSet` supports `RollingUpdate` and `OnDelete` (not `Recreate`, which
  is `Deployment`-only); `OnDelete` or scale-`0`-then-`1` guarantees manual
  drain control.
- **Termination grace period:** `terminationGracePeriodSeconds: 30` (strictly
  greater than `SHUTDOWN_GRACE` `10s` + `RUNTIME_SHUTDOWN` `3s` in
  `crates/ua-cli/src/main.rs:319,346`, leaving headroom for WAL truncation,
  `ServeLock` release, and Litestream's final WAL sync).
- **Probes:**
  - `startupProbe`: `HTTP GET /healthz` (e.g. `periodSeconds: 5`,
    `failureThreshold: 24` — allows up to 2 minutes for first-start migrations
    and initial 133 MB ONNX model SHA-256 verification).
  - `livenessProbe`: `HTTP GET /healthz` (`periodSeconds: 30`, `timeoutSeconds: 5`).
  - `readinessProbe`: `HTTP GET /readyz` (`periodSeconds: 5`, `timeoutSeconds: 2`,
    `failureThreshold: 2`) — Kubernetes already removes terminating pods from
    `Service` endpoints before a probe fires, so the probe's value is surfacing
    the `draining` state *and* gating traffic on the live SQLite store check.

### 2.2 SecurityContext & filesystem hardening

Pod and container security settings mirror `deploy/docker/compose.yaml:34-40`:

```yaml
podSecurityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  fsGroup: 10001
  fsGroupChangePolicy: OnRootMismatch
  seccompProfile:
    type: RuntimeDefault

securityContext:
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities:
    drop: ["ALL"]
```

- `/tmp` is backed by a memory- or size-bounded `emptyDir` (`sizeLimit: 64Mi`).
- Because `ua doctor`'s `permissions` check verifies `$UA_HOME`, `config.toml`,
  and `ua.db` are owner-only (`mode & 0o077 == 0`, `docs/operations.md:70`), an
  opt-in non-root `initContainer` (`10001:10001`) ensures `/var/lib/ua-rust` and
  `/var/lib/ua-rust-workspace` have mode `0700` on freshly provisioned PVCs
  (avoiding `0770` group-write bits left by some CSI drivers).
- Secrets (`UA_MANAGED_SECRET_KEY`, `UA_AGENT_TOKENS`, IdP client secrets,
  object-storage credentials) are injected via `envFrom` / `secretKeyRef` from
  operator-managed Kubernetes `Secret` objects (compatible with External Secrets
  Operator / CSI Secrets Store), never templated in plaintext `ConfigMap`s.

### 2.3 Continuous WAL replication (Litestream) & scheduled `ua backup`

The chart supports two complementary backup mechanisms (see `D-2`):

1. **Litestream sidecar (`deploy/litestream/litestream.yml:1-19`):**
   - Runs as a native Kubernetes sidecar (`initContainers` with
     `restartPolicy: Always`, K8s >= 1.29, or standard co-located container when
     `litestream.nativeSidecar: false`) sharing the `/var/lib/ua-rust` PVC with
     matching hardened `securityContext` (`10001:10001`,
     `readOnlyRootFilesystem: true`, `cap_drop: ["ALL"]`).
   - Replicates `/var/lib/ua-rust/ua.db` WAL segments continuously (`sync-interval: 1s`,
     `snapshot-interval: 24h`, `retention: 168h`, `validation-interval: 12h`) to
     customer S3, GCS, Azure Blob Storage, or MinIO.
   - **Mandatory encryption at rest:** Litestream does **not** encrypt SQLite
     replicas (`deploy/litestream/litestream.yml:4-6`). The chart requires
     explicit encryption configuration (`litestream.encryptionAck` for bucket
     SSE-KMS/CMEK or client-side encryption) and private buckets with
     least-privilege credentials.
   - **Restore runbook invariant (`deploy/litestream/litestream.yml:7-10`,
     `docs/operations.md:213-216`):** Litestream does **not** participate in
     `HubLock` (`ua.db.hub.lock`). To restore:
     1. **Mandatory precondition — verify `UA_MANAGED_SECRET_KEY`:** confirm the
        original `UA_MANAGED_SECRET_KEY` (`crates/ua-core/src/config.rs:520-525`)
        is present in the target cluster `Secret` (recovered from KMS / secret
        manager). Litestream and `ua backup` both replicate `ua.db` only;
        without the matching key, a "successful" restore silently loses access
        to the encrypted managed secret store.
     2. Scale the `StatefulSet` to `replicas: 0` and verify the pod has fully
        terminated (stopping both `ua serve` and the Litestream sidecar).
     3. Attach a maintenance Job/pod to the PVC, fetch the target replica or
        `ua backup` snapshot, and verify it with
        `ua restore --from <path> --dry-run [--expected-sha256 <hex>]`.
     4. Run `ua restore --from <path> --force --expected-sha256 <hex> --revoke-sessions`.
     5. Remove the maintenance pod and scale the `StatefulSet` back to `replicas: 1`.
        Expect Litestream to initialize a new WAL generation cleanly.
2. **Scheduled verified snapshots (`ua backup --dir`, `docs/operations.md:88-209`):**
   - Produces self-contained, `VACUUM INTO` compacted snapshots + `.sha256.json`
     manifests, optionally encrypted with `age` (`--age-recipient`) and uploaded
     to object storage.
   - **Lock safety (`HubLock` shared):** `ua backup` acquires `HubLock` in
     **shared** mode (`crates/ua-store/src/lock.rs:29-74`,
     `docs/operations.md:90-92`), so it is safe to run alongside a live
     `ua serve` process, but **never** concurrently with `ua restore` or
     `ua import` (which require `HubLock` exclusively).
   - **Explicit ordered RWO backup path:** Because a separate Kubernetes
     `CronJob` pod cannot mount an already-attached `ReadWriteOnce` PVC on a
     different node (and fails completely under `ReadWriteOncePod`), the chart
     establishes one ordered default path:
     1. **Default scheduled path — co-located sidecar or `CronJob` with hard
        `podAffinity`:** run scheduled `ua backup --dir` either in a co-located
        backup sidecar container inside the `ua-hub` pod (works on every CSI
        driver, including `ReadWriteOncePod`) or as a `CronJob` with hard
        `requiredDuringSchedulingIgnoredDuringExecution` `podAffinity` to the
        `ua-hub` pod (when the CSI driver permits multi-pod RWO mounts on the
        same node), writing to a separate backup PVC or pushing straight to
        object storage.
     2. **Always-works on-demand / 2 a.m. path — `kubectl exec` into the ready
        `ua-hub-0` pod:** run `kubectl exec ua-hub-0 -c ua-hub -- ua backup --dir <dest>`
        directly inside the running pod, where both the `ua` binary and the
        `/var/lib/ua-rust` PVC are already mounted (and `HubLock` shared lets
        the backup complete cleanly beside `ua serve`).
3. **Out-of-band secret backup:** `UA_MANAGED_SECRET_KEY`
   (`crates/ua-core/src/config.rs:520-525`) is never written into `ua.db`; it
   must be backed up separately in the cluster's KMS or secret manager
   (`docs/operations.md:101-104`) and verified before any restore or air-gap
   deployment (see §2.3 step 1 and §4.4).

### 2.4 Ingress, reverse proxy, corporate CAs, and `NetworkPolicy`

- **Proxy & WebAuthn environment:**
  - `UA_PUBLIC_URL=https://hub.example.com` (`crates/ua-core/src/config.rs:224`)
    — automatically adds `hub.example.com` to `effective_allowed_hosts`
    (`crates/ua-server/src/guard.rs:89-100`). Chart validation
    (`values.schema.json`) fails fast on any non-`https://` `UA_PUBLIC_URL`
    rather than deferring detection to `ua doctor`.
  - `UA_TRUSTED_PROXIES=<ingress-controller-cidr>`
    (`crates/ua-core/src/config.rs:104,1160-1174`) — set explicitly to the
    Ingress controller pod/node CIDR, **never** loopback (`127.0.0.1`/`::1` or
    `127.0.0.0/8`/`::1/128`), which both `values.schema.json` (fail-fast at
    render/install time) and `ua doctor`'s `trusted_proxies` check
    (`crates/ua-cli/src/ops/doctor.rs:287-310`) reject.
  - `UA_WEBAUTHN_RP_ID=hub.example.com` (`crates/ua-core/src/config.rs:263-264`,
    defaults to the host of `UA_PUBLIC_URL`).
  - Ingress annotations configure SSE-friendly read timeouts (`proxy-read-timeout`,
    buffering off for `/api/events/stream`, `/ui/activity/stream`, and `/mcp`).
- **Custom corporate CA bundle:**
  - `ua-ingress` verifies outbound TLS using `rustls-platform-verifier = "0.7"`
    (`crates/ua-ingress/Cargo.toml:33`, `crates/ua-ingress/src/socket.rs:81`).
  - Do **not** mount a single-CA ConfigMap directly over
    `/etc/ssl/certs/ca-certificates.crt` outside an air gap — doing so replaces
    the system public root CAs and breaks public endpoints (GitHub, Slack,
    public IdPs). Instead, `tls.extraCaConfigMap` supports the two patterns
    honored by `rustls-platform-verifier` on Linux:
    1. **Combined CA bundle (`SSL_CERT_FILE`):** mount a ConfigMap containing
       system roots plus corporate root CAs (or generated by a non-root init
       step) and point `SSL_CERT_FILE` at it.
    2. **Additive CA directory (`SSL_CERT_DIR`):** mount the corporate CA `.pem`
       into a directory referenced by `SSL_CERT_DIR` alongside the system trust
       store.
    This lets outbound calls to internal OIDC/SAML IdPs, private object stores,
    or internal anchor witnesses trust corporate root CAs without disabling TLS
    verification or breaking public roots.
- **`NetworkPolicy` (enabled by default in `values-prod.yaml`):**
  - **Default-deny ingress:** allow TCP `8765` only from the configured Ingress
    controller namespace/pod selector (plus optional Prometheus/probe rules if
    needed).
  - **Default-deny egress:** standard Kubernetes `NetworkPolicy` egress rules
    cannot express hostnames — they match only pod/namespace selectors and
    `ipBlock` CIDRs. External destinations (object storage, enterprise IdP,
    anchor witness, and optional integrations) must therefore be configured as
    explicit `ipBlock` CIDRs in `values-prod.yaml`, or enforced via a CNI that
    supports FQDN egress policies (e.g. Cilium `CiliumNetworkPolicy` or Calico
    `GlobalNetworkPolicy`):
    - cluster DNS (`53/udp`, `53/tcp` to `kube-dns`),
    - object storage endpoint CIDR/FQDN (when Litestream or offsite `ua backup` is enabled),
    - enterprise IdP endpoint CIDR/FQDN (when OIDC/SAML is enabled),
    - ledger anchor witness CIDR/FQDN (`UA_LEDGER_ANCHOR_URL`, when enabled),
    - optional GitHub/Slack integrations (off by default).
  - In `values-airgap.yaml`, external internet egress is completely absent.
- **Structured logging:** sets `UA_LOG_FORMAT=json` and configurable `UA_LOG`
  (default `info`) for container log collectors and SIEM pipelines. Because
  `docs/telemetry.md` defers OTLP log records to its S3 slice, enabling both
  `UA_LOG_FORMAT=json` and `[telemetry]` does not double-export logs: JSON log
  lines go to stderr and spans go to the OTLP collector.

### 2.5 Chart directory layout

```text
deploy/helm/ua-hub/
├── Chart.yaml
├── values.yaml                  # Minimal hardened defaults
├── values-prod.yaml             # Production Ingress, NetworkPolicy, JSON logs, Litestream template
├── values-airgap.yaml           # Local registry, pre-mounted models, zero external egress
├── values.schema.json           # JSON Schema validation (enforces replicaCount == 1, https UA_PUBLIC_URL, non-loopback UA_TRUSTED_PROXIES)
└── templates/
    ├── _helpers.tpl
    ├── statefulset.yaml
    ├── service.yaml
    ├── ingress.yaml
    ├── networkpolicy.yaml
    ├── configmap-litestream.yaml
    ├── cronjob-backup.yaml
    ├── serviceaccount.yaml
    └── NOTES.txt
```

---

## 3. Production Docker Compose overrides (`deploy/docker/compose*.yaml`)

Keep the default `docker compose up` target in `deploy/docker/compose.yaml:1-46`
unchanged in security posture: minimal, control-plane-only, hardened
(`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`),
`UA_ENFORCE_AUTH=true`, and loopback-bound on both `127.0.0.1:8765` and
`[::1]:8765`.

Because Docker Compose `profiles:` are strictly additive — they only decide
whether a service starts and cannot strip the default bridge network, replace
`build:`, or alter `networks`/`volumes` on the base `ua-hub` service — `S1`
ships explicit, composable **override files** applied with `-f` (e.g.
`docker compose -f deploy/docker/compose.yaml -f deploy/docker/compose.litestream.yaml -f deploy/docker/compose.proxy.yaml up -d`):

| Override file | Invocation & purpose | Key overrides / additions |
|---|---|---|
| `deploy/docker/compose.litestream.yaml` | `-f compose.yaml -f compose.litestream.yaml` — continuous SQLite WAL replication | Adds a hardened `litestream` service (`10001:10001`, `read_only: true`, `cap_drop: [ALL]`) sharing `ua_data:/var/lib/ua-rust` and mounting `deploy/litestream/litestream.yml:ro`. Replicates to customer S3/MinIO with encryption warning in comments. |
| `deploy/docker/compose.proxy.yaml` | `-f compose.yaml -f compose.proxy.yaml` — TLS termination for remote access | Adds a reverse proxy service (Caddy or nginx) on a dedicated Compose network (`ua_edge`), attaches `ua-hub` to `ua_edge`, binds host `443`/`80`, and forwards to `ua-hub:8765`. Documents setting `UA_PUBLIC_URL`, `UA_TRUSTED_PROXIES` to the proxy's fixed `ua_edge` address (`172.28.0.10/32`; never loopback, nor the subnet, which includes the host gateway), with the proxy joined to `ua_edge` only, `UA_WEBAUTHN_RP_ID`, and `UA_LOG_FORMAT=json`. |
| `deploy/docker/compose.airgap.yaml` | `-f compose.yaml -f compose.airgap.yaml` — zero-egress offline execution | Overrides `ua-hub` directly so the base bridge network and online build are removed: switches to a pre-loaded local image (`pull_policy: never`, removing `build:`), enforces zero egress via `network_mode: none` (strict offline/smoke mode) or replaces `ua-hub`'s network membership with a dedicated `internal: true` network (`ua_airgap`, no default route, never joined to the default bridge) when enclave-local ingress is needed, mounts pre-verified model files at `/var/lib/ua-rust/models/bge-small-en-v1.5/ea104dacec62c0de699686887e3f920caeb4f3e3:ro` (or uses an air-gap image with them baked in), sets `[memory] embedder = "local"` (`crates/ua-core/src/config.rs:582-608`), and sets `UA_LEDGER_ANCHOR_INTERVAL_S=0` (`crates/ua-core/src/config.rs:328-331`). |

The air-gap override requires Docker Compose 2.24 or later to parse
`build: !reset null`, which removes the base service's build configuration.

---

## 4. Air-gap bundle (zero runtime downloads)

### 4.1 Bundle artifact & verification

Each release produces per-architecture offline bundles (and optional `-fips`
variants after `S4`):

```text
ua-airgap-<version>-<arch>.tar.zst
ua-airgap-<version>-<arch>.tar.zst.sha256
ua-airgap-<version>-<arch>.tar.zst.sigstore.json   # cosign / Sigstore bundle (#2999)
```

Operators verify the outer archive digest and Sigstore/cosign signature on a
staging machine before transferring the archive across the air gap.

### 4.2 Bundle manifest layout

```text
ua-airgap-<version>-<arch>/
├── MANIFEST.json                                  # Versions, git SHA, target triple, file digests
├── SHA256SUMS                                     # Flat sha256sum -c verification file
├── images/
│   ├── ua-hub-<version>-<arch>.oci.tar            # Control-plane OCI image
│   └── litestream-<ver>-<arch>.oci.tar            # Optional pinned Litestream sidecar image
├── bin/
│   ├── ua                                         # Standalone hub/CLI binary
│   └── ua-verify                                  # Standalone offline evidence verifier (#2997)
├── models/
│   └── bge-small-en-v1.5/
│       └── ea104dacec62c0de699686887e3f920caeb4f3e3/
│           ├── onnx/model.onnx                    # 133,093,490 B
│           ├── tokenizer.json                     #     711,396 B
│           ├── config.json                        #         683 B
│           ├── special_tokens_map.json            #         125 B
│           └── tokenizer_config.json              #         366 B
├── ort/                                           # Present when built with embeddings-dynamic
│   ├── libonnxruntime.so.<ver>
│   └── libonnxruntime.so.<ver>.sha256
├── charts/
│   ├── ua-hub-<version>.tgz                       # Packaged Helm chart (D-4)
│   └── values-airgap.yaml                         # Offline values template
├── sdk/
│   └── ua-sdk-<version>.tgz                       # Pre-built sdk/typescript tarball
├── packs/                                         # Compliance packs (#2998)
├── witness/                                       # Self-hosted anchor witness template (#3001)
└── licenses/
    └── README.md                                  # Optional commercial add-ons only (#3000)
```

### 4.3 Pinned embedding model & ONNX Runtime tradeoff

- **Exact model path & digests (`crates/ua-memory/src/models.rs:46-79,91-93`):**
  `model_dir(home, spec)` resolves strictly to
  `$UA_HOME/models/<spec.slug>/<spec.revision>/`. For the default model
  `BAAI/bge-small-en-v1.5` (exported from `Xenova/bge-small-en-v1.5` at commit
  `ea104dacec62c0de699686887e3f920caeb4f3e3`), `spec.slug` is
  `bge-small-en-v1.5` — yielding:
  ```text
  $UA_HOME/models/bge-small-en-v1.5/ea104dacec62c0de699686887e3f920caeb4f3e3/
  ```
  All five files total `133,806,060` bytes (~127.6 MiB / 133.8 MB) and are
  checked against hardcoded byte sizes and SHA-256 digests on load
  (`load_verified_local_model`, `crates/ua-memory/src/models.rs:158-160`).
  Because `ua-memory` omits `hf-hub` (`crates/ua-memory/Cargo.toml:17-20`), the
  running hub has no code path to download models from Hugging Face or any
  other remote host.
- **`embeddings` vs. `embeddings-dynamic` (`crates/ua-memory/Cargo.toml:13-24`):**

| Build feature | Mechanism | Air-gap / reproducibility tradeoff |
|---|---|---|
| `embeddings` | `fastembed/ort-download-binaries-rustls-tls` — downloads prebuilt ONNX Runtime during `cargo build` and links it into `ua`. | Single binary, no `ORT_DYLIB_PATH` needed at runtime, but `cargo build` performs an external network download (incompatible with strictly offline/hermetic builds without a pre-populated ORT cache). |
| `embeddings-dynamic` | `fastembed/ort-load-dynamic` — dynamically loads `libonnxruntime.so` via `ORT_DYLIB_PATH` at runtime. | Zero build-time network downloads; the shared library can be independently built, hashed, and audited in the air-gap bundle's `ort/` directory. **Preferred for reproducible and FIPS/air-gap release artifacts.** |

### 4.4 Offline integrations & zero-network guarantee

- **Offline licences (`#3000`).** An air-gapped installation needs no licence
  file to run the hub or use the existing evidence tools, including signing,
  export and offline verification. The [entitlement design](entitlement.md)
  proposes local verification against a compiled public key only for future
  commercial packs and services. It requires no network connection.
- **Self-hosted anchor witness (`#3001`):** operators either disable periodic
  off-box anchoring (`UA_LEDGER_ANCHOR_INTERVAL_S=0`,
  `crates/ua-core/src/config.rs:328-331`, leaving manual `ua evidence anchor`
  available) or point `UA_LEDGER_ANCHOR_URL` (`crates/ua-core/src/config.rs:313-320`)
  at a customer-local witness inside the air-gapped enclave.
- **Zero-outbound-network runtime invariant:** with `[memory] embedder = "local"`
  (`crates/ua-core/src/config.rs:582-608`), `UA_LEDGER_ANCHOR_INTERVAL_S=0` (or
  local witness), and no remote telemetry/Slack/GitHub configured,
  `ua serve` makes **no outbound network connections on its own** at startup or
  idle runtime. Because agents can still invoke outbound tools at runtime,
  air-gapped operators should also disable agent-invoked egress paths in
  policy/config (`web_fetch`, `web_search`, remote MCP gateway servers, and
  outbound notify webhooks); running under `network_mode: none` (Compose
  air-gap / `A7`) or default-deny `NetworkPolicy` (Helm `values-airgap.yaml`)
  enforces zero egress at the network layer regardless.
- **No published port in the air gap:** Docker publishes no host port for a
  container whose only network is `internal: true`, so
  `compose.airgap.yaml` removes the base `ports:`. Use `docker compose exec`,
  or on a Linux Docker Engine host the container's address with
  `Host: localhost`.
- **Air-gap bundle & transfer checklist (mandatory preconditions):**
  1. Verify `ua-airgap-<version>-<arch>.tar.zst.sha256` and the
     `.sigstore.json` cosign bundle on a staging host before transfer, then run
     `sha256sum -c SHA256SUMS` inside the enclave.
  2. Provision and back up **`UA_MANAGED_SECRET_KEY`** out of band in the
     enclave's KMS or secret store before first start and before any database
     restore (`ua.db` backups/replicas do not contain this key; omitting it
     silently loses decryption of the managed secret store).
  3. Load container images offline (`docker load` / local registry push) and
     verify `deploy/docker/compose.airgap.yaml` (`pull_policy: never`,
     `network_mode: none` or `internal: true` network) or `values-airgap.yaml`.
  4. Verify pinned model files (and `ORT_DYLIB_PATH` when built with
     `embeddings-dynamic`) via the preflight checks below.
- **Preflight checks:**
  - Existing: `ua memory models status --verify --json`
    (`crates/ua-cli/src/ops/memory_models.rs:78-88,108-125`) hashes every pinned
    model file offline and exits non-zero on missing or mismatched files.
  - Added in `S3`: `ua doctor --airgap` — runs the standard read-only doctor
    checks plus air-gap invariants:
    1. verifies pinned local model presence and SHA-256 digests when
       `embedder` is `local` or `auto` with embeddings compiled in;
    2. fails if `[memory].embedder` is set to a remote backend (`openai_compat`
       or non-loopback `ollama`);
    3. verifies `ORT_DYLIB_PATH` points to an existing regular file when built
       with `embeddings-dynamic`;
    4. flags external-only integrations (`slack_socket_mode = true`, public-host
       `ledger_anchor_url`) that cannot function without internet egress.

---

## 5. FIPS build (`rustls` on `aws-lc-rs` FIPS)

### 5.1 Current TLS provider state (`origin/main` `8716146e`)

Today, TLS across the workspace is pinned to `rustls 0.23` with the `ring`
provider so default TLS builds need no extra CMake/Go/FIPS toolchain (note
`rusqlite` `bundled` in the workspace `Cargo.toml` still requires a C compiler):

- **Crate manifests:**
  - `crates/ua-ingress/Cargo.toml:27-33`: `reqwest 0.13` (`rustls-no-provider`),
    `rustls 0.23` (`ring`, `std`, `tls12`), `tokio-rustls 0.26` (`ring`,
    `tls12`), `rustls-platform-verifier 0.7`.
  - `crates/ua-tools/Cargo.toml:95-96`: `reqwest 0.13` (`rustls-no-provider`,
    `json`, `query`, `charset`, `http2`), `rustls 0.23` (`ring`, `std`, `tls12`).
  - `crates/ua-server/Cargo.toml:67`: `rustls 0.23` (`ring`, `std`, `tls12`).
- **Four production sites** (plus one test at
  `crates/ua-ingress/tests/no_proxy.rs:47`) install or construct
  `rustls::crypto::ring::default_provider()` directly:
  1. `crates/ua-ingress/src/outbound.rs:380-385`
  2. `crates/ua-ingress/src/socket.rs:78`
  3. `crates/ua-server/src/slack_socket.rs:174`
  4. `crates/ua-tools/src/families/mcp/gateway.rs:787-792`

### 5.2 Target architecture (`S4`)

1. **Centralized provider module (`ua_ingress::tls`):**
   - Introduce `ua_ingress::tls::install_crypto_provider() -> anyhow::Result<()>`
     and `ua_ingress::tls::crypto_provider() -> Arc<rustls::crypto::CryptoProvider>`.
   - Replace all four scattered `ring::default_provider()` call sites with calls
     to `ua_ingress::tls`.
   - Extend `crates/ua-ingress/tests/it/ingress_guard.rs` with a ratchet forbidding
     `rustls::crypto::ring::` or `rustls::crypto::aws_lc_rs::` outside
     `crates/ua-ingress/src/tls.rs`.
2. **Workspace Cargo features (`--no-default-features` safe):**
   - Keep `ring` as the baseline TLS provider whenever `fips` is off
     (`#[cfg(not(feature = "fips"))]`), and add `fips` (off by default) as the
     **only** TLS switch on `ua-ingress`, forwarded through `ua-tools`,
     `ua-server`, `ua-import`, and `ua-cli`.
   - Do **not** gate `ring` behind a `tls-ring` default feature and do **not**
     emit a `compile_error!` when `fips` is disabled: CI runs
     `cargo clippy --workspace --all-targets --no-default-features` and
     `cargo nextest run --workspace --no-default-features` on every PR
     (`.github/workflows/ci.yml:92,98,142-153`), so the lean
     `--no-default-features` build must continue to compile cleanly with `ring`.
   - Enabling `--features fips` turns on `rustls/fips` (which pulls
     `aws-lc-rs/fips` + `aws-lc-fips-sys` and restricts `rustls` cipher suites,
     key-exchange groups, and signature algorithms to FIPS-approved sets) and
     `tokio-rustls/aws_lc_rs`. Inside `ua-ingress/src/tls.rs`,
     `#[cfg(feature = "fips")]` unconditionally selects
     `rustls::crypto::aws_lc_rs::default_provider()` instead of `ring`, so
     `--features fips` cleanly overrides the baseline provider without breaking
     `--no-default-features`.
   - `ua-tools` and `ua-server` drop their redundant direct `rustls` `ring`
     features, relying on `ua-ingress::tls` as the single provider selection
     seam.
3. **Fail-closed startup verification:**
   - When compiled with `--features fips`, `ua_ingress::tls::install_crypto_provider()`
     runs at `ua serve` (and outbound-capable CLI) startup, installs
     `rustls::crypto::aws_lc_rs::default_provider()`, and asserts
     `provider.fips() == true`.
   - If the FIPS self-test or provider check reports `false`, startup aborts
     immediately (fail-closed) with a clear diagnostic rather than silently
     serving non-FIPS TLS.
   - `ua --version`, `ua doctor`, and `system_doctor` (`build.features`) report
     `fips` when compiled in.

### 5.3 Non-TLS cryptographic primitive inventory & CMVP boundary

Switching `rustls` to `aws-lc-rs/fips` places **TLS 1.2/1.3 transport** inside
the AWS-LC FIPS 140-3 CMVP boundary, **not** every cryptographic operation in
the workspace. The table below records every non-TLS primitive on `8716146e` so
operators and auditors have an accurate compliance boundary:

| Subsystem | Primitive | Crate on `main` (`8716146e`) | S4 FIPS status | Follow-up needed for full FIPS 140-3 mode |
|---|---|---|---|---|
| Outbound HTTP, Slack Socket Mode, MCP Streamable HTTP | TLS 1.2 / 1.3 | `rustls` + `aws-lc-rs/fips` (via `ua_ingress::tls`) | **Inside CMVP boundary** | Done in `S4`. |
| Event ledger chain, bearer/OAuth token digests, backup & model SHA-256 | SHA-256 | `sha2 0.11` (`Cargo.toml:35`) | Outside CMVP (pure Rust) | Route through a workspace digest wrapper backed by `aws-lc-rs::digest` under `fips`. |
| Managed secrets at rest | AES-256-GCM, HMAC-SHA256 | `aes-gcm 0.10.3`, `hmac 0.13` (`crates/ua-tools/Cargo.toml:119-120`, `managed_secrets.rs:75-78`) | Outside CMVP (RustCrypto) | Route through `aws-lc-rs::aead` and `aws-lc-rs::hmac` under `fips`. |
| GitHub & Slack webhook verification | HMAC-SHA256 | `hmac 0.13` (`github/webhook.rs:97`, `slack.rs:22`) | Outside CMVP (RustCrypto) | Route through `aws-lc-rs::hmac` under `fips`. |
| Browser session cookies (`PrivateCookieJar`) | AES-256-GCM / HKDF / HMAC | `axum-extra` `cookie-private` (`crates/ua-server/Cargo.toml:64`) | Outside CMVP | Replace cookie AEAD/KDF layer or audit `cookie` crypto backend under `fips`. |
| Evidence checkpoint & bundle signatures | Ed25519 | `ed25519-dalek 2` (`Cargo.toml:40`, `ua-store/src/evidence.rs:726`, `ua-cli/src/ops/evidence.rs:20`) | Outside CMVP (pure Rust) | Route through `aws-lc-rs::signature` (Ed25519 / ECDSA P-256/P-384) under `fips`. |
| Git commit anchor object IDs | SHA-1 | `sha1 0.11` (`Cargo.toml:36`, `crates/ua-store/src/evidence_bundle/anchor.rs:30,129`) | Non-FIPS (Git format compat) | Keep strictly for Git SHA-1 commit framing; add SHA-256 Git object / RFC 3161 TSA anchor option for strict FIPS policy. |
| Passkeys / WebAuthn | ECDSA / RSA / SHA-256 | `webauthn-rs 0.6` (`crates/ua-server/Cargo.toml:65`) | Outside CMVP (transitive crypto) | Audit `cargo tree -e features` under `fips`; confirm whether OpenSSL-FIPS or `aws-lc-rs` backend is required. |
| Randomness | CSPRNG | `rand 0.9` / OS `getrandom` (`Cargo.toml:42`) | OS CSPRNG | Audit / route key generation through `aws-lc-rs::rand` FIPS DRBG under `fips`. |

**Claim discipline & tracked follow-up:** Until the follow-up primitive
migration (tracked as a dedicated hub task filed with `S4` covering `sha2`,
`aes-gcm`, `hmac`, `ed25519-dalek`, cookie AEAD, and key-generation CSPRNG) is
completed and verified, `S4` artifacts are documented strictly as **TLS whose
cryptography runs in a FIPS 140-3 validated module (AWS-LC FIPS)** and must not
be marketed as full end-to-end FIPS 140-3 application validation.

### 5.4 Build toolchain & CI realities

- `aws-lc-fips-sys` compiles AWS-LC FIPS C and assembly sources and runs the
  FIPS integrity/delocate step, requiring **CMake**, **Go**, **Clang/GCC**, and
  **Ninja** on supported Linux glibc targets (`x86_64-unknown-linux-gnu`,
  `aarch64-unknown-linux-gnu`).
- **Isolation from default builds:** Default `cargo build`, `--no-default-features`
  lean builds, and developer CI keep the baseline `ring` provider (zero
  CMake/Go dependency). FIPS builds run in a dedicated pinned builder stage
  (`deploy/docker/Dockerfile.fips` or `--target fips-builder`) and a dedicated
  GitHub Actions job (`fips-build`), publishing separate `-fips` release
  artifacts (`ua-hub:<version>-fips`, `ua-airgap-<version>-<arch>-fips.tar.zst`).
- When combining `fips` + local embeddings in release images, pair `--features
  fips,embeddings-dynamic` so `fastembed`'s build script does not pull an
  extra non-FIPS `rustls` download client at build time.

---

## 6. Enterprise identity & provisioning (SSO & SCIM — follow-up slices)

Enterprise SSO and SCIM are cleanly separated from the container/Helm/air-gap/FIPS
slices and build on the federated people sign-in foundation in **`#3007`**
(Google, GitHub, and generic OIDC sign-in):

### 6.1 Boundary with `#3007` & Enterprise OIDC (`S5a`)

`#3007` owns generic OIDC discovery, PKCE + `state`/`nonce` validation, JWKS
signature verification, and linking external subjects to `users` and
`memberships`. `S5a` extends `#3007` for enterprise self-host deployments:

- **Tested IdP profiles & configuration guides:** Okta, Microsoft Entra ID,
  Keycloak, and Ping Identity (including air-gapped/private-CA IdP endpoints via
  the corporate CA mount in §2.4).
- **Group-to-org-role claim mapping:** maps a configured ID-token/UserInfo
  claim (e.g. `groups` or `roles`) to organization roles (`org_owner`,
  `org_admin`, `team_lead`, `member`, `auditor` — matching
  `crates/ua-org/src/schema.rs:60`).
  - **Fail-closed:** unmatched users are denied (or assigned the lowest
    explicitly configured default role if opted in); claims **never** grant
    `HubOwner` authority.
  - Every role change synced at sign-in is appended to the org-scoped ledger.
- **Forced SSO per organization:** an org policy flag requiring enterprise SSO
  for routine sign-in while preserving a break-glass `HubOwner` recovery path
  (documented and ledgered when used).

### 6.2 SAML 2.0 relying party (`S5b`, gated on `D-3`)

Filed as its own slice when Q2 identity work begins:

- **Flows & metadata:** SP-initiated `AuthnRequest` (`HTTP-Redirect` /
  `HTTP-POST`), per-org SP metadata endpoint (`/auth/saml/{org}/metadata`), and
  pinned IdP metadata XML (no unverified runtime metadata fetches; air-gap safe).
- **XML & signature hardening:** strict XMLDSig verification with exclusive
  canonicalization (Exc-C14N), DTD/XXE disabled, comment-injection defenses,
  and an XML Signature Wrapping (XSW) regression test corpus verifying that the
  signed XML element is the exact assertion element extracted for identity.
- **Assertion validation & replay defense:** SQLite assertion replay cache keyed
  by `(org_id, issuer, assertion_id)` retained until `NotOnOrAfter`; strict
  checks on `AudienceRestriction`, `Recipient` / ACS URL, `InResponseTo`,
  `NotBefore` / `NotOnOrAfter` (bounded clock skew), and configured
  `AuthnContextClassRef`.
- **Broker alternative (`D-3` option B):** if maintaining an in-hub XMLDSig
  stack is deferred, operators deploy an external SAML-to-OIDC broker (Dex or
  Keycloak) in front of `#3007` + `S5a` generic OIDC with zero XML parsing in
  `ua-server`.

### 6.3 SCIM 2.0 provisioning (`S6`)

Filed as its own slice when Q2 identity work begins:

- **Surface (RFC 7643 / RFC 7644 subset):**
  - `/scim/v2/ServiceProviderConfig`, `/scim/v2/Schemas`,
    `/scim/v2/ResourceTypes`
  - `/scim/v2/Users` (`GET`, `POST`, `GET/{id}`, `PUT/{id}`, `PATCH/{id}`,
    `DELETE/{id}`)
  - `/scim/v2/Groups` (`GET`, `POST`, `GET/{id}`, `PATCH/{id}`, `DELETE/{id}`)
- **Authentication & authority:**
  - Dedicated org-scoped SCIM bearer tokens (distinct prefix, e.g. `uascim_`,
    stored hashed via SHA-256, rejected on `/mcp`, `/api`, and `/ui`).
  - Issuance, listing, and rotation require org-scoped
    `OrgRole { min: OrgAdmin }` (or `OrgOwner`) on the target organization via
    `holds_org_role` (`crates/ua-org/src/authz.rs:10-15`, **not** hub-wide
    `Authority::Operator`) and are ledgered in the target organization.
- **Idempotent identity mapping & multi-org isolation:**
  - Provisioned records are keyed per tenant by `(org_id, externalId)` pointing
    to a `user_id` and that organization's membership.
  - Because `users` is global (`crates/ua-org/src/schema.rs`), two separate
    organizations' SCIM tenants are **isolated by default**: provisioning
    `(org_a, ext_1)` and `(org_b, ext_2)` creates two distinct `users` rows
    unless both resolve to the same verified federated identity via `#3007`'s
    `user_identities` (`UNIQUE(issuer, subject)`). Matching across tenants or
    linking to an unlinked account by `userName`/email alone is forbidden and
    returns `409 Conflict` (no silent account takeover).
  - When a user holds memberships in multiple organizations via verified
    `(issuer, subject)` linkage, SCIM reads and mutations under `org_a`'s token
    are strictly scoped to `org_a` and never expose or revoke memberships in
    unrelated organizations.
  - Group membership mutations sync to the same org-role mapping table used by
    `S5a` (never granting `HubOwner`).
- **Fail-closed deprovisioning (atomic transaction):**
  `PATCH` `active=false` or `DELETE /scim/v2/Users/{id}` executes in a single
  SQLite write transaction that:
  1. Suspends/deprovisions the user's membership in the SCIM token's
     organization (leaving memberships in unrelated organizations intact, and
     suspending the global `users` row only when no active memberships remain).
  2. Immediately revokes all active Control Center browser sessions, active
     OAuth grants/access/refresh tokens, pending login links, and personal API
     tokens bound to that user in that organization — triggering the hub's
     sub-250ms SSE/event-stream `auth_revoked` termination
     ([SECURITY.md](../SECURITY.md)).
  3. Appends tamper-evident, org-scoped ledger events (`scim.user.provisioned`,
     `scim.user.updated`, `scim.user.deprovisioned`, `scim.group.synced`) in the
     same transaction.

---

## 7. Ordered implementation slices (`S0`–`S6`)

| Slice | Scope | Depends on | Primary deliverables |
|---|---|---|---|
| **S0** | Design & upfront decisions | — | `docs/self-host.md` (this doc), `changelog.d/3006.md`; confirm `D-1`–`D-4`. |
| **S1** | Container readiness, JSON logs & Compose overrides | `S0` | `GET /readyz` (`ua-server`), remove dead `FASTEMBED_CACHE_DIR`/`HF_HOME` from `deploy/docker/Dockerfile`, `UA_LOG_FORMAT=json` (`ua-cli`), Compose override files (`deploy/docker/compose.{litestream,proxy,airgap}.yaml`). |
| **S2** | Kubernetes Helm chart | `S1`, `D-2`, `D-4` | `deploy/helm/ua-hub/` (`StatefulSet` `replicas: 1`, RWO PVC, Litestream sidecar, co-located backup sidecar/`CronJob` with hard `podAffinity`, Ingress + combined/additive CA, CIDR/FQDN `NetworkPolicy`, `values.schema.json`), CI validation (`helm lint`, `kubeconform`, `kind` test). |
| **S3** | Air-gap bundle & offline preflight | `S1`, `S2`, `#2997`, `#2998`, `#2999`, `#3000`, `D-4` | Bundle builder producing `ua-airgap-<version>-<arch>.tar.zst` + SHA-256 + cosign, pinned `bge-small-en-v1.5` model + `embeddings-dynamic` ORT option, `ua doctor --airgap`, `UA_MANAGED_SECRET_KEY` checklist, `--network=none` smoke test. |
| **S4** | FIPS TLS build (`aws-lc-rs` FIPS) | `S0`, `D-1` | Single `fips` Cargo feature overriding baseline `ring` without breaking `--no-default-features`, centralized `ua_ingress::tls::install_crypto_provider()`, startup `fips() == true` fail-closed check, `ingress_guard` ratchet, FIPS builder image + CI job + `-fips` artifact, tracked follow-up task for non-TLS primitive migration. |
| **S5** | Enterprise SSO (`S5a` OIDC profiles, `S5b` SAML 2.0) | `#3007`, `D-3` | `S5a`: Okta/Entra/Keycloak/Ping profiles, group-to-org-role claim mapping, per-org forced SSO. `S5b`: native SAML 2.0 SP with XMLDSig/XSW tests & replay cache (or documented broker path per `D-3`). |
| **S6** | SCIM 2.0 provisioning | `S5a` | `/scim/v2/{Users,Groups}`, org-scoped bearer tokens managed by `OrgRole { min: OrgAdmin }` / `OrgOwner`, tenant-isolated `(org_id, externalId)` sync aligned with `#3007` `UNIQUE(issuer, subject)`, atomic fail-closed deprovisioning revoking sessions/OAuth/API tokens + org-scoped ledger events. |

---

## 8. Acceptance verification matrix (`A1`–`A12`)

| ID | Slice | Requirement | Verification method | Pass invariant |
|---|---|---|---|---|
| **A1** | `S1` | `/readyz` drain & DB check | Integration test in `ua-server` / `ua-cli` | Returns `200` when serving; flips immediately to `503` (`draining`) upon `CancellationToken` cancel before `SHUTDOWN_GRACE` (`10s`) finishes; returns `503` if store read fails; works unauthenticated with arbitrary pod-IP `Host`. |
| **A2** | `S1` | Dockerfile env drift & JSON logs | `docker build` + `UA_LOG_FORMAT=json` smoke test | `FASTEMBED_CACHE_DIR` and `HF_HOME` removed from image env; `UA_LOG_FORMAT=json` emits valid JSON lines on stderr while still suppressing `debug`/`trace` for `rmcp`, `tungstenite`, `tokio_tungstenite` (no OTLP log double-export when `[telemetry]` is on); invalid `UA_LOG_FORMAT` fails startup. |
| **A3** | `S1` | Docker Compose overrides | `docker compose -f deploy/docker/compose.yaml -f deploy/docker/compose.<variant>.yaml config` + `--network=none` smoke | Default `compose.yaml` stays loopback-bound (`127.0.0.1` + `[::1]`) with `UA_ENFORCE_AUTH=true`; `litestream`, `proxy`, and `airgap` override files merge cleanly, preserve sibling `/var/lib/ua-rust-workspace`, and `compose.airgap.yaml` removes `build:` (`pull_policy: never`) and base bridge egress (`network_mode: none` or `internal: true` only) verified with a `--network=none` smoke run. |
| **A4** | `S2` | Helm schema & fail-fast guards | `helm lint`, `helm template` + `kubeconform`, negative render tests | Chart passes `helm lint --strict` and `kubeconform -strict`; setting `replicaCount: 2`, a non-`https://` `UA_PUBLIC_URL`, or loopback in `UA_TRUSTED_PROXIES` fails validation/rendering fast; `terminationGracePeriodSeconds >= 30`; container securityContext matches `compose.yaml`. |
| **A5** | `S2` | K8s StatefulSet + PVC + Litestream lifecycle | `kind` cluster integration test (with local MinIO) | Pod reaches `Ready` via `/readyz`, writes tasks/memory, survives `kubectl rollout restart` without `ServeLock` conflict while Litestream preserves its WAL position across `checkpoint_truncate()`, replicates WAL to MinIO, executes on-demand `kubectl exec ... ua backup --dir`, and restores cleanly (with `UA_MANAGED_SECRET_KEY` verified) after scaling `StatefulSet` to `0` + `ua restore --dry-run` + `--force`. |
| **A6** | `S2` | Proxy, corporate CA & `NetworkPolicy` | `kind` test with Ingress + self-signed corporate CA + `NetworkPolicy` | `UA_TRUSTED_PROXIES` accepts Ingress CIDR and rejects spoofed `X-Forwarded-*` from untrusted peers; outbound HTTPS to an internal server signed by a combined CA bundle or `SSL_CERT_DIR` CA succeeds via `rustls-platform-verifier` without dropping public roots; unallowlisted egress is dropped. |
| **A7** | `S3` | Air-gap bundle integrity & zero-network runtime | `sha256sum -c`, cosign verify, `docker run --network=none` | Bundle checksum and signature verify; `UA_MANAGED_SECRET_KEY` precondition documented and tested; container starts with `--network=none`, passes `ua doctor --airgap` and `ua memory models status --verify --json`, and executes semantic memory save + hybrid search using pinned `bge-small-en-v1.5` with zero outbound packets. |
| **A8** | `S3` | `embeddings-dynamic` reproducible ORT load | Build with `--features embeddings-dynamic` + `ORT_DYLIB_PATH` | `cargo build --offline` completes with zero network access; `ua serve` loads the bundled hash-verified `libonnxruntime.so` and fails closed when `ORT_DYLIB_PATH` is missing or corrupt. |
| **A9** | `S4` | FIPS TLS compilation, guard & startup check | CI `--no-default-features` + `fips-build` job + `ingress_guard` test | `--no-default-features` continues to build and pass tests cleanly on baseline `ring`; `--features fips` and `--no-default-features --features "...,fips"` build cleanly and replace `ring` with `aws_lc_rs`; `ingress_guard` confirms zero direct `rustls::crypto::ring::` or `rustls::crypto::aws_lc_rs::` references outside `ua_ingress::tls`; FIPS binary asserts `provider.fips() == true` at startup and reports `fips` in `system_doctor`. |
| **A10** | `S5a` | Enterprise OIDC profiles & group-role mapping | Integration tests against mock OIDC IdP | Group claims map deterministically to org roles (`org_owner`, `org_admin`, `team_lead`, `member`, `auditor`); unmatched claims fail closed; claims can never grant `HubOwner`; forced-SSO orgs block non-break-glass local sign-in. |
| **A11** | `S5b` | SAML 2.0 SP hardening (if native per `D-3`) | SAML integration & XSW adversarial test suite | Valid signed assertions sign in; XSW, tampered signatures, XXE/DTD payloads, wrong `Audience`/`Recipient`, expired assertions, and replayed `AssertionID`s are all rejected and ledgered. |
| **A12** | `S6` | SCIM 2.0 provisioning & atomic deprovisioning | Integration tests in `ua-server` / `ua-tools` | Org-scoped `uascim_` token rotated only by `OrgRole { min: OrgAdmin }` / `OrgOwner` on the target org (never hub-wide `Authority::Operator`), refused on `/mcp` and `/api`; multi-org `(org_id, externalId)` tenants stay isolated unless linked via verified `#3007` `UNIQUE(issuer, subject)` and return `409 Conflict` on unlinked email collision; `PATCH active=false` and `DELETE` atomically suspend org membership, revoke UI sessions + OAuth grants/tokens + personal API tokens, terminate open SSE streams with `auth_revoked`, and append org-scoped ledger events. |
