# Self-hosting: Helm, Compose, Air-Gap, FIPS, and Enterprise Identity

> **Status: Design (Slice S0)** — Hub task `#3006` (parent Epic `#2996`).
> Grounded on `origin/main` (`8716146e`). Implementation slices `S1`–`S6`
> begin once the upfront decisions (`D-1`–`D-4`) are confirmed.

This document specifies the production self-hosting deliverables for `ua-rust`:
a Kubernetes Helm chart, extended Docker Compose profiles, a zero-network
air-gap bundle with the pinned embedding model included, a FIPS TLS build
(`rustls` on `aws-lc-rs` FIPS), and the boundary for enterprise identity and
provisioning (OIDC profiles, SAML 2.0, and SCIM 2.0).

All deployment templates and examples use neutral placeholders (`hub.example.com`,
`replace-with-your-bucket`, `operator`, `builder-1`) and preserve the security
boundaries documented in [SECURITY.md](../SECURITY.md) and
[docs/operations.md](operations.md).

---

## Upfront operator / maintainer decisions (`D-1`–`D-4`)

Resolve these four decisions before starting slices `S2`–`S5`:

| ID | Decision | Options | Default recommendation | Blocks |
|---|---|---|---|---|
| **D-1** | **FIPS validation scope & Linux target** | **(A)** Ship **FIPS TLS transport** (`rustls` on `aws-lc-rs/fips` CMVP module, glibc Linux target) in Q2 `S4`, with a tracked follow-up slice to migrate non-TLS primitives (`sha2`, `aes-gcm`, `hmac`, `ed25519-dalek`, cookies) before claiming full FIPS 140-3 application mode. **(B)** Block `S4` until every workspace crypto primitive runs inside the CMVP boundary. **(C)** FIPS-compatible (`aws-lc-rs` without CMVP `fips` self-test) only. | **(A)** Ship verified FIPS TLS (`aws-lc-rs/fips` + startup `fips() == true` assertion) on pinned Debian/glibc Linux in `S4`; document the exact CMVP boundary honestly and never claim full FIPS 140-3 mode until the non-TLS primitive migration closes. Avoid static musl for `aws-lc-fips-sys` due to CMVP module build/integrity constraints. | `S4` |
| **D-2** | **Helm backup & replication default + encryption responsibility** | **(A)** Litestream continuous WAL sidecar opt-in (`litestream.enabled: false`), scheduled `ua backup --dir` opt-in (`backup.enabled: false`), with chart validation refusing plaintext offsite replication unless the operator explicitly acknowledges bucket SSE-KMS or configures client-side `age` encryption. **(B)** Enable Litestream by default (requires object-storage credentials at install time). | **(A)** Keep both opt-in at chart install so air-gapped or local evaluations start cleanly, provide a hardened `values-prod.yaml` enabling Litestream (with mandatory SSE-KMS / CSE acknowledgement) plus periodic verified `ua backup --dir` snapshots, and require out-of-band backup of `UA_MANAGED_SECRET_KEY`. | `S2` |
| **D-3** | **SAML 2.0 relying-party architecture** | **(A)** OIDC-first in Q2 (`S5a` building on `#3007`) + native in-hub Rust SAML 2.0 SP (`S5b`) as a dedicated, isolated slice with strict XMLDSig/XSW test corpus. **(B)** OIDC-only inside `ua-server`; support SAML 2.0 strictly via a documented external SAML-to-OIDC broker (Dex / Keycloak) so XML parsing stays out of the hub binary. | **(A)** with `S5a` (Enterprise OIDC) shipping first and `S5b` gated on selecting an audited XMLDSig/SAML Rust crate (or falling back to **(B)** if no crate meets security review criteria). | `S5b` |
| **D-4** | **Helm chart hosting & release distribution** | **(A)** Publish the Helm chart as an OCI artifact on GHCR alongside the container image (`oci://ghcr.io/<org>/charts/ua-hub`) and include the signed `.tgz` inside the air-gap bundle. **(B)** Host a separate `helm-charts` GitHub Pages repository. | **(A)** OCI chart on GHCR, version-locked with `ua` releases and signed with cosign alongside the container image (`#2999`), plus `.tgz` vendored in the air-gap bundle. | `S2`, `S3` |

---

## 1. Baseline & alignment (`main` at `8716146e`)

Self-hosting builds directly on the existing hardened control-plane-only
container and operational invariants:

- **Control-plane-only container (`deploy/docker/Dockerfile:1-55`,
  `deploy/docker/compose.yaml:1-46`):** multi-stage build (`rust:1.88-bookworm`
  → `debian:bookworm-slim`) carrying only `/usr/local/bin/ua`, `ca-certificates`,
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
  contains `$UA_HOME`. Every Compose profile and Helm manifest preserves two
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
       as soon as shutdown begins so Kubernetes `Service` endpoints stop routing
       traffic before the `10s` drain completes.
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
    `failureThreshold: 2`) so endpoints drop immediately when `SIGTERM` cancels
    `AppState::shutdown`.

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
     1. Scale the `StatefulSet` to `replicas: 0` and verify the pod has fully
        terminated (stopping both `ua serve` and the Litestream sidecar).
     2. Attach a maintenance Job/pod to the PVC, fetch the target replica or
        `ua backup` snapshot, and verify it with
        `ua restore --from <path> --dry-run [--expected-sha256 <hex>]`.
     3. Run `ua restore --from <path> --force --expected-sha256 <hex> --revoke-sessions`.
     4. Remove the maintenance pod and scale the `StatefulSet` back to `replicas: 1`.
        Expect Litestream to initialize a new WAL generation cleanly.
2. **Scheduled verified snapshots (`ua backup --dir`, `docs/operations.md:88-209`):**
   - Produces self-contained, `VACUUM INTO` compacted snapshots + `.sha256.json`
     manifests, optionally encrypted with `age` (`--age-recipient`) and uploaded
     to object storage.
   - **RWO PVC scheduling constraint:** A separate Kubernetes `CronJob` pod
     cannot mount an already-attached `ReadWriteOnce` PVC on a different node
     (and fails completely under `ReadWriteOncePod`). The chart therefore
     provides two modes:
     - **Co-located backup runner (recommended with RWO):** a lightweight
       scheduled sidecar or `CronJob` with strict `podAffinity` to the `ua-hub`
       pod (on CSI drivers that permit multi-pod RWO on the same node), running
       `ua backup --dir` under the shared `HubLock` (`docs/operations.md:90-92`).
     - **Separate backup PVC + `kubectl exec` / sidecar trigger:** writes
       verified snapshots to a dedicated backup volume or pushes directly to
       object storage.
3. **Out-of-band secret backup:** `UA_MANAGED_SECRET_KEY`
   (`crates/ua-core/src/config.rs:520-525`) is never written into `ua.db`; it
   must be backed up separately in the cluster's KMS or secret manager
   (`docs/operations.md:101-104`).

### 2.4 Ingress, reverse proxy, corporate CAs, and `NetworkPolicy`

- **Proxy & WebAuthn environment:**
  - `UA_PUBLIC_URL=https://hub.example.com` (`crates/ua-core/src/config.rs:224`)
    — automatically adds `hub.example.com` to `effective_allowed_hosts`
    (`crates/ua-server/src/guard.rs:89-100`).
  - `UA_TRUSTED_PROXIES=<ingress-controller-cidr>`
    (`crates/ua-core/src/config.rs:104,1160-1174`) — set explicitly to the
    Ingress controller pod/node CIDR, **never** loopback (`127.0.0.1`/`::1`),
    which `ua doctor`'s `trusted_proxies` check flags
    (`crates/ua-cli/src/ops/doctor.rs:287-310`).
  - `UA_WEBAUTHN_RP_ID=hub.example.com` (`crates/ua-core/src/config.rs:263-264`,
    defaults to the host of `UA_PUBLIC_URL`).
  - Ingress annotations configure SSE-friendly read timeouts (`proxy-read-timeout`,
    buffering off for `/api/events/stream`, `/ui/activity/stream`, and `/mcp`).
- **Custom corporate CA bundle:**
  - `ua-ingress` verifies outbound TLS using `rustls-platform-verifier = "0.7"`
    (`crates/ua-ingress/Cargo.toml:33`, `crates/ua-ingress/src/socket.rs:81`).
  - The chart supports `tls.extraCaConfigMap` mounted read-only into
    `/etc/ssl/certs/ca-certificates.crt` (or `SSL_CERT_FILE` / `SSL_CERT_DIR`)
    so outbound calls to internal OIDC/SAML IdPs, private object stores, or
    internal anchor witnesses trust corporate root CAs without disabling TLS
    verification.
- **`NetworkPolicy` (enabled by default in `values-prod.yaml`):**
  - **Default-deny ingress:** allow TCP `8765` only from the configured Ingress
    controller namespace/pod selector (plus optional Prometheus/probe rules if
    needed).
  - **Default-deny egress:** allow only explicitly configured destinations:
    - cluster DNS (`53/udp`, `53/tcp` to `kube-dns`),
    - object storage endpoint (when Litestream or offsite `ua backup` is enabled),
    - enterprise IdP endpoint (when OIDC/SAML is enabled),
    - ledger anchor witness (`UA_LEDGER_ANCHOR_URL`, when enabled),
    - optional GitHub/Slack/Zulip integrations (off by default).
  - In `values-airgap.yaml`, external internet egress is completely absent.
- **Structured logging:** sets `UA_LOG_FORMAT=json` and configurable `UA_LOG`
  (default `info`) for container log collectors and SIEM pipelines.

### 2.5 Chart directory layout

```text
deploy/helm/ua-hub/
├── Chart.yaml
├── values.yaml                  # Minimal hardened defaults
├── values-prod.yaml             # Production Ingress, NetworkPolicy, JSON logs, Litestream template
├── values-airgap.yaml           # Local registry, pre-mounted models, zero external egress
├── values.schema.json           # JSON Schema validation (enforces replicaCount == 1, etc.)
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

## 3. Production Docker Compose profiles (`deploy/docker/compose.yaml`)

Keep the default `docker compose up` target in `deploy/docker/compose.yaml:1-46`
unchanged in security posture: minimal, control-plane-only, hardened
(`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`),
`UA_ENFORCE_AUTH=true`, and loopback-bound on both `127.0.0.1:8765` and
`[::1]:8765`.

`S1` adds three opt-in Compose `profiles` (composable, e.g.
`docker compose --profile litestream --profile proxy up -d`):

| Profile | Purpose | Key additions |
|---|---|---|
| `--profile litestream` | Continuous SQLite WAL replication | Adds a hardened `litestream` service (`10001:10001`, `read_only: true`, `cap_drop: [ALL]`) sharing `ua_data:/var/lib/ua-rust` and mounting `deploy/litestream/litestream.yml` read-only. Replicates to customer S3/MinIO with encryption warning in comments. |
| `--profile proxy` | TLS termination for remote access | Adds a reverse proxy service (Caddy or nginx) on a dedicated internal Compose network (`ua_edge`), binding host `443`/`80` and forwarding to `ua-hub:8765`. Documents setting `UA_PUBLIC_URL`, `UA_TRUSTED_PROXIES` to the internal proxy subnet (never loopback), `UA_WEBAUTHN_RP_ID`, and `UA_LOG_FORMAT=json`. |
| `--profile airgap` | Zero-egress offline execution | Uses a pre-loaded local image tag (no online build/pull), attaches `ua-hub` to an `internal: true` Compose network (no default route), mounts pre-verified model files at `/var/lib/ua-rust/models/bge-small-en-v1.5/ea104dacec62c0de699686887e3f920caeb4f3e3:ro` (or uses an air-gap image with them baked in), sets `[memory] embedder = "local"` (`crates/ua-core/src/config.rs:582-608`), and sets `UA_LEDGER_ANCHOR_INTERVAL_S=0` (`crates/ua-core/src/config.rs:328-331`). |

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
    └── README.md                                  # Offline entitlement verification (#3000)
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

- **Offline entitlement licences (`#3000`):** verified locally against the
  compiled public key with zero phone-home or online licence checks.
- **Self-hosted anchor witness (`#3001`):** operators either disable periodic
  off-box anchoring (`UA_LEDGER_ANCHOR_INTERVAL_S=0`,
  `crates/ua-core/src/config.rs:328-331`, leaving manual `ua evidence anchor`
  available) or point `UA_LEDGER_ANCHOR_URL` (`crates/ua-core/src/config.rs:313-320`)
  at a customer-local witness inside the air-gapped enclave.
- **Zero-outbound-network runtime invariant:** with `[memory] embedder = "local"`
  (`crates/ua-core/src/config.rs:582-608`), `UA_LEDGER_ANCHOR_INTERVAL_S=0` (or
  local witness), and no remote telemetry/Slack/GitHub/Zulip configured, `ua
  serve` performs **zero** outbound network connections at startup or runtime.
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
provider so default builds need no C toolchain:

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
   - Extend `crates/ua-ingress/tests/ingress_guard.rs` with a ratchet forbidding
     `rustls::crypto::ring::` or `rustls::crypto::aws_lc_rs::` outside
     `crates/ua-ingress/src/tls.rs`.
2. **Workspace Cargo features & compile-time exclusivity:**
   - Add `tls-ring` (included in `default`) and `fips` (off by default) to
     `ua-ingress`, forwarded through `ua-tools`, `ua-server`, `ua-import`, and
     `ua-cli`.
   - `fips` enables `rustls/fips` (which pulls `aws-lc-rs/fips` +
     `aws-lc-fips-sys` and restricts `rustls` cipher suites, key-exchange groups,
     and signature algorithms to FIPS-approved sets) and switches `tokio-rustls`
     from `ring` to `aws_lc_rs`.
   - Guard against Cargo feature unification errors in `ua-ingress/src/tls.rs`:
     ```rust
     #[cfg(all(feature = "tls-ring", feature = "fips"))]
     compile_error!("features `tls-ring` and `fips` are mutually exclusive; build FIPS with `--no-default-features --features \"...,fips\"`");

     #[cfg(not(any(feature = "tls-ring", feature = "fips")))]
     compile_error!("enable either `tls-ring` (default) or `fips`");
     ```
   - `ua-tools` and `ua-server` drop their redundant direct `rustls` `ring`
     features, relying on `ua-ingress` to select the single active provider.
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

**Claim discipline:** Until the follow-up primitive migration is completed and
verified, `S4` artifacts are documented strictly as **FIPS-validated TLS
transport (`rustls` on `aws-lc-rs` FIPS)** and must not be marketed as full
end-to-end FIPS 140-3 application validation.

### 5.4 Build toolchain & CI realities

- `aws-lc-fips-sys` compiles AWS-LC FIPS C and assembly sources and runs the
  FIPS integrity/delocate step, requiring **CMake**, **Go**, **Clang/GCC**, and
  **Ninja** on supported Linux glibc targets (`x86_64-unknown-linux-gnu`,
  `aarch64-unknown-linux-gnu`).
- **Isolation from default builds:** Default `cargo build` and developer CI
  keep `tls-ring` (zero CMake/Go dependency). FIPS builds run in a dedicated
  pinned builder stage (`deploy/docker/Dockerfile.fips` or `--target
  fips-builder`) and a dedicated GitHub Actions job (`fips-build`), publishing
  separate `-fips` release artifacts (`ua-hub:<version>-fips`,
  `ua-airgap-<version>-<arch>-fips.tar.zst`).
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
  `org_admin`, `member`, `auditor`).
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
  - Issuance, listing, and rotation require `Authority::Operator`
    (`OrgRole { min: OrgAdmin }`, `crates/ua-org/src/authz.rs:27-40`) and are
    ledgered in the target organization.
- **Idempotent identity mapping:**
  - Users are keyed by `(org_id, externalId)` with deterministic conflict
    refusal (`409 Conflict`) if an incoming `userName`/email collides with an
    unlinked account (no silent account takeover).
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
| **S1** | Container readiness, JSON logs & Compose profiles | `S0` | `GET /readyz` (`ua-server`), remove dead `FASTEMBED_CACHE_DIR`/`HF_HOME` from `deploy/docker/Dockerfile`, `UA_LOG_FORMAT=json` (`ua-cli`), Compose profiles (`litestream`, `proxy`, `airgap`) in `deploy/docker/compose.yaml`. |
| **S2** | Kubernetes Helm chart | `S1`, `D-2`, `D-4` | `deploy/helm/ua-hub/` (`StatefulSet` `replicas: 1`, RWO PVC, Litestream sidecar, backup `CronJob`/affinity, Ingress + custom CA, default-deny `NetworkPolicy`, `values.schema.json`), CI validation (`helm lint`, `kubeconform`, `kind` test). |
| **S3** | Air-gap bundle & offline preflight | `S1`, `S2`, `#2997`, `#2998`, `#2999`, `#3000`, `D-4` | Bundle builder producing `ua-airgap-<version>-<arch>.tar.zst` + SHA-256 + cosign, pinned `bge-small-en-v1.5` model + `embeddings-dynamic` ORT option, `ua doctor --airgap`, `--network=none` smoke test. |
| **S4** | FIPS TLS build (`aws-lc-rs` FIPS) | `S0`, `D-1` | `tls-ring`/`fips` Cargo features with mutual-exclusion `compile_error!`, centralized `ua_ingress::tls::install_crypto_provider()`, startup `fips() == true` fail-closed check, `ingress_guard` ratchet, FIPS builder image + CI job + `-fips` artifact, follow-up task for non-TLS primitive migration. |
| **S5** | Enterprise SSO (`S5a` OIDC profiles, `S5b` SAML 2.0) | `#3007`, `D-3` | `S5a`: Okta/Entra/Keycloak/Ping profiles, group-to-org-role claim mapping, per-org forced SSO. `S5b`: native SAML 2.0 SP with XMLDSig/XSW tests & replay cache (or documented broker path per `D-3`). |
| **S6** | SCIM 2.0 provisioning | `S5a` | `/scim/v2/{Users,Groups}`, org-scoped `Authority::Operator` bearer tokens, idempotent `externalId` sync, atomic fail-closed deprovisioning revoking sessions/OAuth/API tokens + org-scoped ledger events. |

---

## 8. Acceptance verification matrix (`A1`–`A12`)

| ID | Slice | Requirement | Verification method | Pass invariant |
|---|---|---|---|---|
| **A1** | `S1` | `/readyz` drain & DB check | Integration test in `ua-server` / `ua-cli` | Returns `200` when serving; flips immediately to `503` (`draining`) upon `CancellationToken` cancel before `SHUTDOWN_GRACE` (`10s`) finishes; returns `503` if store read fails; works unauthenticated with arbitrary pod-IP `Host`. |
| **A2** | `S1` | Dockerfile env drift & JSON logs | `docker build` + `UA_LOG_FORMAT=json` smoke test | `FASTEMBED_CACHE_DIR` and `HF_HOME` removed from image env; `UA_LOG_FORMAT=json` emits valid JSON lines on stderr while still suppressing `debug`/`trace` for `rmcp`, `tungstenite`, `tokio_tungstenite`; invalid `UA_LOG_FORMAT` fails startup. |
| **A3** | `S1` | Docker Compose profiles | `docker compose --profile <p> config` + runtime smoke | Default `compose.yaml` stays loopback-bound (`127.0.0.1` + `[::1]`) with `UA_ENFORCE_AUTH=true`; `litestream`, `proxy`, and `airgap` profiles render cleanly and preserve sibling `/var/lib/ua-rust-workspace`. |
| **A4** | `S2` | Helm schema & single-writer guard | `helm lint`, `helm template` + `kubeconform`, negative render test | Chart passes `helm lint --strict` and `kubeconform -strict`; setting `replicaCount: 2` fails template rendering; `terminationGracePeriodSeconds >= 30`; container securityContext matches `compose.yaml`. |
| **A5** | `S2` | K8s StatefulSet + PVC + Litestream lifecycle | `kind` cluster integration test (with local MinIO) | Pod reaches `Ready` via `/readyz`, writes tasks/memory, survives `kubectl rollout restart` without `ServeLock` conflict, replicates WAL to MinIO, and restores cleanly after scaling `StatefulSet` to `0` + `ua restore --dry-run` + `--force`. |
| **A6** | `S2` | Proxy, corporate CA & `NetworkPolicy` | `kind` test with Ingress + self-signed corporate CA + `NetworkPolicy` | `UA_TRUSTED_PROXIES` accepts Ingress CIDR and rejects spoofed `X-Forwarded-*` from untrusted peers; outbound HTTPS to an internal server signed by mounted custom CA succeeds via `rustls-platform-verifier`; unallowlisted egress is dropped. |
| **A7** | `S3` | Air-gap bundle integrity & zero-network runtime | `sha256sum -c`, cosign verify, `docker run --network=none` | Bundle checksum and signature verify; container starts with `--network=none`, passes `ua doctor --airgap` and `ua memory models status --verify --json`, and executes semantic memory save + hybrid search using pinned `bge-small-en-v1.5` with zero outbound packets. |
| **A8** | `S3` | `embeddings-dynamic` reproducible ORT load | Build with `--features embeddings-dynamic` + `ORT_DYLIB_PATH` | `cargo build --offline` completes with zero network access; `ua serve` loads the bundled hash-verified `libonnxruntime.so` and fails closed when `ORT_DYLIB_PATH` is missing or corrupt. |
| **A9** | `S4` | FIPS TLS compilation, guard & startup check | CI `fips-build` job + `ingress_guard` test | `--no-default-features --features "...,fips"` builds cleanly; enabling both `tls-ring` and `fips` fails with `compile_error!`; `ingress_guard` confirms zero direct `rustls::crypto::ring::` references outside `ua_ingress::tls`; binary asserts `provider.fips() == true` at startup and reports `fips` in `system_doctor`. |
| **A10** | `S5a` | Enterprise OIDC profiles & group-role mapping | Integration tests against mock OIDC IdP | Group claims map deterministically to org roles; unmatched claims fail closed; claims can never grant `HubOwner`; forced-SSO orgs block non-break-glass local sign-in. |
| **A11** | `S5b` | SAML 2.0 SP hardening (if native per `D-3`) | SAML integration & XSW adversarial test suite | Valid signed assertions sign in; XSW, tampered signatures, XXE/DTD payloads, wrong `Audience`/`Recipient`, expired assertions, and replayed `AssertionID`s are all rejected and ledgered. |
| **A12** | `S6` | SCIM 2.0 provisioning & atomic deprovisioning | Integration tests in `ua-server` / `ua-tools` | Org-scoped `uascim_` token rotated only by `Authority::Operator`, refused on `/mcp` and `/api`; `PATCH active=false` and `DELETE` atomically suspend org membership, revoke UI sessions + OAuth grants/tokens + personal API tokens, terminate open SSE streams with `auth_revoked`, and append org-scoped ledger events. |
