# Continuous instrumented and enterprise proxy collection

Three optional processes collect supported metadata continuously: an **OTLP/HTTP** receiver, **Netskope Application DataExportV2**, and **Zscaler Cloud NSS Web**. Each needs its own enrollment, private credential files and persistent spool. The continuous network runtime requires Linux; Windows operators use the collector Docker image or WSL2. Native Windows continuous HTTP collection is unsupported. These adapters do not configure instrumentation, vendor tenants, licensing, Cloud NSS feeds, a TLS edge or source placement. No tenant validation is implied by local synthetic tests.

For the Linux Docker Compose release kit with a TLS edge and separate core/enrollment/collector activation, follow the [production deployment guide](linux-production.md). The standalone optional deployment below remains a separate operator workflow.

| Adapter | Enrollment scope | Entry point | What one event establishes |
|---|---|---|---|
| Instrumented OTLP | `instrumented` | `POST /v1/traces` | A retained, supported GenAI CLIENT span reported by the selected instrumentation layer |
| Netskope Application | `casb` | Poll `/api/v2/events/dataexport/events/application` | A source-reported application observation |
| Zscaler Cloud NSS Web | `proxy` | `POST /api/v1/casb/zscaler/web` | A Web proxy application observation |

OTLP supports HTTP JSON and the official protobuf codec, including gzip. It does **not** expose native gRPC; an external OpenTelemetry Collector can bridge gRPC to HTTP/protobuf. Netskope and Zscaler observations do not establish prompts, inference request totals, models, tokens, cost or verified employee usage.

## Enroll and provision

1. Deploy the core API/stores and configure a verified HTTPS API origin reachable **from the collector**. The bundled frontend/nginx defaults remain HTTP; configure your platform TLS edge first. `http://api:8443` is rejected. Never disable certificate verification. For a private trust root, mount its public PEM read-only and add `--ca-file /trust/organization-ca.pem` to the collector command. See [deployment](deployment.md).
2. In **Sources & coverage**, enroll three immutable collector IDs as needed: `otlp-live` allowing only `instrumented`, `netskope-applications` allowing only `casb`, and `zscaler-web` allowing only `proxy`. Save each one-time outbound key using your secret manager. Shared legacy agent keys are refused. See [enrollment and rotation](collector-operations.md).
3. Generate an independent random ingress secret of at least 32 bytes for each receiver. Provision it as the source's `X-API-Key` header and a separate private ingress-key file. Never reuse an outbound enrolled key as an ingress key. Obtain a Netskope token limited to **Read** access to the Application DataExportV2 endpoint. It belongs only to the Netskope process, never an URL/query, console frontend or other collector.
4. Store one process's keys and spool in an operator-controlled private location. Linux key leaves must be private regular files. Do not mount group-readable Compose secrets directly as the runtime's key files. Use the private-copy init pattern below; source inputs are mounted read-only only in init, with no network. No collector needs PostgreSQL, Redis, ClickHouse, JWT, encryption or administrator credentials.

The `collector_credentials` helper creates only a named private directory, `credentials` and `spool`: owner UID/GID **10001**, directories **0700**, credential leaves **0400**. It preserves exact input bytes, leaves equal bytes unchanged and atomically replaces a rotated file after file fsync, then directory fsync. A failure after replacement but before directory fsync is uncertain: inspect/retry safely rather than assume the old value survived. Existing broad permissions, wrong owners, links, hardlinks and nonregular destination paths fail closed; init does not recursively chown, chmod or delete existing state. Kubernetes projected Secret symlinks are supported only as trusted read-only **inputs**. Do not give untrusted actors write access to that mount.

## Optional Compose deployment

[`docker-compose.telemetry.yml`](../docker-compose.telemetry.yml) is a **standalone optional file**, not a dependency of base Compose. It reuses `docker/Dockerfile.collector`, binds receiver ports to `127.0.0.1`, and uses separate persistent volumes and processes. It deliberately does not inherit the base runtime's central secrets/environment.

Provision private files through your secret manager under `secrets/continuous/`, without printing them or committing them:

| Profile | Required input files |
|---|---|
| `otlp` | `otlp-api-key`, `otlp-ingress-key` |
| `zscaler` | `zscaler-api-key`, `zscaler-ingress-key` |
| `netskope` | `netskope-api-key`, `netskope-vendor-token` |

Copy [`continuous.env.example`](../deploy/config/continuous/continuous.env.example) to your own configuration file. Set the reachable **HTTPS** `SHADAI_CONTINUOUS_API_URL`, exact OTLP scope and immutable feed identity. For Netskope set the intended UTC `NETSKOPE_START_EPOCH` in seconds before first startup; an empty value fails startup safely. Keep that original value on restarts, or omit `--start-epoch` in a reviewed private override: it is not a request to rewind existing state. The first state persists its own consumer index. Never share that index with another state volume or consumer.

```bash
docker compose --env-file /private/continuous.env -f docker-compose.telemetry.yml --profile otlp config --quiet
docker compose --env-file /private/continuous.env -f docker-compose.telemetry.yml --profile otlp up -d --build
# Add --profile netskope and/or --profile zscaler only after provisioning their own inputs.
```

The root init container has only `CHOWN` and `DAC_OVERRIDE`, no network, a read-only root filesystem and read-only input secrets. The collector runs as UID10001 with all capabilities dropped and a read-only root filesystem; only its own state volume and bounded temporary filesystem are writable. Docker bind secrets do not reliably remap uid/gid/mode, which is why the copy is necessary. A Docker volume inherits the collector image's private `/var/lib/shadai`; other volume types need equivalent trusted ownership. Back up the private state securely, preserving modes, while the sole writer is stopped.

For source applications on other hosts, review the [operator nginx TLS snippet](../deploy/config/continuous/nginx-receivers.example.conf) and put your authenticated TLS reverse proxy in front of the loopback receiver; do not expose its raw HTTP port publicly. Containers on other networks need an explicitly reviewed internal route/TLS edge. Configure request-body and time limits, disable request buffering to disk, and redact headers/bodies from proxy logs. The snippet uses only exact paths and does not embed credentials. Public Cloud NSS endpoints need a certificate chain trusted by Zscaler. The core API URL is a **different** TLS destination from the receiver's ingress URL. No default service changes the existing app nginx configuration.

## Kubernetes example and storage prerequisites

[`deploy/kubernetes/continuous`](../deploy/kubernetes/continuous/README.md) contains optional resources, with no base deployment modification. Build/publish the existing collector role at the reviewed source revision and set its immutable image in your own overlay. Apply the base namespace separately. Create the three Secrets from private files using your secret-management workflow; do not commit a Secret manifest or expose key values in arguments/history.

The example remains compatible with restricted Pod Security: rootless init/main UID10001, RuntimeDefault seccomp, no service-account token, no capabilities, read-only root, `Recreate`, one replica per PVC. A storage administrator must provision a trusted volume root owned by root:GID10001, mode02770 (including setgid), writable by GID10001 for `fsGroupChangePolicy: OnRootMismatch`; otherwise a CSI driver's fsGroup rewrite may broaden existing private state. Verify your actual driver. Init creates `private/`0700 as UID10001. Main mounts only that `private` **subPath** beneath the image's private `/var/lib/shadai`, excluding the broader PVC root from SQLite's ancestor checks. Arbitrary PVCs/NFS/root-squash behavior are not qualified by this example. Never silently chmod existing state; migrate it offline under a reviewed recovery procedure.

Network policies default deny these pods; replace TEST-NET `/32` placeholders with exact approved API TLS edge and Netskope vendor destinations. DNS is limited to cluster DNS. API traffic continues through the existing frontend/TLS edge; these collectors do not add direct ingress to the core API. The optional ingress snippet is excluded from kustomization until an operator configures a trusted certificate and permitted Cloud NSS source path/ranges. OTLP is ClusterIP-only, with explicit producer labels and matching producer egress policy required.

## Instrumentation contract

Configure the producing SDK or an external Collector for HTTP/protobuf. For environment-driven SDKs:

```bash
OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
OTEL_EXPORTER_OTLP_ENDPOINT=https://telemetry.example.test
OTEL_SERVICE_NAME=application-api
# Provision OTEL_EXPORTER_OTLP_HEADERS through your secret manager as X-API-Key=<ingress secret>.
# Scope selection belongs to instrumentation/receiver, not OTEL_SERVICE_NAME.
```

Some SDKs use signal-specific settings such as `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` (include `/v1/traces` there). Check the producing SDK version and private header encoding. An external Collector uses its `otlphttp` exporter and secret-backed headers. Do not include an actual header value in committed config or diagnostic output.

Start OTLP with one exact leaf instrumentation `--scope-name`, optional `--scope-version`, and optional `--service-name`. Omitting `--scope-version` accepts any reported version; a configured version must match exactly. Without a service filter, all nonempty reported service names within that scope are retained independently. The selected scope must be the consistent leaf inference layer; no automatic SDK injection or global GenAI enablement occurs. Supported GenAI CLIENT operations are `chat`, `text_completion`, `embeddings`, and `generate_content`. [Retained metadata and semantic boundaries](otel.md)

Filtering projects only supported allowlisted metadata **before spool persistence**. Prompts, completions, arbitrary span names, user attributes, events and links are discarded. Configure instrumentation to disable content capture before export too. Token values remain source-reported; absent counts stay unknown and zero stays zero. Counts are retained spans, not independently deduplicated provider requests. Trace/span identities make retries stable within a collector. The receiver checks overlapping inference ancestry within each selected service in one request, after partitioning by service. A parent and child in two selected services can both remain even in the same export. Missing ancestors, separate export requests and overlapping instrumenters also prevent a global uniqueness guarantee. Select one consistent leaf layer upstream.

Defaults: 2MiB each wire/decoded body (hard maximum8MiB), body deadline10s, parse deadline15s, one parser worker (maximum4). Core HTTPS discovery verifies scoped enrollment before acceptance. A source success response means projection completed and retained batches entered a local SQLite **FULL-synchronous spool**. It does not mean central Redis/ClickHouse admission or inference success. Native gRPC and arbitrary signals are unsupported.

## Netskope Application DataExportV2

Configure the **Application** DataExportV2 endpoint and endpoint-scoped Read token under your vendor's documentation and entitlement. The adapter fixes the HTTPS DNS origin (root path only, default port443; an explicit configured HTTPS port is supported); userinfo, query tokens, alternate paths and redirects are rejected. It validates `ok`, `result`, `_id`, epoch-second `timestamp` and exact application `app` names. Other record fields are discarded before persistence. It honors `wait_time`, `Retry-After` and `RateLimit-Reset` plus a minimum cadence. Response limits default16MiB, hard maximum64MiB, including decompression bounds.

Use `--vendor-ca-file /trust/vendor-ca.pem` for an explicitly trusted private vendor CA; the core API trust file is separately `--ca-file`. Never disable TLS verification.

Only one process may own the private spool/cursor. **Epoch and next advance the vendor cursor before a reply reaches local durable storage.** The adapter persists request intent first. An ambiguous initial epoch request retries the **same persisted epoch**. Only an ambiguous `pending_next` request recovers using `resend`; it does not blindly issue another `next`. A crash can still outlive the vendor resend window or retention. Empty responses are not permanent EOF. DataExport entitlement, tenant API/schema variation, retention and resend guarantees require your own controlled pilot; no absolute zero-loss guarantee is made.

To start manually:

```bash
python -m shadai.collectors.casb.netskope \
  --vendor-origin https://tenant.example.test --token-file /private/credentials/vendor-token \
  --start-epoch 1793491200 --collector-id netskope-applications --site-id default \
  --api-url https://shadow-ai.example.test --api-key-file /private/credentials/api-key \
  --spool-dir /private/spool
```

The example epoch is illustrative; choose your own bounded first-run window. `--once` performs one due request and bounded delivery for diagnostics; supervise the normal continuous process. Do not manually edit the cursor, start a second owner or reuse the same vendor index on a new volume.

## Zscaler Cloud NSS Web feed

This adapter supports **Cloud NSS Web**, with an HTTPS custom feed and `X-API-Key`. It does not claim Zscaler SaaS Activity or other NSS record families. Configure a **JSON array** of Web records containing these vendor field placeholders:

```json
[{"recordid":"%s{recordid}","epochtime":%d{epochtime},"appname":"%s{appname}"}]
```

This describes the required record shape; qualify the exact escaping, separators and batch template in your tenant/feed UI. Every array element requires decimal `recordid`, UTC epoch seconds `epochtime`, and bounded nonempty `appname`. Do not send NDJSON, a single object or an envelope. Never configure `prompt_req`, raw URL, user or object fields; they are unnecessary and are discarded if present. Review vendor escaping to keep application names valid JSON. Stable record IDs plus immutable `--feed` and collector ID drive replay identity.

```bash
python -m shadai.collectors.receiver --mode zscaler-web --collector-id zscaler-web \
  --feed web-feed --api-url https://shadow-ai.example.test \
  --api-key-file /private/credentials/api-key --ingress-key-file /private/credentials/ingress-key \
  --spool-dir /private/spool --host 127.0.0.1 --port 4319
```

Cloud NSS treats HTTP200/204 as acknowledgement and400 as drop; other responses are retried for up to one hour before the vendor drops the batch. A malformed record can reject its whole batch; qualify the feed with synthetic samples and monitor vendor delivery status. Full spool, failed storage, authentication and service outages must be visible to the operator. Even a gateway ACK means local durable buffering, not central commit. Public certificate rotation, vendor retry duration and supported feed licensing remain operator acceptance items.

## Declared application catalog mapping

Unknown exact vendor application names remain unmatched unless an administrator supplies an explicit public name-to-catalog mapping. The optional file is enabled only on the **server**, with `SHADAI_DECLARED_APPLICATIONS_PATH` or YAML `catalog.declared_applications_path`. Mount the **same read-only file** at the configured path on API and ingest worker; coordinate their restart for a consistent revision. Default is disabled. [`declared-applications.empty.json`](../deploy/config/continuous/declared-applications.empty.json) safely declares no mappings.

The version1 JSON allows at most256 entries/64KiB. Each `applications` entry pairs `parser_version: netskope-application-v1` with `source_type: casb`, or `zscaler-cloud-nss-web-v1` with `proxy`, plus exact `reported_name` and an **existing active** `catalog_item_id`. Select real catalog IDs in your installation; no sample ID is enabled automatically. Invalid mappings fail closed. These explicit mappings are fallback `declared_application` attribution with confidence0.70; they never create actual-use evidence, model/domain guesses or verified usage.

## Operate, recover and qualify

- **Startup:** require verified enrollment discovery, distinct private keys, a writable private spool, matching persisted bindings and available disk headroom. OTLP scope/feed/API origin/tenant/collector changes require a deliberately reviewed state transition. Preserve the old queue instead of editing its binding.
- **Health:** receiver `GET /health` reveals only fixed `receiver`, `storage`, `delivery` states. HTTP200 can mean buffering while core is offline; it is not a completeness or freshness signal. Full/stopping/unavailable returns503. Kubernetes uses readiness only: do not restart a receiver merely because its durable spool is full. Netskope has no receiver health endpoint; use supervisor state, delivery/cursor errors and protected local spool statistics.
- **Capacity/outage:** default64MiB retained payloads,2048 batches,7-day TTL (also constrained by server accepted ingestion age). Quarantine shares capacity; SQLite/filesystem overhead needs additional quota/headroom. Observe pending/quarantine/oldest age, overflow/expiry and storage failures through protected local spool diagnostics, process errors and vendor delivery telemetry. Full/unwritable/expired queues cannot buffer indefinitely. See [queue operations](collector-operations.md#configure-private-persistent-queues).
- **Restart:** stop the only writer cleanly, keep its state volume and immutable enrollment/source selection, then start the same role. A lost central ACK is retried using stable source IDs. Core202 means Redis admission, not ClickHouse/fsync persistence. Verify downstream evidence after worker recovery.
- **Rotation:** rotate the outbound key on the same enrollment with overlap; update only its source secret, stop the main collector, rerun init and restart it. For Compose, stop `<mode>-collector`, run `--no-deps --rm <mode>-prepare`, then `up -d <mode>-collector`. For Kubernetes update the Secret then `rollout restart deployment/continuous-<mode>`; `Recreate` prevents concurrent spool ownership. For ingress rotation coordinate senders and restart the receiver; no automatic dual-ingress-secret window is promised. Netskope token changes use the same private-copy/restart procedure.
- **Pause and evidence:** the console refreshes the canonical evidence map on its live30-second cadence. Pause keeps the current map and selected detail stable until resumed/refreshed; it does not pause collection or vendor retention. Inspect source/provenance and unknown measurements. Collector/source health is advisory, never capture completeness.
- **Acceptance:** emit a synthetic supported SDK span, confirm projected evidence, exercise rejected auth, storage/full/backpressure, core outage, restart, duplicate replay and key rotation. Verify TLS at both edges and exact destination egress. Inspect source configuration and final map as well as process health.

`tests/integration/test_continuous_collection.py` joins the existing disposable Compose integration hook. It uses its own synthetic enrolled keys, real local SDK/exporter and HTTP receivers, local TLS core API, a loopback fake Netskope server, and actual PostgreSQL/Redis/ClickHouse; it checks durable outage/restart recovery, deduplicated processing and discarded content. The fake vendor runs on local verified HTTPS using a synthetic CA; this does not qualify public vendor DNS/TLS/tenants. `scripts/test-continuous-credentials.py --image <your-locally-built-collector-image>` separately creates only labelled disposable volumes/containers and synthetic input files to prove UID10001, private copies, rotation, rootless init and restart persistence in the actual collector role. Neither test contacts Netskope/Zscaler tenants. CI/image scans qualify the exact tested source and synthetic contracts; infrastructure, entitlement and live tenant setup require separate authorized acceptance.
