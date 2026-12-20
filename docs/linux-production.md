# Linux production deployment with Docker Compose

This community reference prepares a private, versioned release kit for **one organization on a Linux Docker Engine host**. Each operator supplies their own domains, Open Shadow AI installation UUID, source/enrollment identities, TLS material and private credentials; the example paths below are for adaptation. The default DRAFT requires configuration and blocks activation. Preparation and `control.py check` are offline. Image builds and application startup are separate operator actions. Starting the collectors contacts the configured Netskope tenant and accepts the configured Zscaler feed; no live tenant, entitlement, certificate or production capacity is qualified by preparing a kit.

Read [deployment and recovery](deployment.md), [production qualification](production-qualification.md), [delivery evidence](production-delivery.md) and [continuous collection](continuous-collection.md) before the maintenance window. The existing localhost quick start remains a pilot procedure.

## Prerequisites and release evidence

- Linux, Git **2.45+** and Python **3.12+** for preparation. The [community wizard](community-quickstart.md#prepare-a-linux-kit) uses the hash-locked PyYAML dependency in `requirements/community.lock`; installing it is an explicit operator step. Existing `declared_applications` mappings also need the full hash-checked project runtime environment; follow [Python locks](production-delivery.md#python-locks). The exported controller needs only Python's standard library. Older Git versions that lack the required offline flags fail closed; there is no lazy-fetch fallback.
- Rootful Docker Engine on `unix:///var/run/docker.sock`, with a system-installed Compose v2 plugin supporting `up --wait`, `--wait-timeout` and `--pull never`. The kit supports this fixed local socket; rootless Docker, alternate contexts and user-installed CLI plugins are unsupported. Protect the Docker socket and the operator account; access to either permits access to application secrets and volumes.
- A native **Linux amd64 or arm64** target matching the images and CI evidence. Verify all required gates for the exact source SHA and architecture, including maintained runtime builds, scans, OCI evidence and the disposable restore rehearsal. Component version `0.3.0` and a successful PR alone do not identify signed production artifacts.
- Enough local disk for the source snapshot, build cache, runtime images, retained stores, collector SQLite spools, backups and recovery rehearsal. The pilot starting budget is 4 vCPU / 8 GiB RAM; it is not measured production sizing. Establish workload, retention, disk headroom, RPO/RTO and outage objectives through [capacity planning](capacity.md).
- An operator-controlled absolute release parent whose directories are owned by root/the operator and are not writable by other users. Each kit is a **new directory, mode 0700**. Keep nonsecret input configuration and backup material outside the sealed kit.
- Two distinct lowercase DNS names, an operator-provisioned trusted TLS certificate covering **both names**, and an unused private `/24` for the dedicated Compose edge network. DNS, certificate acquisition/renewal, host firewall and host services remain operator work.

Record the reviewed source commit and its accepted `main` CI run. For example, on a trusted local checkout:

```bash
repo=/srv/open-shadow-ai/source
git -C "$repo" rev-parse HEAD
git -C "$repo" status --porcelain
```

The kit exports the exact Git-tracked commit snapshot, with no `.git` directory or untracked host configuration/keys. Uncommitted edits are not a release. Retain the kit's `manifest.json`, source SHA, configuration revision, native image identities and CI evidence together. The manifest detects local drift; its hashes alone do not authenticate the publisher.

## Prepare offline

For interactive preparation, start with the [community quickstart in English](community-quickstart.md#prepare-a-linux-kit) or [French](community-quickstart.fr.md#préparer-un-kit-linux). The wizard requests public Netskope and Zscaler settings, distinguishes a fresh installation from an existing one, and prepares a **new** sealed kit without installing or starting services. Keep its public `config/production.json` for upgrades; `--from-config` retains the installation UUID, advanced settings and existing application mappings. It never requests deployment credentials. The installation UUID is local to Open Shadow AI, not a vendor tenant identifier.

The explicit JSON preparation procedure remains available below. Use the reviewed checkout's Python environment. These commands do not call Docker, DNS, a provider API or an identity provider:

```bash
umask 077
PYTHONPATH="$repo/src" python -m shadai.deploy.production prepare \
  --source-tree "$repo" --output /srv/open-shadow-ai/releases/draft-001
```

Omitting `--config` creates a **DRAFT** with example values: preparation exits 0 with `configuration_required`, while its controller check exits 2 with `configuration_required`. It cannot start. Copy its public `config/production.json` to an operator configuration location, edit that copy, and generate a **different, new** release directory:

```bash
cp /srv/open-shadow-ai/releases/draft-001/config/production.json \
  /srv/open-shadow-ai/production-input.json
# Edit production-input.json with the approved nonsecret deployment values.
PYTHONPATH="$repo/src" python -m shadai.deploy.production prepare \
  --source-tree "$repo" --output /srv/open-shadow-ai/releases/release-001 \
  --config /srv/open-shadow-ai/production-input.json
```

Preparation never creates or reads deployment key bytes. It does not initialize databases, install a service, change DNS/firewall rules, obtain a certificate or start an application. Do not edit the generated manifest, source, Compose file, nginx file or configuration in place. Change the external public input and regenerate a new release instead.

### Nonsecret configuration schema

The JSON object uses the following exact keys. Unknown/duplicate fields, invalid types and nonfinite numbers are rejected. No passwords, tokens, private keys or secret-file paths belong in this object.

| Key | Required value or default |
|---|---|
| `version` | Required integer `1` |
| `deployment_id` | Required stable Compose project identity: lowercase letter followed by up to 39 lowercase letters, digits or hyphens; preserve it on upgrades |
| `public_host` | Required console/API DNS name, without scheme, path or port |
| `zscaler_host` | Required distinct Cloud NSS ingress DNS name, without scheme, path or port |
| `netskope_origin` | Required `https://` tenant DNS origin, with no path, userinfo, query or fragment; port omitted or `443` |
| `netskope_start_epoch` | Required positive integer UTC epoch seconds, at most `9223372036854775807`; choose the first collection window deliberately and preserve it with existing state |
| `netskope_collector_id` | Required immutable scoped enrollment ID, for example `netskope-applications` |
| `netskope_site_id` | Required immutable site identity, for example `default` |
| `zscaler_collector_id` | Required immutable scoped enrollment ID, for example `zscaler-web` |
| `zscaler_feed_id` | Required immutable Web feed identity, for example `web-feed` |
| `tenant_id` | Required nonzero, canonical lowercase UUID for this installation; preserve it with existing data |
| `edge_subnet` | Optional private IPv4 `/24`; default `172.30.0.0/24` |
| `edge_frontend_ip` | Optional fixed frontend address; default `172.30.0.2` |
| `edge_api_ip` | Optional fixed API address; default `172.30.0.3` |
| `edge_tls_ip` | Optional fixed TLS edge address; default `172.30.0.4` |
| `use_core_ca` | Optional boolean, default `false`; explicitly mount the public collector-to-core trust root |
| `use_netskope_ca` | Optional boolean, default `false`; explicitly mount the public vendor trust root |
| `declared_applications` | Optional array, default `[]`; explicit exact application-name mappings to existing active catalog IDs, described below |

Collector/site/feed identities contain 1–64 ASCII letters, digits, dots, underscores or hyphens and begin with a letter/digit. The three edge addresses must be distinct usable addresses inside the chosen private `/24`. Choose all four edge values together if the defaults overlap the host's networks. Production DNS values must be actual approved names; `.invalid`, `.test`, `.localhost` and `.local` examples are refused. Configuration validation does not resolve them or establish ownership.

### Kit contents and input files

| Path relative to the release | Purpose |
|---|---|
| `manifest.json` | Frozen public configuration, source identity and file hashes |
| `control.py` | Exported standard-library operator controller |
| `compose.production.json` | Fully resolved Compose deployment, with relative release paths |
| `compose.env` | Deliberately empty explicit Compose environment file |
| `source/` | Exact tracked source snapshot used for builds and maintenance scripts |
| `config/production.json` | Normalized public deployment configuration |
| `config/shadai.yaml`, `config/sources.yaml` | Generated application configuration; no optional source scan enabled |
| `config/declared-applications.json` | Sealed public version-1 mapping, present when `declared_applications` is nonempty |
| `nginx/production.conf` | Complete TLS edge nginx configuration |
| `secrets/*.txt` | Six separately provisioned core secret inputs |
| `secrets/tls/fullchain.pem`, `secrets/tls/privatekey.pem` | Operator-provisioned public certificate chain and private TLS key |
| `secrets/continuous/` | Four separately provisioned collector input files |
| `certificates/core-ca.pem` | Public PEM trust root, required only with `use_core_ca: true` |
| `certificates/netskope-ca.pem` | Public PEM vendor trust root, required only with `use_netskope_ca: true` |

The input leaves are not generated secrets. The offline checker uses their metadata, without opening their contents, to check their expected type, ownership, permissions and size. Symlinks, hardlinks, nonregular files, unsafe directories and altered public kit files fail closed. It does not repair ownership or broaden permissions.

## Provision inputs on the target host

### Fresh installation

Set the release path to the configured kit, not the DRAFT:

```bash
release=/srv/open-shadow-ai/releases/release-001
python "$release/source/scripts/bootstrap.py" --directory "$release"
```

Run bootstrap only for a **fresh** installation after reviewing the target. It creates six core files under private `secrets/`: `pg_password.txt`, `redis_password.txt`, `ch_password.txt`, `jwt_secret.txt`, `encryption_key.txt` and `agent_api_key.txt`. Leaves use mode **0444** so nonroot containers can read bind-mounted secrets; the parent must remain **0700**. Bootstrap preserves existing files and prints no values. Its copied `.env` is not sourced by this kit: the controller uses the empty `compose.env` and a restricted child environment.

### Upgrade or recovery

Do not initialize new core secrets for an existing installation. Restore/provision the **same six core keys**, configuration identity and matching persistent volumes through your private secret/backup process before checking the new release. Preserve `deployment_id`, `tenant_id`, the encryption key, all store credentials, JWT/agent credentials and collector enrollment/feed/site/cursor bindings. A new release directory must not imply a new data identity. Rehearse migrations against restored data and follow [update ordering](deployment.md#updates); fresh-volume initialization does not migrate an old ClickHouse volume.

### TLS and public trust inputs

The operator supplies one full certificate chain whose SANs cover `public_host` and `zscaler_host`, and its matching private key. The key leaf `secrets/tls/privatekey.pem` must be **UID 101, mode 0400**; the public chain must be root/operator-owned, mode **0444 or 0644**. Keep `secrets/` and `secrets/tls/` root/operator-owned and **0700**. Docker mounts the leaves directly; nginx runs as UID/GID **101**. Do not recursively chown the private parent to UID101 or use the UID10001 collector credential-copy helper for certificates: its 4 KiB input limit is unsuitable for certificate chains.

With `use_core_ca: true`, provision the public PEM at `certificates/core-ca.pem`; with `use_netskope_ca: true`, use `certificates/netskope-ca.pem`. Each is a regular single-link root/operator-owned public file, mode **0444 or 0644**, at most 256 KiB. These configure explicit `--ca-file` and `--vendor-ca-file` trust; they do not disable certificate/hostname verification. The checker verifies metadata only, not PEM validity, certificate expiry, SANs or key correspondence. Validate those separately through your approved certificate procedure without publishing private-key bytes.

TLS certificate renewal is an operator maintenance action: provision the approved replacement pair privately and restart the TLS edge through a controlled core stop/start. Verify the served names and chain after renewal. The kit has no ACME client or automatic certificate acquisition.

### DNS, network and firewall

Point both public names to the host's approved HTTPS destination. Publish only **TCP 443** from the TLS edge; allow console clients and the approved Cloud NSS source path/ranges according to your firewall policy. The kit does not publish HTTP port 80, raw API port 8443, UI port 3000, Zscaler receiver port 4319 or any store port. Configure approved outbound HTTPS for public build inputs and, when activated, Netskope. Review Docker's actual firewall/NAT behavior and unused subnet selection on the host.

The TLS container listens internally on **8443**, published as host **443**. Both collectors reach `https://PUBLIC_HOST:8443` through a **private Docker DNS alias** on the TLS edge; browsers use `https://PUBLIC_HOST` on 443. Preserve this distinction and the same certificate hostname; do not replace the collector URL with plaintext API access. The edge forwards `/api/` directly to the API with `X-Forwarded-Proto: https` and overwrites client-address headers. The API trusts only `edge_tls_ip`, uses the exact console CORS origin and Secure session cookies. The TLS edge reuses the qualified frontend image with a read-only root, all capabilities dropped and a complete configuration that bypasses entrypoint mutation.

## Build without starting applications

```bash
python "$release/control.py" build --stage core
python "$release/control.py" build --stage collectors
```

These are explicit manual Docker builds. They download **public pinned build inputs** and can take substantial time and disk; neither command starts the application or polls a provider. Runtime images receive local source-specific tags of the form `shadai-production/DEPLOYMENT_ID-ROLE:FULL_SOURCE_SHA`. They are not published GHCR images. Startup uses existing local images with `--no-build --pull never`.

As an alternative, use only artifacts from the exact accepted source SHA and matching native architecture. [Production delivery](production-delivery.md#images-and-retained-build-evidence) defines signed OCI archives, bundles, repository/workflow/source constraints and scan evidence. Verify those original subjects before any compatible OCI import/load and local retagging to the kit's exact role tags. The controller does not download, verify, convert or import CI archives. Do not assume a registry publication, a `docker load`-compatible archive format or equivalence based on tag names. Retain the selected native image/config identities and provenance of any import; a fresh local build is not retroactively the CI-signed archive.

## Start core, then enroll, then start collectors

### Offline core check and manual activation

```bash
python "$release/control.py" check --stage core
# Confirm that all legacy producers, workers and replay clients are stopped first.
python "$release/control.py" core-start --legacy-writers-stopped
python "$release/control.py" status --stage core
```

`check` reads public kit files and input metadata only: **no Docker, DNS, HTTP, identity-provider request or secret contents**. Success exits 0 with `offline_check_passed`; a failed check exits 2. Passing it is not runtime readiness or a TLS handshake. The existing `shadai.qualification target preflight` does make network requests and is not an offline substitute.

`core-start` starts stores, migrations, API/workers, frontend and TLS edge detached, then reconciles Redis through `/app/entrypoint.py` while the real worker groups initialize, then performs bounded Compose `up --wait --wait-timeout 180`. Reconciliation has bounded retries. `--legacy-writers-stopped` is a factual operator assertion, not a way to stop old processes. A failure leaves diagnostic state for inspection; do not repeatedly initialize secrets or delete volumes to make readiness pass. Existing-volume ClickHouse DDL must be applied in the documented maintenance order before startup can satisfy its newest-column probe.

### Create the administrator and scoped enrollments

The controller has no administrator command. Use the same explicit project/directory/file/environment boundaries for this existing CLI. Set `deployment_id` to the exact value in the input configuration:

```bash
deployment_id=your-approved-deployment-id
compose() {
  python -c '
import os
from pathlib import Path
import subprocess
import sys
import tempfile

release = Path(sys.argv[1])
deployment_id = sys.argv[2]
arguments = tuple(sys.argv[3:])
allowed = {
    ("run", "--rm", "--no-deps", "--no-build", "--pull", "never", "api", "python", "-m", "shadai.cli", "create-admin"),
    ("stop", "api", "tls-edge", "frontend", "ingest-worker", "correlation-worker", "purge-worker"),
    ("exec", "-T", "postgres", "pg_dump", "-U", "shadai", "-d", "shadai", "-Fc"),
    ("exec", "-T", "clickhouse", "sh", "-c",
     "clickhouse-client --user shadai --password \"$(cat /run/secrets/ch_password)\" "
     "--query \"SELECT * FROM shadai.events FORMAT Native\""),
    ("exec", "-T", "redis", "sh", "-c",
     "REDISCLI_AUTH=\"$(cat /run/secrets/redis_password)\" redis-cli SAVE"),
}
if arguments not in allowed:
    raise SystemExit("unsupported maintenance operation")
with tempfile.TemporaryDirectory(prefix="shadai-maintenance-", dir="/tmp") as cli_config:
    os.chmod(cli_config, 0o700)
    environment = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": cli_config,
        "COMPOSE_DISABLE_ENV_FILE": "true",
    }
    command = ["docker", "--host", "unix:///var/run/docker.sock", "--config", cli_config,
               "compose", "--project-name", "shadai-" + deployment_id,
               "--project-directory", str(release), "--env-file", str(release / "compose.env"),
               "--file", str(release / "compose.production.json"), *arguments]
    subprocess.run(command, cwd=release, env=environment, check=True)
' "$release" "$deployment_id" "$@"
}
compose run --rm --no-deps --no-build --pull never api python -m shadai.cli create-admin
```

This example accepts only the administrator and backup commands shown in this guide. Each invocation uses a new empty **0700** temporary Docker CLI configuration, sets its child `HOME` to that directory, and removes that owned temporary directory on exit. It inherits no real home, Docker/Compose context, registry credentials or credential-helper settings. The controller similarly isolates each manual Docker invocation under `runtime/docker-config/` and always selects the fixed local rootful socket. Install Compose system-wide before using either procedure; neither loads a user CLI plugin. The image entrypoint resolves mounted core secrets before running the CLI. Keep the created administrator password private.

A failed or timed-out Docker client does not cancel operations already submitted to the Docker daemon. Inspect this deployment with `control.py status --stage core` and, when applicable, `--stage collectors` before retrying. Neither the controller nor this maintenance example performs automatic rollback.

Open `https://PUBLIC_HOST`. In **Sources & coverage**, enroll the exact configured `netskope_collector_id` allowing only **`casb`**, and `zscaler_collector_id` allowing only **`proxy`**. Preserve their identity; save each one-time outbound key through the secret manager. Provision these four private root/operator-owned regular single-link input leaves, mode **0400**, under a **0700** `secrets/continuous/` directory:

| File | Private input |
|---|---|
| `netskope-api-key` | Netskope collector's enrolled outbound API key |
| `netskope-vendor-token` | Dedicated Netskope Application DataExportV2 **Read** token |
| `zscaler-api-key` | Zscaler collector's separately enrolled outbound API key |
| `zscaler-ingress-key` | Independent random receiver ingress secret, at least 32 bytes |

Never reuse the ingress secret as an outbound enrollment key. Collector init containers copy their own keys into their own UID/GID **10001**, mode **0700** private state directories and mode **0400** credential leaves. Main collectors cannot read core store/JWT/encryption/administrator credentials. Key generation/distribution and tenant enrollment are deliberate operator actions; no actual credentials belong in shell arguments, committed configuration or diagnostic output.

### Configure Netskope Application DataExportV2

Configure the vendor's **Application** DataExportV2 endpoint, `/api/v2/events/dataexport/events/application`, with a token scoped to endpoint **Read** access and the configured HTTPS origin. Confirm entitlement and select a bounded initial UTC epoch in `netskope_start_epoch` before first activation. The single persistent spool owns its consumer index and cursor; never share that index/state volume with another consumer or reset the epoch to rewind retained state. Keep the first epoch on restart. Vendor retention/resend limits and crash ambiguity can still cause loss; follow the [cursor/recovery contract](continuous-collection.md#netskope-application-dataexportv2).

### Configure Zscaler Cloud NSS Web

Configure the **Cloud NSS Web** custom HTTPS feed to exactly:

```text
POST https://ZSCALER_HOST/api/v1/casb/zscaler/web
X-API-Key: <privately provisioned zscaler-ingress-key>
```

Send a **JSON array**, with only the required Web metadata field placeholders:

```json
[{"recordid":"%s{recordid}","epochtime":%d{epochtime},"appname":"%s{appname}"}]
```

Qualify the tenant's escaping and array/batch template. Each record requires decimal `recordid`, UTC epoch-second `epochtime` and nonempty `appname`; an envelope, a single JSON object and NDJSON are unsupported. Exclude `prompt_req`, raw URL, user and object fields. This adapter does not support or claim **SaaS Activity**. The public certificate chain must be trusted by the sender; monitor the vendor's finite retry/drop window and delivery status. A successful receiver response confirms local durable buffering, not downstream storage.

### Offline collector check and manual activation

```bash
python "$release/control.py" check --stage collectors
python "$release/control.py" collectors-start
python "$release/control.py" status --stage collectors
```

**This activation polls the configured Netskope tenant and enables incoming Zscaler collection.** Run it only after the core is ready, enrollments and private inputs are provisioned, the TLS routes are qualified and the source owners approve the live window. The controller checks that core services are already running and healthy, runs the two private-copy init jobs separately, then starts only the collector runtimes with `--no-deps`. It does not activate core implicitly. The offline collector check performs no enrollment discovery or vendor call; runtime startup verifies enrollment over HTTPS. One process owns each persistent spool.

Unknown exact application names remain unmatched unless an administrator explicitly maps them to an **existing active canonical catalog ID**. Set the external public input's optional `declared_applications` array to reviewed mappings and regenerate a **new** release. Each object has exactly `parser_version`, `source_type`, `reported_name` and `catalog_item_id`: supported pairs are `netskope-application-v1` / `casb` and `zscaler-cloud-nss-web-v1` / `proxy`. Use the source's exact reported application name and an existing active ID from the source snapshot's canonical catalog; never invent domains, model names or catalog IDs. The version-1 mapping is bounded to 256 entries / 64 KiB. Empty `[]` disables the feature.

The kit seals the resulting `config/declared-applications.json` and mounts that **same revision** for API and ingest worker with `SHADAI_DECLARED_APPLICATIONS_PATH`. Do not edit generated files or bypass the manifest. The [declared application mapping contract](continuous-collection.md#declared-application-catalog-mapping) produces `declared_application` fallback attribution with confidence 0.70; a mapping does not establish a model, prompt or verified usage.

## Operate, stop and supervise

The cartography refreshes on its live **30-second** cadence. Pause freezes the view, not collection. Inspect source/provenance, observation times, pending/quarantined work and actual downstream evidence. Netskope/Zscaler application observations do not measure inference requests, models, tokens, cost or verified employee usage; absent measurements remain unknown.

Collectors default to **64 MiB retained payloads, 2,048 batches and seven-day TTL**, constrained also by server accepted ingestion age. Quarantine shares capacity; reserve SQLite/filesystem overhead. Full disks, backpressure, expired backlog, vendor retry limits and capture gaps are visible failure conditions, not unlimited buffering. Core **HTTP 202 means Redis admission, not ClickHouse persistence or power-loss durability**. A healthy receiver can be buffering while the core is offline. See [collector operations](collector-operations.md) for private queue diagnostics, rotation, restart and dead-letter handling.

For a planned stop, quiesce upstream producers, then stop collectors before core:

```bash
python "$release/control.py" collectors-stop
python "$release/control.py" core-stop
```

These stop selected services and preserve volumes. Never use `down -v`, volume deletion or global `prune` as a deployment/rollback step. Restart the same binding and retained state through the staged procedure; key rotation requires stopping the sole writer and rerunning its private-copy init before restarting. Coordinate ingress rotation with Zscaler senders; no automatic dual-ingress-key window is promised.

An optional **systemd example** for an already provisioned, enrolled installation follows. Replace absolute paths/account and review Docker access, boot ordering and outage policy. It is not installed or enabled by preparation. Leave it disabled until the manual core/enrollment/collector sequence and maintenance assertions have been validated; `--legacy-writers-stopped` must remain true on every supervised start.

```ini
[Unit]
Description=Open Shadow AI Compose deployment
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
User=shadai-operator
WorkingDirectory=/srv/open-shadow-ai/releases/release-001
ExecStart=/usr/bin/python3 /srv/open-shadow-ai/releases/release-001/control.py core-start --legacy-writers-stopped
ExecStart=/usr/bin/python3 /srv/open-shadow-ai/releases/release-001/control.py collectors-start
ExecStop=/usr/bin/python3 /srv/open-shadow-ai/releases/release-001/control.py collectors-stop
ExecStop=/usr/bin/python3 /srv/open-shadow-ai/releases/release-001/control.py core-stop
TimeoutStartSec=900
TimeoutStopSec=900

[Install]
WantedBy=multi-user.target
```

The containers have their own restart policy; this oneshot unit does not prove readiness after every later restart or enforce source ownership. Use service/queue monitoring and a maintenance procedure. This example uses the kit's supported rootful Docker socket.

## Backup, recovery and rollback

Define and test RPO/RTO before admitting production data. Preserve encrypted backups of the six core keys, TLS material, configuration, source/manifest and exact image identities, plus **all five named volumes**: PostgreSQL `pg_data`, ClickHouse `ch_data`, Redis `redis_data`, `netskope-state` and `zscaler-state`. The physical names include the stable `shadai-DEPLOYMENT_ID-` prefix. Stop each collector's sole writer before snapshotting SQLite and preserve owners/modes and original enrollment/API/feed/vendor cursor binding.

For the small-pilot native export procedure, use the `compose` function above so every command addresses the same release/project. Quiesce remote producers, stop collectors, then stop application writers while stores remain running:

```bash
umask 077
backup=/srv/open-shadow-ai/backups/release-001
mkdir -m 700 "$backup"
python "$release/control.py" collectors-stop
compose stop api tls-edge frontend ingest-worker correlation-worker purge-worker
compose exec -T postgres pg_dump -U shadai -d shadai -Fc > "$backup/postgres.dump"
compose exec -T clickhouse sh -c 'clickhouse-client --user shadai --password "$(cat /run/secrets/ch_password)" --query "SELECT * FROM shadai.events FORMAT Native"' > "$backup/events.native"
compose exec -T redis sh -c 'REDISCLI_AUTH="$(cat /run/secrets/redis_password)" redis-cli SAVE'
```

These are the existing [backup commands](deployment.md#backup-and-restore), scoped to this kit; the password expansion happens only inside the container and is not printed. Logical exports alone omit Redis queue/pending state and collector cursors. Use the platform's tested volume backup mechanism while writers/stores are stopped as required by that mechanism; preserve AOF and its actual fsync behavior. PostgreSQL/ClickHouse exports are useful evidence, not an exactly-once recovery guarantee.

Rehearse restore into **isolated empty stores with matching source, configuration and keys**. Use the [verified restore procedure](deployment.md#backup-and-restore), with a separately prepared deployment identity, unused ports/subnet and separately restored volume snapshots; fixed production volume names must never resolve to the live installation during a drill. Existing restore commands use `pg_restore -U shadai -d shadai --no-owner` and ClickHouse `INSERT INTO shadai.events FORMAT Native`; do not import them into populated production stores. Validate readiness, administrator login, event/detection counts, queued work and a synthetic event end to end before declaring recovery.

Keep the previous sealed release and image identities. A source-bound rollback can select that source and stop/start compatible services, but it **cannot promise database downgrade** or undo migrations. Review PostgreSQL downgrade guards, ClickHouse DDL and data compatibility first; restore a matching pre-migration backup into an isolated installation when required. Never regenerate the encryption key, discard cursor volumes, reset `deployment_id` or delete persisted data to make an older release start.
