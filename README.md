<p align="center"><img src="docs/assets/brand-mark.svg" width="72" alt="Open Shadow AI mark"></p>

# Open Shadow AI

[English](README.md) | [Français](README.fr.md) | [简体中文](README.zh-CN.md)

[Install the fixed Linux prerelease community-linux-bc8103a934ad-preview.1: demo or new production kit](docs/community-install.md)

[![CI](https://github.com/alebgl77/open-shadow-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/alebgl77/open-shadow-ai/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)


**Self-hosted AI discovery, with evidence behind every finding.**

Understand which AI services and tools appear in your environment, where each signal came from, and what it can actually prove. Bring together network metadata, endpoint inventory and Microsoft directory signals in an interface built for investigation.

[**Try the demo**](#try-the-interface) · [**Prepare Netskope/Zscaler**](docs/community-quickstart.md#prepare-a-linux-kit)

[Enterprise evaluation guide](docs/enterprise-evaluation.md) · [Documentation](docs/README.md)

> Early-stage software for evaluation and controlled pilots. Each deployment serves one organization. Qualify your own infrastructure before production use.

## Try the interface

From a fresh Git clone, use an existing Docker Engine with Compose v2 to start the standalone demo:

```bash
git clone https://github.com/alebgl77/open-shadow-ai.git
cd open-shadow-ai
docker compose -f docker-compose.demo.yml up --build -d
```

Open [127.0.0.1:8080](http://127.0.0.1:8080). Only the maintained frontend runs on a dedicated bridge network, published only at `127.0.0.1:8080`. No tenants are configured; browser API connections are blocked by `connect-src 'none'`, and `/api` routes return 404. The build downloads public images, npm packages and security inputs. Runtime uses fictional fixtures for nine source types, usage, governance and cartography, with no backend, stores, collectors, keys or real account. This demonstrates the interface, not ingestion, throughput or live provider interoperability.

Direct links, reloads and exiting the demo stay standalone. Use the reset control to restore fixtures; edits reset on refresh. Stop this demo project with:

```bash
docker compose -f docker-compose.demo.yml down
```

For the Node alternative, start from the same checkout root with **Node.js 22.22.2+ (22.x)**:

```bash
cd frontend
npm ci
npm run demo
```

This dedicated demo server has no API proxy. Follow the [community quickstart](docs/community-quickstart.md) for both paths.

1. Open `/demo` at the Compose address above or the address printed by the Node demo server. On the **Dashboard**, compare 7, 30 and 90 days of new discoveries. Move the slider to inspect a UTC date. Check how many events actually report a model, tokens or a cost before interpreting totals. Open **Sources & coverage** to see what each source can establish.
2. In **Discoveries**, compare **Perplexity** (a DNS lookup) with **Ollama** (an endpoint signal). Inspect provenance and separate evidence of presence from evidence of actual use.
3. Open **Policies** and select **Expired approvals to review**. Follow `catalog-5` to find Ollama. Check the catalog ID in the discovery and compare the expired pilot with the superseded approval. Look up Ollama in **AI catalog** to see how the tool is identified. Use the [enterprise evaluation guide](docs/enterprise-evaluation.md) to plan a pilot.

![Open Shadow AI investigation dashboard in English with synthetic demo data](docs/assets/dashboard-desktop.webp)

## Discovery in motion

Three silent French diagrams explain the AI footprint, evidence levels and collector recovery. These editorial illustrations use synthetic data; they are separate from the actual interface shown above.

![Illustrative network, endpoint and AD/Entra signals converging into LLM, code, media and API categories; synthetic data](docs/assets/motion/footprint.gif)

[Explore all three diagrams (English reference)](docs/motion.md) · [Open/download the MP4](docs/assets/motion/footprint.mp4) · [View the static poster](docs/assets/motion/footprint.webp)

## Why this project

- **Evidence you can inspect.** Distinguish network observations, installed assets, directory inventory and instrumented usage.
- **Infrastructure you control.** Self-host the API, queue, event store and interface.
- **Progressive adoption.** Start with one log source or a small managed-device pilot.
- **An open catalog.** Review and contribute the signatures behind classifications.
- **Honest gaps.** A missing signal remains unknown; a DNS request is not a prompt or a bill.

## Where we are heading

See the footprint. Understand the risk. Keep control. The [six-step roadmap (English reference)](docs/roadmap.md) sets out richer discovery, agent visibility, optional local analysis, investigations that cite evidence, deliberate usage controls and continuous qualification. Each future step has measurable delivery gates; candidate technologies remain proposals for evaluation.

## Get started

If you ran the demo, stop it and return to the repository root. Skip the `git clone` and `cd open-shadow-ai` lines below if you already have the checkout.

For a Linux production kit, use Git **2.45+**, Python **3.12+** with `venv`, and the explicitly installed hash-locked PyYAML preparation dependency:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --no-deps --only-binary=:all: -r requirements/community.lock
.venv/bin/python scripts/community-setup.py --output "$HOME/shadai-production"
```

The offline wizard supports English by default and French with `--lang fr`. It asks for public settings for **both Netskope and Zscaler**, creates a **new** sealed kit, and never requests keys, passwords or private certificates. It does not install Docker, change the firewall or systemd, or start production services. Keep the public configuration for upgrades. See the [community quickstart](docs/community-quickstart.md#prepare-a-linux-kit) for existing-installation UUID preservation and advanced settings, then the [production deployment guide](docs/linux-production.md) for certificates, core keys, enrollment and staged activation.

For the existing local full-stack pilot below, prerequisites are Git, Python 3.12+ and a working Docker Engine with Compose v2. No Docker runtime is bundled. This pilot interface binds to localhost over HTTP; remote agents require an HTTPS reverse proxy.

```bash
set -e
git clone https://github.com/alebgl77/open-shadow-ai.git
cd open-shadow-ai
bash scripts/bootstrap.sh
docker compose config --quiet
docker compose up -d --build api ingest-worker correlation-worker purge-worker frontend
for attempt in $(seq 1 30); do
  if MSYS2_ARG_CONV_EXCL='*' docker compose exec -T api python /app/entrypoint.py python -m shadai.workers.redis_lifecycle reconcile --execute --legacy-writers-stopped; then break; fi
  if [ "$attempt" = 30 ]; then exit 1; fi
  sleep 2
done
docker compose up -d --wait --wait-timeout 180 api ingest-worker correlation-worker purge-worker frontend
docker compose run --rm api python -m shadai.cli create-admin
```

On Windows, prepare a trusted checkout and run `./scripts/bootstrap.ps1` in PowerShell first. In Git Bash, use that same checkout and Docker context: run `set -e`, then the Compose commands in the block above; skip `bash scripts/bootstrap.sh`. The retry loop requires Bash and cannot run directly in PowerShell. The per-call `MSYS2_ARG_CONV_EXCL='*'` prevents [Git Bash path conversion](https://www.msys2.org/docs/filesystem-paths/) from rewriting container paths; it does not change global environment settings. Both bootstraps preserve existing secrets and configuration; use `-DryRun` or `--dry-run` to preview.

Wait for the new workers to initialize their actual Redis groups before reconciliation; retry if initialization is still in progress. On upgrades, stop all legacy writers/workers/replay clients before starting the indexed version. Readiness requires the reconciled retention schema. See [queue retention (English reference)](docs/queue-retention.md) and [qualification (English reference)](docs/production-qualification.md) for failure behavior and the isolated rehearsal.

Open [localhost:3000](http://localhost:3000). PostgreSQL migrations run in the `migrate` service before the API starts; the three ClickHouse schema files load on a fresh event-store volume. [Updating an existing installation (English reference)](docs/deployment.md#updates) requires separate ClickHouse migrations.

Enabling collectors is deliberate:

```bash
docker compose --profile syslog up -d
# After configuring Entra IDs and its separately provisioned client-secret file:
docker compose --profile entra up -d
```

AD exports and endpoint installs are operator-run workflows, documented in the [Microsoft guide (English reference)](docs/microsoft.md). Installing the server does not automatically scan the fleet.

Administrators can enroll scoped collectors in **Sources & coverage**, provision their one-time keys privately and rotate or revoke them. Endpoint, network and syslog collectors have bounded persistent delivery queues; pipeline status separates pending work, retained entries and unknown capture loss. Follow the [operations guide (English reference)](docs/collector-operations.md) for enrollment, restart recovery, authenticated monitoring and identity retention.

Optional [OIDC sign-in and SCIM provisioning (English reference)](docs/sso-scim.md) manage access to the console, including Microsoft Entra ID. They are disabled in the base deployment and use separate credentials from the inventory collector. Local administrator sign-in remains available for recovery.

## What is delivered

The table describes the repository source. Check [documentation and release availability](docs/README.md) for version boundaries. Record the exact commit, configuration and image digests you evaluate. Consult the [implementation handbook](docs/en/README.md), [15 October audit record](docs/audit-remediation-2026-10-15.md) and [repository governance](docs/repository-governance.md) for the qualification trail.

The console supports English, French and Simplified Chinese before and after sign-in. The language preference stays in the browser and defaults to English when unavailable. Raw source values and API identifiers retain their original form.

| Capability | Status and practical boundary |
|---|---|
| React investigation interface, catalog and governance workflow | Implemented; evaluate with your data |
| DNS/proxy parsers and syslog collector | Implemented; parser and listener must match the source |
| [Passive network analysis (English reference)](docs/network-analysis.md) | Zeek/Suricata/TShark metadata imports, optional offline PCAP or explicit live sensor, and `/network` evidence view; observed names do not prove AI requests |
| [AI cartography](docs/cartography.md) | All-source evidence topology with exact-window event drill-down and reported models/measurements; source and evidence filters, explicit coverage, plus the network/installation 3D view |
| [OTLP JSON metadata importer](docs/otel.md) | Imports a supported metadata-only GenAI trace export through scoped ingestion; qualifies the producing instrumentation layer and keeps missing usage unknown |
| [Continuous OTLP/HTTP and enterprise proxy collection](docs/continuous-collection.md) | Optional OTLP JSON/protobuf/gzip receiver, Netskope Application and Zscaler Cloud NSS Web; scoped private credentials and durable buffering; proxy observations do not prove inference usage |
| Endpoint agent | Implemented process/container/runtime/extension inventory; OS and fleet rollout verification pending |
| Browser extension inventory | Implemented per-installation state (version, enabled, install source, user, profile) for accessible local users/profiles on agent 0.3.0 hosts, version-change history and audited export in **Extensions**; presence evidence kept for the identity window, not usage |
| Microsoft Entra collector | Implemented service-principal inventory and optional grants; AI matching requires reviewed application-ID mappings; live tenant validation pending |
| On-prem Active Directory | OU-scoped read-only PowerShell exporter; RSAT/live AD validation pending |
| Generic event ingestion | Authenticated, bounded batches; custom adapters remain your integration work |
| Collector enrollment and recovery | Scoped one-time credentials, rotation/revocation, bounded local spools and explicit dead-letter replay; native/store CI results must be checked for the deployed commit |
| Model/token/cost evidence | Accepts instrumented metadata where supplied; network logs cannot produce these values |
| Other directories (LDAP, Okta, Google Workspace) | Custom ingestion contract available; native connectors planned |
| Docker Compose | Deployment package and CI service smoke provided; validate the first run |
| Kubernetes | Baseline for external stores; cluster, ingress, backup and scaling validation pending |
| OIDC SSO and SCIM 2.0 console provisioning | Implemented optional subset with Entra setup guide; live tenant interoperability validation pending |
| Isolated multi-tenancy, automated fleet management | Planned; one organization per install today |
| Inline blocking, prompt DLP, full behavioral analysis | Outside the current product |

## Architecture

![Open Shadow AI data flow from source signals to the investigation console through an authenticated API](docs/assets/architecture.svg)

[Editable draw.io diagram](docs/assets/architecture.drawio) · [Mermaid and data flow (English reference)](docs/architecture.md)

The Python package and environment variable prefix remain `shadai` for compatibility. The public project name is **Open Shadow AI**.

## Evidence, privacy and limits

The default configuration never stores URL paths, query strings or user agents. At ingestion, paths (without their query string) and user agents are compared in memory with catalog patterns scoped to each product's hosts; only the matched catalog entry is kept. Set `privacy.match_transient_signals: false` to skip that comparison. Treat usernames, device identifiers and directory exports as personal or organizational data. Set retention and access according to your deployment.

Per-observation identity membership expires independently (default at most 30 days); displayed counts are distinct observed identifiers, not staff headcount. Optional server pseudonymization affects new processing and does not scrub history or plaintext local spools. Risk scores retain their last calculated snapshot and expose a nullable calculation time and stale marker. Historical cleanup is an explicit bounded maintenance operation; see [identity retention and pseudonymization (English reference)](docs/collector-operations.md#retain-and-pseudonymize-identities).

DNS resolution indicates contact with a domain, not a completed AI interaction. An installed extension or directory application indicates presence or permission, not usage. The browser extension inventory supports incident review, not employee monitoring: its rows and export are limited to analysts and administrators, the current privacy setting applies to newly processed host/user labels while existing labels can retain their previous form until the next snapshot, and rows expire with the identity window. Model identifiers are declared evidence; token totals and costs require instrumentation. Cost calculations remain estimates unless reconciled against provider billing.

Unmanaged devices, unobserved encrypted DNS, local tools, shared domains, embedded SaaS AI and gateway bypasses can leave gaps. See the [coverage guide (English reference)](docs/collectors.md) and [market analysis (English reference)](docs/market-analysis.md).

## Contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md), submit a small reproducible change and include synthetic fixtures for collectors. Report vulnerabilities privately using [SECURITY.md](SECURITY.md).

Licensed under [Apache-2.0](LICENSE). Copyright Open Shadow AI contributors.

For sizing and rollout, see [capacity planning (English reference)](docs/capacity.md). Throughput claims require measurements on your workload.

## Author

Built and maintained by **[Alexandre Beguel](https://github.com/alebgl77)**, Agentic AI Architect and external CAIO based in Paris. He works on production GenAI, LLMOps, LLM FinOps and evidence-first AI governance. [beguel.com](https://beguel.com/) · [LinkedIn](https://www.linkedin.com/in/beguel/) · [Profile in English, French and Spanish](https://alebgl77.github.io/)
