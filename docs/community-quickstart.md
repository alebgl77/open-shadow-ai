# Community quickstart

[English](community-quickstart.md) | [FranÃ§ais](community-quickstart.fr.md)

[Install the fixed Linux prerelease community-linux-bc8103a934ad-preview.1: verified command for a demo or a fresh production kit](community-install.md)

[**Try a standalone demo**](#try-a-standalone-demo) Â· [**Prepare a Linux kit**](#prepare-a-linux-kit)

## Try a standalone demo

You need Git and an existing Docker Engine with Compose v2. From a fresh clone:

```bash
git clone https://github.com/alebgl77/open-shadow-ai.git
cd open-shadow-ai
docker compose -f docker-compose.demo.yml up --build -d
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). This runs only the maintained frontend on a dedicated bridge network, published only at `127.0.0.1:8080`. No tenants are configured; browser API connections are blocked by `connect-src 'none'`, and `/api` routes return 404. The build downloads public images, npm packages and security inputs. Runtime has fictional fixtures for nine source types, usage, governance and cartography, with no backend, stores, collectors, keys or real account. It demonstrates the interface; it does not qualify ingestion, throughput or live provider interoperability.

Direct links, reloads and exiting the demo stay standalone. Use the reset control to restore fixtures; edits reset on refresh. Stop only this demo project from the repository root:

```bash
docker compose -f docker-compose.demo.yml down
```

For the Node alternative, use **Node.js 22.22.2+ (22.x)** and start from the same checkout root:

```bash
cd frontend
npm ci
npm run demo
```

Open the printed local `/demo` address. This dedicated demo server has no API proxy; stop it with Ctrl+C. Return to the repository root before using the Linux path below.

## Prepare a Linux kit

Preparation needs **Linux**, Git **2.45+**, Python **3.12+** with `venv`, and an interactive terminal. Docker is needed later for builds and activation. From the repository root, explicitly install the small hash-locked preparation dependency and start the wizard:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --no-deps --only-binary=:all: -r requirements/community.lock
.venv/bin/python scripts/community-setup.py --output "$HOME/shadai-production"
```

`requirements/community.lock` contains only the existing **PyYAML 6.0.3** hashes. The explicit pip command downloads this public dependency; the wizard never installs packages or makes network calls. If the selected Python already has PyYAML, the entry point is `python3 scripts/community-setup.py --output "$HOME/shadai-production"`. Add `--lang fr` for French; English is the default. `--source-tree /absolute/path/to/repo` optionally selects another reviewed Git checkout. Help is available with `python3 scripts/community-setup.py --help` without installing the backend.

Choose **fresh** for a new installation or **existing** to retain an installation. A fresh setup generates an Open Shadow AI installation UUID; this is **not** a Netskope or Zscaler tenant UUID. Supply the stable deployment ID, application DNS name, distinct Zscaler ingress DNS name and Netskope HTTPS origin. Both providers are currently required. Optional advanced prompts cover collector/site/feed IDs, the initial UTC epoch, public CA choices and the private `/24` subnet/addresses. No key, password or private certificate is requested.

The wizard validates and reviews the public settings before confirmation, then creates a **new** sealed kit. An existing output directory is refused. It does not install Docker, change firewall/systemd settings, obtain certificates, enroll collectors or start services. Keep the public `config/production.json` for upgrades. For manual changes, edit a copy of that public input outside the sealed kit, then prepare a new kit; do not edit generated files.

For an existing installation, load its public configuration and choose **existing**:

```bash
.venv/bin/python scripts/community-setup.py \
  --from-config "$HOME/shadai-production/config/production.json" \
  --output "$HOME/shadai-production-next"
```

This retains the installation UUID and public advanced settings, including existing application mappings. Preserve the deployment ID, collector/site/feed identities and collection window with their existing state. A nonempty `declared_applications` mapping needs the [full hash-locked project environment](production-delivery.md#python-locks); dependency preflight refuses before questions when it is unavailable and never drops the mappings.

Next, follow the [Linux production guide](linux-production.md): provision certificates and core keys, perform the documented checks and builds, start the core, create scoped enrollments, provision the separate CASB keys, then check and activate collectors. These remain deliberate operator actions; preparing a kit proves neither tenant connectivity nor production capacity.
