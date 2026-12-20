# Install the community Linux preview

[English](https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/INSTALL.md) | [Français](https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/INSTALL.fr.md)

Use the fixed [community-linux-bc8103a934ad-preview.1 prerelease](https://github.com/alebgl77/open-shadow-ai/releases/tag/community-linux-bc8103a934ad-preview.1) to try the standalone demo or prepare a **new** production kit. These commands download and verify the installer before running it. No repository clone is needed to start.

## Before you begin

- Use **Linux amd64 or arm64**, **Python 3.12+**, and a regular account. Do not run these commands as root or with `sudo`.
- Have Bash, coreutils (`sha256sum`, `mktemp`, `stat`, `rm`, `timeout`) and `curl` installed. The installer does not install system packages.
- Allow HTTPS downloads of public release assets. The demo also downloads public images, npm packages and build/security inputs; production preparation downloads source and the pinned public PyYAML package.
- Use a **new** destination under an existing safe parent directory, normally your home. Existing destinations are refused. A parent path through a symbolic link or an unsafe writable directory is refused.

The commands use English. The [French guide](https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/INSTALL.fr.md) uses `--lang fr`.

## Try the demo

You also need an existing **Docker Engine with Compose v2**, accessible from your account through the local `/var/run/docker.sock` socket. Port **127.0.0.1:8080** must be free. Git and pip are not required for this mode.

Copy the whole block into a terminal:

```bash
env -i HOME="$HOME" PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C /bin/bash --noprofile --norc -c '
set -euo pipefail
umask 077
for tool in python3 curl sha256sum mktemp stat rm timeout; do command -v "$tool" >/dev/null || { printf "Missing prerequisite: %s\n" "$tool" >&2; exit 2; }; done
python3 -I -S -B -c "import os,sys; sys.exit(0 if sys.platform == \"linux\" and sys.version_info >= (3,12) and os.geteuid() != 0 else \"Linux, Python 3.12+, and a non-root account are required.\")"
tmp=$(mktemp /tmp/shadai-install.XXXXXXXXXX)
identity=""
cleanup() { if [ -n "$identity" ] && [ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp" 2>/dev/null)" = "$identity" ]; then rm -- "$tmp"; fi; }
trap cleanup EXIT
trap "exit 130" INT
trap "exit 143" TERM
identity=$(stat -c "%d:%i:%u" -- "$tmp")
(
    ulimit -f 2048
    exec timeout --kill-after=2s 65s curl -q --proto "=https" --proto-redir "=https" \
        --tlsv1.2 --location --fail --silent --show-error --max-time 60 --connect-timeout 10 \
        --max-redirs 5 --max-filesize 2097152 --proxy "" --output "$tmp" \
        "https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/install-community.py"
)
[ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp")" = "$identity" ] || exit 2
printf "%s  %s\n" "73c43e24c0a477be5a6254ed906d1238fe72704e30156ebd73b74fdef6affdea" "$tmp" | sha256sum --check --status || { printf "Installer verification failed.\n" >&2; exit 2; }
python3 -I -S -B "$tmp" "$@"
' shadai-installer demo --lang en
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). Local files are in **`$HOME/shadai-community-demo`**. The interface uses fictional data, with no backend, collectors or tenant accounts. It does not test live ingestion or provider connectivity.

The installer creates a separate demo project and prints **Stop/remove** commands containing the full IDs of its container and networks. Save and use those commands, removing the container before its networks, to stop only this installation. The existing system Docker service remains your prerequisite.

<details>
<summary><strong>Prepare a fresh production kit instead</strong></summary>

You also need **Git 2.45+**, Python's **`venv` and `ensurepip`**, and an **interactive controlling terminal**. Docker is needed later for activation; this preparation command does not use it. It installs only **PyYAML 6.0.3**, from its hash-locked binary package, in a private environment under the new destination.

Have these public settings ready: a stable deployment ID, the application DNS name, a distinct Zscaler ingress DNS name and the Netskope HTTPS origin. Both Netskope and Zscaler are required. The assistant generates a new Open Shadow AI installation UUID; this is separate from your providers' tenant identifiers. Review the settings before confirming. Do not enter keys, passwords or private certificates.

Copy the whole block into a terminal:

```bash
env -i HOME="$HOME" PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C /bin/bash --noprofile --norc -c '
set -euo pipefail
umask 077
for tool in python3 curl sha256sum mktemp stat rm timeout; do command -v "$tool" >/dev/null || { printf "Missing prerequisite: %s\n" "$tool" >&2; exit 2; }; done
python3 -I -S -B -c "import os,sys; sys.exit(0 if sys.platform == \"linux\" and sys.version_info >= (3,12) and os.geteuid() != 0 else \"Linux, Python 3.12+, and a non-root account are required.\")"
tmp=$(mktemp /tmp/shadai-install.XXXXXXXXXX)
identity=""
cleanup() { if [ -n "$identity" ] && [ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp" 2>/dev/null)" = "$identity" ]; then rm -- "$tmp"; fi; }
trap cleanup EXIT
trap "exit 130" INT
trap "exit 143" TERM
identity=$(stat -c "%d:%i:%u" -- "$tmp")
(
    ulimit -f 2048
    exec timeout --kill-after=2s 65s curl -q --proto "=https" --proto-redir "=https" \
        --tlsv1.2 --location --fail --silent --show-error --max-time 60 --connect-timeout 10 \
        --max-redirs 5 --max-filesize 2097152 --proxy "" --output "$tmp" \
        "https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/install-community.py"
)
[ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp")" = "$identity" ] || exit 2
printf "%s  %s\n" "73c43e24c0a477be5a6254ed906d1238fe72704e30156ebd73b74fdef6affdea" "$tmp" | sha256sum --check --status || { printf "Installer verification failed.\n" >&2; exit 2; }
python3 -I -S -B "$tmp" "$@"
' shadai-installer prepare-production --lang en
```

When it reports **`status=prepared`**, the configured kit is in **`$HOME/shadai-community-production/production`**. Its public settings are in **`$HOME/shadai-community-production/production/config/production.json`**. Keep this configuration for later changes and upgrades.

The assistant prepares files only. It does not start production services, obtain certificates, create secrets, enroll collectors or contact your tenants. Next follow the [Linux production activation guide](https://github.com/alebgl77/open-shadow-ai/blob/bc8103a934adb5c9ced4cfbc3dc03c2819390fc8/docs/linux-production.md) to provision certificates and core keys, perform the documented checks and builds, then enroll and activate the required collectors with their separate keys. Your environment still needs its own acceptance checks.

</details>

## Choose another directory or maintain an installation

To choose a different location, add `--directory "/absolute/path/to/new-directory"` at the **end** of the selected command, after `--lang en`. The parent must already exist and the destination must not exist. Paths with spaces are supported when quoted. For production, the prepared kit will be inside that directory's `production` subdirectory.

This command supports fresh destinations only. It does not overwrite or resume an installation, import an existing configuration, install Docker or use global pip. For upgrades, existing installations and advanced settings, follow the [manual community quickstart](https://github.com/alebgl77/open-shadow-ai/blob/bc8103a934adb5c9ced4cfbc3dc03c2819390fc8/docs/community-quickstart.md#prepare-a-linux-kit) and [Linux production guide](https://github.com/alebgl77/open-shadow-ai/blob/bc8103a934adb5c9ced4cfbc3dc03c2819390fc8/docs/linux-production.md). After a failure, retain the output and any reported resource IDs for review; do not rerun into the same directory.

## What this preview contains

This is a distribution preview of component **0.3.0**, with application source fixed at **`bc8103a934adb5c9ced4cfbc3dc03c2819390fc8`**. The archived Linux kit is **DRAFT — configuration required**; its example addresses are not deployable settings. The fresh-production assistant creates a separate kit from the settings you confirm. Preparing it does not certify tenant interoperability or production capacity.

The fixed release provides the archive, public draft configuration, installer, these English/French instructions, release manifest and `SHA256SUMS`. The archive SHA-256 is `c9ed3d8dadcf10af2c2ea510eca81429b7838c87ed9e96b90375b30e444d5998`. The commands above contain the exact reviewed installer SHA-256 and use this versioned release URL.
