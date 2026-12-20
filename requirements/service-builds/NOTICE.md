# Maintained service recipe 9

These recipes use PostgreSQL 16.16, Redis 7.4.11, ClickHouse 25.8.33.6,
gosu 1.19, node_exporter 1.12.1 and Prometheus 3.15.0. They replace the final
executables and Alpine packages flagged by the mandatory security gate.
The project maintains these builds independently of publisher releases.

Sources are bound to the official release commits and SHA256 bytes in
`manifest.json`. gosu and node_exporter use the GitHub release archive of the
tagged commit. Prometheus uses the publisher's Go module zip
`github.com/prometheus/prometheus@v0.315.0` (the module version of tag
v3.15.0, commit 5241a27f): `go mod download` fetches it through
`proxy.golang.org`, the Go checksum database `sum.golang.org` authenticates its
`h1:` hash, and the recipe additionally compares the reported hash, the
reported origin commit and the zip's SHA256 bytes with the manifest before
unpacking it. The module zip is the complete release tree without nested
modules; it does not contain the generated web UI. Go 1.27.5 is the official
multiarch image recorded in `requirements/images.json`; automatic toolchain
downloads are disabled. `go.mod`, `go.sum` and `modules.txt` fix the module
graph. Go verifies downloads through `proxy.golang.org` and `sum.golang.org`,
verifies the module cache, checks the complete selected graph and builds with
`-mod=readonly`, `CGO_ENABLED=0`, `-trimpath` and `-buildvcs=false`.

Recipe 8 refreshes the immutable official PostgreSQL 16.16 base index.
The five maintained service tags and recipe labels advance together. The
Go compiler, Go publisher sources and module graphs follow recipe 7.
The nginx-unprivileged 1.30.9 frontend base index is also
refreshed. Both official base configurations retain their exact runtime
settings on amd64 and arm64. Native image evidence and scans are required
for the rebuilt outputs.

Recipe 8 also selects BusyBox, busybox-binsh and ssl_client 1.37.0-r35 on
Alpine 3.24. amd64 retains the exact publisher-signed APK bytes. Because the
official stable arm64 repository still publishes vulnerable r32, arm64 uses
a project rebuild of the unmodified Alpine stable APKBUILD at commit
6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c, authenticated by the signed official
x86_64 package index. The complete 49-patch set and all 86 recipe files,
upstream source, configuration and exact 46-package signed native build
dependency closure are locked under `busybox/`. Standard abuild runs offline
with the pinned native Alpine toolchain. Only the three reviewed r35 APKs
leave the trusted build stage. The fresh package-signing private key lives
only on BuildKit tmpfs; its public key is mounted read-only for installation
and is not added to the final trust store. These ARM bytes are project
rebuilds, not Alpine publisher-signed artifacts. Per-build hashes verify
the handoff; authenticated inputs and final signed OCI provenance establish
the source boundary. Ephemeral package signatures are not deterministic.

The recipe fetches the exact commit from the official GitHub aports mirror:
`https://codeload.github.com/alpinelinux/aports/tar.gz/6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c`,
14,236,075 bytes, SHA256
`d8cef8fcaf10ce4c3f1138b020a4bd9de9ef8dc8adcefceff1f98f9edda28e65`,
with a 32MiB download cap. It extracts only the exact 86 reviewed regular
BusyBox source files and verifies their unchanged hashes and recipe checksums.
The full repository archive remains builder-only. The distributed source
bundle contains a compact archive of those 86 files; its validator checks
complete membership, file types and every inner SHA256. Unrelated repository
files are neither extracted nor distributed. GitLab is not a required input.

The ARM image distributes complete corresponding source and build/install
instructions in `/usr/share/shadai/busybox-source/SOURCE.tar.gz`, with its
per-build SHA256 in `SOURCE.sha256` beside it. The bundle includes the exact
upstream tarball, complete aports recipe and all 49 patches/config/helper
files, GPL-2.0 license, input locks and project build scripts. No signing key
is included. Native ARM compilation, runtime behavior and final image scans
remain mandatory qualification; local emulation timing does not prove them.
Redis stays on the separately reviewed Alpine 3.21 publisher r15 packages.

Recipe 7 updates the Prometheus OpenTelemetry Go SDK and trace API to 1.47.0.
The core API, metric API and metric SDK also move to 1.47.0. The core API
now imports the log API, pinned as an indirect dependency at 1.47.0.
The OTLP exporters stay at 1.46.0. The compiler, publisher sources,
Alpine packages and the other two Go module graphs are unchanged.

Recipe 6 uses Go 1.27.5 and refreshes the Alpine packages after older
revisions left the public repositories. The node_exporter and Prometheus
graphs select x/net 0.64.0, x/crypto 0.60.0, x/sys 0.50.0, x/text 0.44.0,
x/sync 0.25.0 and x/term 0.48.0. The complete module inventories also
track x/mod 0.42.0 and x/tools 0.52.0. Prometheus updates
github.com/klauspost/compress from 1.20.0 to 1.20.2. The gosu graph stays
unchanged. All five local image tags and recipe labels advance together.
ClickHouse uses Alpine 3.24 musl and musl-utils 1.2.6-r3.

The PostgreSQL 16.16 base supplies gosu 1.20. Its inherited environment
variable `GOSU_VERSION=1.20` describes the publisher layer. The maintained
recipe replaces the executable with gosu 1.19 rebuilt from the reviewed
source and verifies the actual `gosu --version` output and privilege drop.
Use the binary and its build evidence to identify the installed version.

## Historical recipes 2 and 3

Every publisher source is unchanged. Recipe 2 compiles gosu and node_exporter with
Go 1.26.9, the fixed standard library reported for CVE-2026-78667,
CVE-2026-78669, CVE-2026-97031, CVE-2026-78659, CVE-2026-78660, CVE-2026-94440
and CVE-2026-97030, which the security gate found in recipe 1's Go 1.26.6
binaries. gosu updates x/sys 0.1.0 to 0.44.0, the fixed version reported
for CVE-2026-39824; that module requires the Go language directive to move
from 1.20 to 1.25.0. Recipe 3 additionally updates github.com/moby/sys/user
from 0.1.0 to the exact 0.4.1 release for CVE-2026-61801 / GHSA-mjcv-p78q-w5fw
(affected versions through 0.4.0). The selected graph still contains only
that module and x/sys 0.44.0; the Go directive and compiler remain unchanged.
The checksum database authenticates both new module checksums; superseded
checksums retained in go.sum do not select those older versions.
node_exporter updates x/net 0.57.0 to 0.60.0, the fixed version reported for
CVE-2026-78669, CVE-2026-78659 and CVE-2026-78660 in that module. x/net 0.60.0
requires x/crypto 0.57.0 (superseding recipe 1's 0.56.0, which fixed
CVE-2026-56855 and CVE-2026-78662), x/sys 0.47.0 to 0.48.0 and x/text 0.42.0
(superseding recipe 1's 0.41.0); x/text 0.42.0 requires x/sync 0.22.0 to
0.23.0. Its Go language directive stays at the required 1.26.0. Those modules'
own requirements also move x/term to 0.46.0, x/mod to 0.41.0 and x/tools to
0.49.0 in the complete selected graph; none of the three is built into the
binary. No other selected module version changes in either maintained build.
The reviewed `go.mod.diff` and upstream module files record that difference.
The node_exporter binary reports `1.12.1-shadai.3`; gosu retains its upstream
1.19 version and reports the new compiler. Image labels identify maintenance
recipe 3 and the upstream source commit.

Prometheus rebuilds `prometheus` and `promtool` from the 3.15.0 release source
with Go 1.26.9 for the same standard library advisories (CVE-2026-78667,
CVE-2026-78669, CVE-2026-97031, CVE-2026-78659, CVE-2026-78660, CVE-2026-94440
and CVE-2026-97030) and updates x/net 0.58.0 to 0.60.0, the fixed version
reported for CVE-2026-78669, CVE-2026-78659 and CVE-2026-78660 in that module,
which the gate found in the official `prom/prometheus:v3.15.0` binaries.
x/net 0.60.0 requires x/crypto 0.56.0 to 0.57.0, x/sys 0.47.0 to 0.48.0,
x/term 0.45.0 to 0.46.0 and x/text 0.41.0 to 0.42.0; x/text 0.42.0 requires
x/sync 0.22.0 to 0.23.0. Its Go language directive stays at 1.26.0. Those
modules' own requirements also move x/mod 0.38.0 to 0.41.0 in the complete
selected graph; x/mod is not built into either binary. No other selected
module version changes; `go.mod.diff` and the upstream module files record
that difference. The web UI is not compiled here: the recipe downloads
the publisher's release asset `prometheus-web-ui-3.15.0.tar.gz` (pinned by the
SHA256 the publisher lists in its release `sha256sums.txt` and re-verified on
download), unpacks it under `web/ui` and reproduces the publisher's
`scripts/compress_assets.sh` with the build stage's busybox tools: every asset
is gzip-compressed beside its original and the sorted `.gz` paths are embedded
through `embed.go`. Both binaries are built with the publisher's `netgo` and
`builtinassets` tags and report `3.15.0-shadai.3`. The final runtime is the
official `prom/prometheus:v3.15.0` image with only `/bin/prometheus` and
`/bin/promtool` replaced; its `nobody` user, working directory, entrypoint,
example configuration and volume are inherited unchanged.

GO-2026-5932 continues to cover the separate OpenPGP module. The native
scans and exact inventory checks establish which modules the rebuilt
binaries contain. Principal versions come from the existing source and
binary evidence.
The x/sys advisory concerns Windows NewNTUnicodeString; its module update
does not establish that this Windows function is present in a Linux binary.

OpenSSL APKs come from the official Alpine repository for the runtime's
existing distribution and native architecture. Redis uses 3.3.7-r2 on Alpine
3.21. PostgreSQL, ClickHouse and the frontend use 3.5.10-r0 on Alpine 3.24.
Every APK has an independent SHA256 pin and an official RSA signature.
`apk add --no-network` still verifies that signature against the base image's
trusted keys. No global upgrade or untrusted-package option is used.

PostgreSQL, ClickHouse and the frontend install zlib 1.4-r0 from Alpine 3.24.
Redis installs zlib 1.4-r0 from Alpine 3.21. The manifest pins each native
archive by architecture, SHA256 and size. Both branches retain the fix
for CVE-2026-85091. Native builds must verify the official APK
signatures, exact installed version and bound final-runtime scans before
remediation is established. Local archive/hash checks do not verify a
signature or prove the rebuilt image is free of the advisory.

PostgreSQL, ClickHouse and the frontend install BusyBox 1.37.0-r32 from
Alpine 3.24. Redis uses BusyBox 1.37.0-r15 from Alpine 3.21. The matching
`busybox-binsh` and `ssl_client` packages are updated alongside `busybox`
for CVE-2026-140044. All three packages must pass the same native
signature, version and archive checks.

gosu, node_exporter and Prometheus are Apache-2.0 licensed. Their unmodified
publisher LICENSE files (and Prometheus's NOTICE) are retained here and copied
into their runtime images.
The runtime also contains the Go toolchain's BSD license, the selected module
graph and third-party LICENSE/NOTICE/COPYING/COPYRIGHT files collected from
the verified module cache. Base image and Alpine package licenses remain
those supplied by their official publishers.

The local Compose tags name a recipe version; they do not claim immutable
output digests before building. OCI archives, their measured config/manifest
digests, linked SBOM/provenance and complete final-runtime security reports
are required in CI on both supported architectures. Replacing a file in an
image layer does not physically remove its earlier bytes from lower layers.
These recipes do not claim bit-for-bit OS or binary reproduction, or freedom
from all advisories. Fixable high/critical runtime advisories must still fail.

To maintain a recipe, review a targeted publisher release/package update,
resolve its raw official index on both architectures, verify source archives
and signed APK bytes, regenerate the isolated readonly Go graph if needed,
review the dependency difference and refresh every input SHA256 in the
manifest. Bump the maintenance recipe/tag and its verifier contract together.
Run the offline/registry verifier, service-build tests, native OCI evidence
and security gates, then qualify Compose startup and copied-volume restore.
Publishing or deploying an output image is a separate operation. Kubernetes
requires reviewed immutable external image references; these local recipe
tags do not satisfy that contract.

Primary sources: [gosu 1.19](https://github.com/tianon/gosu/releases/tag/1.19),
[node_exporter 1.12.1](https://github.com/prometheus/node_exporter/releases/tag/v1.12.1),
[Prometheus 3.15.0](https://github.com/prometheus/prometheus/releases/tag/v3.15.0),
[Prometheus module zip](https://proxy.golang.org/github.com/prometheus/prometheus/@v/v0.315.0.zip),
[Prometheus checksum database entry](https://sum.golang.org/lookup/github.com/prometheus/prometheus@v0.315.0),
[Go downloads](https://go.dev/dl/),
[Go certificate trust fix](https://pkg.go.dev/vuln/GO-2026-6809),
[x/net parser allocation fix](https://pkg.go.dev/vuln/GO-2026-6860),
[x/net renderer namespace fix](https://pkg.go.dev/vuln/GO-2026-6866), [Go checksum database](https://go.dev/ref/mod#authenticating),
[Alpine package repositories](https://dl-cdn.alpinelinux.org/alpine/),
[x/sys advisory](https://pkg.go.dev/vuln/GO-2026-5024),
[moby/sys/user advisory](https://github.com/advisories/GHSA-mjcv-p78q-w5fw),
[x/crypto SSH advisories](https://pkg.go.dev/vuln/GO-2026-6354),
[second SSH advisory](https://pkg.go.dev/vuln/GO-2026-6355),
[GO-2026-5932 module ranges](https://vuln.go.dev/ID/GO-2026-5932.json).

Recipe 9 updates PostgreSQL krb5-libs to 1.22.5-r0 using an authenticated Alpine
publisher APK on amd64 and the exact official stable source recipe on arm64.
The latter is an Open Shadow AI project rebuild, not Alpine publisher output.
The unmodified recipe selects !check: publisher checks are not selected, and
abuild completion does not claim make check-unix passed. Separate project
library initialization and native PostgreSQL/runtime security qualification
remain required. The pristine corresponding source and complete attribution
are documented in krb5/README.md. krb5-conf and runtime settings are preserved.
