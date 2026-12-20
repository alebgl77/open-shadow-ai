"""Check immutable image references and optionally verify official registry manifests."""

import argparse
import hashlib
import json
import re
import shlex
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r"^[a-z0-9./-]+:v?\d+\.\d+[a-zA-Z0-9._-]*@sha256:[a-f0-9]{64}$")
ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    ]
)
SERVICES = ("postgres", "clickhouse", "redis", "node-exporter", "prometheus")
RECIPE_VERSION = 9
APP_IMAGES = ("api", "worker", "collector", "test", "frontend")
BUILD_IMAGES = ("python", "node", "nginx", "trivy", "buildkit", "sbom-generator", "golang",
                "postgres-base", "clickhouse-base", "redis-base", "node-exporter-base", "prometheus-base")
ROLES = {**dict.fromkeys(BUILD_IMAGES, "build-only"), **dict.fromkeys(SERVICES, "derived-runtime")}
VERSIONS = {"postgres": "16.16", "clickhouse": "25.8.33.6", "redis": "7.4.11", "node-exporter": "1.12.1",
            "prometheus": "3.15.0"}
SERVICE_BASES = {"postgres-base": "postgres:16.16-alpine3.24",
                 "clickhouse-base": "clickhouse/clickhouse-server:25.8.33.6-alpine",
                 "redis-base": "redis:7.4.11-alpine3.21",
                 "node-exporter-base": "quay.io/prometheus/node-exporter:v1.12.1",
                 "prometheus-base": "prom/prometheus:v3.15.0"}
GO_COMPONENTS = ("gosu", "node-exporter", "prometheus")
# Every Go source is an exact publisher release commit. gosu and node_exporter are bound to the
# GitHub release archive; Prometheus is bound to the publisher's Go module zip, which the Go
# checksum database authenticates (h1) and which is additionally pinned by its SHA256 bytes.
GITHUB_ARCHIVES = {"gosu": ("tianon/gosu", "1.19"), "node-exporter": ("prometheus/node_exporter", "v1.12.1")}
GO_MODULE_ZIPS = {"prometheus": ("prometheus/prometheus", "v3.15.0", "v0.315.0")}
GO_MODULE_FIELDS = {"source_kind", "repository", "tag", "commit", "module", "module_version", "zip_h1",
                    "source_url", "source_sha256", "archive_prefix", "web_ui"}
GO_DELTAS = {
    "gosu": (("go 1.20\n", "go 1.25.0\n"),
             ("github.com/moby/sys/user v0.1.0\n", "github.com/moby/sys/user v0.4.1\n"),
             ("golang.org/x/sys v0.1.0", "golang.org/x/sys v0.44.0")),
    "node-exporter": (("go 1.25.0\n", "go 1.26.0\n"), ("golang.org/x/sys v0.47.0", "golang.org/x/sys v0.50.0"),
                      ("golang.org/x/crypto v0.54.0", "golang.org/x/crypto v0.60.0"),
                      ("golang.org/x/net v0.57.0", "golang.org/x/net v0.64.0"),
                      ("golang.org/x/sync v0.22.0", "golang.org/x/sync v0.25.0"),
                      ("golang.org/x/text v0.40.0", "golang.org/x/text v0.44.0")),
    "prometheus": (("github.com/klauspost/compress v1.20.0", "github.com/klauspost/compress v1.20.2"),
                   ("go.opentelemetry.io/otel v1.46.0", "go.opentelemetry.io/otel v1.47.0"),
                   ("go.opentelemetry.io/otel/metric v1.46.0", "go.opentelemetry.io/otel/metric v1.47.0"),
                   ("go.opentelemetry.io/otel/sdk v1.46.0", "go.opentelemetry.io/otel/sdk v1.47.0"),
                   ("go.opentelemetry.io/otel/trace v1.46.0", "go.opentelemetry.io/otel/trace v1.47.0"),
                   ("go.opentelemetry.io/proto/otlp v1.11.0 // indirect",
                    "go.opentelemetry.io/otel/log v1.47.0 // indirect\n\t"
                    "go.opentelemetry.io/proto/otlp v1.11.0 // indirect"),
                   ("golang.org/x/sync v0.22.0", "golang.org/x/sync v0.25.0"),
                   ("golang.org/x/sys v0.47.0", "golang.org/x/sys v0.50.0"),
                   ("golang.org/x/text v0.41.0", "golang.org/x/text v0.44.0"),
                   ("golang.org/x/crypto v0.56.0", "golang.org/x/crypto v0.60.0"),
                   ("golang.org/x/net v0.58.0", "golang.org/x/net v0.64.0"),
                   ("golang.org/x/term v0.45.0", "golang.org/x/term v0.48.0")),
}
BUSYBOX = {release: dict.fromkeys(("busybox", "busybox-binsh", "ssl_client"), version)
           for release, version in (("v3.24", "1.37.0-r35"), ("v3.21", "1.37.0-r15"))}
BUSYBOX_INPUT_FILES = {
    ".gitattributes": "a79691a93b46e49ce460c26ef22afcc03d6eca1e63bf2edbc20e96159510f6c9",
    "archive-paths.txt": "22636e3f39a71532673330e74562f8b8eec6c990b9d55b9684418d0bcfbaf43d",
    "build.sh": "bff1a779c16ddf8c8709b294400a11264f27368e80bb165ce74aaaa20d0c2247",
    "inputs.lock": "c223dcd567f440db5191ed56f3f9d8bbd518400a87083cad145e309aec3d6f05",
    "install.sh": "26606ffc0a3c4ebde39aa2fef2bafcb899fe297c8e0f8d232cb5939a6c7cd6b2",
    "package-paths.txt": "b7a3a284b1d059daeff498a0ad48ffeda3bf3454ad5288662718aa7782d67bee",
    "README.md": "92fb07ed077960a05d72184912c962d5adcc64043b5b551a1d74125fe5318d94",
    "sources.sha256": "2efe1753f2856e427cdf2e15a6035ceade8a4cbe7206d62088ecaf9f9f00ff24",
}
BUSYBOX_DIRECTORIES = ("requirements/service-builds/busybox", "frontend/maintenance/busybox")
BUSYBOX_COMPONENT = {
    "version": "1.37.0-r35", "aports_commit": "6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c",
    "source_kinds": {"x86_64": "alpine-publisher", "aarch64": "project-rebuild"},
    "patches": 49, "aports_files": 86, "build_dependencies": 46, "builder": "golang",
    "publisher_index_sha256": "bf88cbf3c799be47d2b39a3837cd1216c7ae9264808c33e54870fb40dcb0ed26",
    "build_dependency_index_sha256": "805741d8c4a72840dbcf6eff6da92bb8db5050841beb46fdfc2816d857a73ae2",
    "publisher_key_sha256": "207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f",
    "build_dependency_key_sha256": "d11f6b21c61b4274e182eb888883a8ba8acdbf820dcc7a6d82a7d9fc2fd2836d",
    "input_lock": "requirements/service-builds/busybox/inputs.lock",
    "source_bundle": "/usr/share/shadai/busybox-source/SOURCE.tar.gz",
    "source_transport": {
        "url": "https://codeload.github.com/alpinelinux/aports/tar.gz/6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c",
        "sha256": "d8cef8fcaf10ce4c3f1138b020a4bd9de9ef8dc8adcefceff1f98f9edda28e65",
        "bytes": 14236075, "distribution": "builder-only", "download_cap_bytes": 33554432,
    },
}
KRB5_DIRECTORY = "requirements/service-builds/krb5"
KRB5_INPUT_FILES = {'.gitattributes': 'a79691a93b46e49ce460c26ef22afcc03d6eca1e63bf2edbc20e96159510f6c9',
 'archive-paths.txt': '498b0c2af68b375dc216844a76e0a891bf9518927cf17a8e0de2247d11730ee8',
 'build.sh': '5e8cac7dc5060506110ba104a7c76241b981c5cb5fc5477dadfa5e3237e35cae',
 'inputs.lock': '870024be8d857a72e890f740b64d7cf275d5fec90868da298b7121011fd753b0',
 'install.sh': 'd917b2d20da53f34c06616faa0de4dc5f41dd1e70d81f4189c5bb5a7828a78c9',
 'package-paths.txt': '17b59e78f1ebe6d8ca013e540f648984e70f627ede63948602037b872af227a6',
 'README.md': '40cf003d992f035cf3c5a32aff7a79bcc83ae5161378259725692f8c49866f09',
 'sources.sha256': '810925a48ad906402a1e99d42c38e937b7d5d573369ddeb09f4d1566620f87d9'}
KRB5_COMPONENT = {'version': '1.22.5-r0',
 'aports_commit': '5802d23950b2684d1cd25f7103c37d7848f5d7a1',
 'source_kinds': {'x86_64': 'alpine-publisher', 'aarch64': 'project-rebuild'},
 'patches': 1,
 'aports_files': 5,
 'build_dependencies': 102,
 'builder': 'golang',
 'publisher_index_sha256': '3b58d73136a746128f6fedc46e6b05730bd5f3f04efa5b108c9c021ef119856e',
 'build_dependency_index_sha256': '805741d8c4a72840dbcf6eff6da92bb8db5050841beb46fdfc2816d857a73ae2',
 'publisher_key_sha256': '207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f',
 'build_dependency_key_sha256': 'd11f6b21c61b4274e182eb888883a8ba8acdbf820dcc7a6d82a7d9fc2fd2836d',
 'input_lock': 'requirements/service-builds/krb5/inputs.lock',
 'source_bundle': '/usr/share/shadai/krb5-source/SOURCE.tar.gz',
 'publisher_check_selection': '!check',
 'publisher_check_status': 'not_selected',
 'source_transport': {'url': 'https://codeload.github.com/alpinelinux/aports/tar.gz/5802d23950b2684d1cd25f7103c37d7848f5d7a1',
                      'sha256': 'f62ddc125938c9101aacf5e94fb63643dcf8693b5b38aaf153cfd42901f484dd',
                      'bytes': 14236048,
                      'distribution': 'builder-only',
                      'download_cap_bytes': 33554432},
 'upstream_source': {'url': 'https://web.mit.edu/kerberos/dist/krb5/1.22/krb5-1.22.5.tar.gz',
                     'sha256': 'b46a99a5e56ea8f027e9315dd0a149f37b72257d56c61d415d6293d43674f43d',
                     'sha512': ('dd49c36e06e1df8cfc1ddc81f37c46488c26370cffc8e0468d40736da8a87bc4'
                                '64449826233d53acd8f5c7c7d72d2541235f2d888f17a7dbd92ac362397c7691'),
                     'bytes': 8770773}}
APK_VERSIONS = {"postgres": ("v3.24", {"zlib": "1.4-r0", "libcrypto3": "3.5.10-r0", "libssl3": "3.5.10-r0",
                                      **BUSYBOX["v3.24"], "krb5-libs": "1.22.5-r0"}),
                "clickhouse": ("v3.24", {"libcrypto3": "3.5.10-r0", "libssl3": "3.5.10-r0", "zlib": "1.4-r0",
                                        "musl": "1.2.6-r3", "musl-utils": "1.2.6-r3", **BUSYBOX["v3.24"]}),
                "redis": ("v3.21", {"libcrypto3": "3.3.7-r2", "libssl3": "3.3.7-r2", "zlib": "1.4-r0",
                                   **BUSYBOX["v3.21"]})}
APK_BYTES = {
    ("v3.24", "x86_64", "krb5-libs"): ("3a900c49c9e56dd4350f53cc8bf906b7d92aaa95b7f7467d677329bce8dd01c5", 767566),
    ("v3.24", "x86_64", "busybox"): ("a3b1ce37f7196f6996a01815b530cbabbef2240880d453302b5a6e5bc9f24dc2", 505165),
    ("v3.24", "x86_64", "busybox-binsh"): ("be137b9cc3e728ce2535d1f32eaeb7700865e7595562c61a2962913e21bf7b6e", 1567),
    ("v3.24", "x86_64", "ssl_client"): ("80d68aab6e9dbab419e3c0b1db4ad09ba3bd383fcb70661508fc2f1a2625bbcf", 4685),
    ("v3.21", "x86_64", "busybox"): ("67e1e173513bb4d066b8961c3c3c445822567a744d5ed3b3a2c1eb384077cd5c", 506066),
    ("v3.21", "x86_64", "busybox-binsh"): ("4954cf9708800af5ec91606b746e08e1553ea13b0e3a807e6147c06c5cdaa5bd", 1512),
    ("v3.21", "x86_64", "ssl_client"): ("478b3e128a19f09bd77344101f0ee212dfb7e9a4a4fa0044df6c308cda2778b9", 4642),
    ("v3.21", "aarch64", "busybox"): ("2e68f256500e52f2a99b82d19a9499fa8bd8c4ef5621eeec0a575618811b9130", 524961),
    ("v3.21", "aarch64", "busybox-binsh"): ("172a21fac20f22e96424f187bf5bc8a57bf515180693df1f0225c19aeffd13d5", 1491),
    ("v3.21", "aarch64", "ssl_client"): ("2667d7f96ede5377d11888c7c9d2c2aa10465beac6febccd44e4ce34c368e102", 5022),
    ("v3.21", "x86_64", "libcrypto3"): ("3c6fb1c90a974ef0fc83687868712340ca3df3ef5206cfc79fd81ff16f22596a", 1830965),
    ("v3.21", "x86_64", "libssl3"): ("00e674d00a80c9808580546dd388093c1c67f21628a9d70e27628bddc86a31e8", 358256),
    ("v3.21", "aarch64", "libcrypto3"): ("2303cca13dc8bba5798744a68abd07530abb35ab339d9cc4640fc53276049af0", 2149751),
    ("v3.21", "aarch64", "libssl3"): ("d494a0a211dd78a8055c24885fc06375eabb79c82ae797f7f694cefbf3653b79", 349337),
    ("v3.24", "x86_64", "libcrypto3"): ("4d83ddbbfb98473a7a203abcef0388a1ded210d9e08d9605cc3efb1f5904c817", 1981271),
    ("v3.24", "x86_64", "libssl3"): ("f854b75592662f5cf4057386deda2af70b88cf24c688ab516c45bb08039534a4", 383411),
    ("v3.24", "aarch64", "libcrypto3"): ("98038bb712e8e3e9c89e892760c509c4ae2f48a8052d5a5d10973b69c0379ee2", 2288433),
    ("v3.24", "aarch64", "libssl3"): ("48f49e5943321632c10d331fe6b27e4e5340df1573f5ee3a42fbe37b63311dc4", 374376),
    ("v3.21", "x86_64", "zlib"): ("a88ff332b239e7efa688a04832da72687fe3701a952b92c9422b3dc985a3c220", 56213),
    ("v3.21", "aarch64", "zlib"): ("05b5663e2559dcd4b0914b946e358f34830c6897ed73404cdfa958ea3b0d0b46", 55004),
    ("v3.24", "x86_64", "zlib"): ("7b05bc778b8b25cd880835b40114182bd4d1581717504d0129c810c0a14291cb", 56761),
    ("v3.24", "aarch64", "zlib"): ("d3e30d012a3445222b0b4a28f1d4d97ce67387f8b48561921111696da174f0de", 55056),
    ("v3.24", "x86_64", "musl"): ("e142255d0fa397f14318996bc10378093dcc069dc3dd1b6818c8f28a789c21da", 415466),
    ("v3.24", "x86_64", "musl-utils"): ("47263d05842c5e12d01e0369e5b5bea51733323501c00ca21968a5102de137ca", 13598),
    ("v3.24", "aarch64", "musl"): ("2e17864102278d9049c3a56f1bceed9e8cf287065617e579325123443daed8a5", 417730),
    ("v3.24", "aarch64", "musl-utils"): ("bb460bdc009e88989bd5adca8a7c8298c339cba99da11c6196c818e042fbaf49", 16883),
}


def validate_inventory(images: dict) -> None:
    if not isinstance(images, dict) or set(images) != set(ROLES):
        raise ValueError("Image inventory requires every known base, tool and runtime; unknown names are forbidden")
    for name, image in images.items():
        if not isinstance(image, dict) or image.get("role") != ROLES[name]:
            raise ValueError(f"Invalid image role for {name}")
        fields = {"role", "reference", "dockerfile"} if name in SERVICES else {"role", "reference"}
        if set(image) != fields or not isinstance(image.get("reference"), str):
            raise ValueError(f"Malformed image inventory entry for {name}")
        if name not in SERVICES and not PIN.fullmatch(image["reference"]):
            raise ValueError(f"Official image requires an exact version and SHA256 index digest: {name}")
        if name in SERVICE_BASES and image["reference"].partition("@")[0] != SERVICE_BASES[name]:
            raise ValueError(f"Maintained service base version or distribution changed: {name}")
        if name in SERVICES and image["dockerfile"] != f"deploy/service-builds/Dockerfile.{name}":
            raise ValueError(f"Unknown maintained runtime recipe for {name}")


def _unique_service_manifest_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Duplicate maintained service manifest key")
        value[key] = item
    return value


def maintenance_recipe_labels(recipe: str, *, key_name: str = "io.shadai.maintenance.recipe") -> list[str]:
    """Read actual LABEL assignments; reject syntax outside the maintained recipe grammar."""
    values = []
    pending = ""
    escape = "\\"
    directives = True
    seen_directives = set()
    for raw in recipe.removeprefix("\ufeff").split("\n"):
        raw = raw.removesuffix("\r")
        if any(char.isspace() and char not in " \t\v\f\r" for char in raw):
            raise ValueError("Unsupported maintained recipe whitespace")
        stripped = raw.lstrip(" \t\v\f\r")
        if stripped.startswith("#"):
            directive = re.fullmatch(r"#\s*(syntax|escape|check)\s*=\s*(.*?)\s*", stripped, re.IGNORECASE)
            if directives and directive:
                name, value = directive[1].lower(), directive[2]
                if name in seen_directives:
                    raise ValueError("Duplicate maintained recipe parser directive")
                seen_directives.add(name)
                if name == "escape":
                    if value != escape:
                        raise ValueError("Unsupported maintained recipe escape directive")
            else:
                directives = False
            continue  # A comment never continues or terminates an unfinished instruction.
        if not stripped:
            directives = False
            continue
        directives = False
        line = (raw if pending else stripped).rstrip(" \t")
        continued = line.endswith(escape) and (len(line) == 1 or line[-2] != escape)
        pending += line[:-1] if continued else line
        if continued:
            continue
        instruction = pending.split(None, 1)
        pending = ""
        command = instruction[0].upper()
        arguments = instruction[1] if len(instruction) == 2 else ""
        if command in {"RUN", "COPY", "ADD", "ONBUILD"} and "<<" in arguments:
            raise ValueError("Unsupported maintained recipe heredoc instruction")
        if command != "LABEL":
            continue
        lexer = shlex.shlex(arguments, posix=True)
        lexer.whitespace_split, lexer.commenters, lexer.escape = True, "", escape
        lexer.whitespace = " \t\v\f\r"
        try:
            words = list(lexer)
        except ValueError as exc:
            raise ValueError("Malformed maintained recipe LABEL instruction") from exc
        if not words:
            raise ValueError("Empty maintained recipe LABEL instruction")
        if "=" not in words[0]:
            pairs = [(words[0], " ".join(words[1:]))] if len(words) >= 2 else []
        else:
            pairs = [word.split("=", 1) for word in words if "=" in word]
            if len(pairs) != len(words):
                raise ValueError("Malformed maintained recipe LABEL assignment")
        if not pairs or any(not key or "$" in key for key, _ in pairs):
            raise ValueError("Malformed or dynamic maintained recipe LABEL key")
        values.extend(value for key, value in pairs if key == key_name)
    if pending:
        raise ValueError("Unfinished maintained recipe instruction")
    return values


def _check_busybox_inputs(root: Path, manifest: dict, images: dict) -> None:
    component = manifest.get("components", {}).get("busybox")
    if component != BUSYBOX_COMPONENT or type(component) is not dict or any(
            type(component.get(key)) is not int for key in ("patches", "aports_files", "build_dependencies")) or any(
                type(component.get("source_transport", {}).get(key)) is not int
                for key in ("bytes", "download_cap_bytes")):
        raise ValueError("BusyBox source rebuild must retain the exact reviewed native inputs")
    for relative in BUSYBOX_DIRECTORIES:
        directory = root / relative
        if directory.is_symlink() or not directory.is_dir() or \
                {path.name for path in directory.iterdir()} != set(BUSYBOX_INPUT_FILES):
            raise ValueError("BusyBox helper mirror requires its complete regular-file allowlist")
        for name, digest in BUSYBOX_INPUT_FILES.items():
            path = directory / name
            if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest or \
                    path.read_bytes() != (root / BUSYBOX_DIRECTORIES[0] / name).read_bytes():
                raise ValueError("BusyBox helper mirror differs from its reviewed immutable inputs")
    readme = (root / BUSYBOX_DIRECTORIES[0] / "README.md").read_text(encoding="utf-8")
    if images["golang"]["reference"] not in readme:
        raise ValueError("BusyBox corresponding source must include the exact immutable native builder")
    for relative, directory in ((images[name]["dockerfile"], BUSYBOX_DIRECTORIES[0])
                                for name in ("postgres", "clickhouse")):
        _check_busybox_stage(root / relative, directory, images["golang"]["reference"])
    _check_busybox_stage(root / "frontend/Dockerfile", "maintenance/busybox", images["golang"]["reference"])
    frontend = (root / "frontend/Dockerfile").read_text(encoding="utf-8")
    versions = {"musl": "1.2.6-r3", "musl-utils": "1.2.6-r3", "zlib": "1.4-r0",
                "libcrypto3": "3.5.10-r0", "libssl3": "3.5.10-r0"}
    _check_offline_apk_install(frontend, "frontend-security-packages", versions, busybox=True)
    for arch in ("x86_64", "aarch64"):
        for package, version in versions.items():
            if APK_BYTES["v3.24", arch, package][0] not in frontend or \
                    f"/v3.24/main/$arch/{package}-{version}.apk" not in frontend:
                raise ValueError("Frontend is not bound to the reviewed native library bytes")


def _check_busybox_stage(path: Path, directory: str, compiler: str) -> None:
    original = path.read_text(encoding="utf-8")
    recipe = original.replace("\\\n", "")
    marker = f"FROM {compiler} AS busybox\n"
    if recipe.count(marker) != 1:
        raise ValueError("BusyBox requires its exact trusted native build stage")
    body = recipe.split(marker)[1].split("\nFROM ", 1)[0].strip()
    copied = " ".join(f"{directory}/{name}" for name in sorted(BUSYBOX_INPUT_FILES))
    checks = " ".join(f"'{BUSYBOX_INPUT_FILES[name]}  /busybox-helper/{name}'"
                      for name in sorted(BUSYBOX_INPUT_FILES))
    expected = (f"COPY {copied} /busybox-helper/\n"
                f"RUN printf '%s\\n' {checks} | sha256sum -c -     && sh /busybox-helper/build.sh fetch\n"
                "RUN --network=none --mount=type=tmpfs,target=/root/.abuild     "
                "timeout 900 sh /busybox-helper/build.sh build /out")
    if body != expected:
        raise ValueError("BusyBox helper stage must retain its exact context, offline build and tmpfs key")
    source = ("amd64=alpine-publisher,arm64=project-rebuild;aports=" + BUSYBOX_COMPONENT["aports_commit"])
    if maintenance_recipe_labels(original, key_name="io.shadai.maintenance.busybox") != ["1.37.0-r35"] or \
            maintenance_recipe_labels(original, key_name="io.shadai.maintenance.busybox.source") != [source]:
        raise ValueError("BusyBox labels must distinguish publisher bytes from the exact project rebuild")


def _check_krb5_inputs(root: Path, manifest: dict, images: dict) -> None:
    component = manifest.get("components", {}).get("krb5")
    if component != KRB5_COMPONENT or type(component) is not dict or any(
            type(component.get(key)) is not int for key in ("patches", "aports_files", "build_dependencies")) or any(
                type(component.get("source_transport", {}).get(key)) is not int
                for key in ("bytes", "download_cap_bytes")) or type(
                    component.get("upstream_source", {}).get("bytes")) is not int:
        raise ValueError("krb5 source rebuild must retain exact native inputs and publisher check selection")
    directory = root / KRB5_DIRECTORY
    if directory.is_symlink() or not directory.is_dir() or {path.name for path in directory.iterdir()} != set(
            KRB5_INPUT_FILES):
        raise ValueError("krb5 helper requires its complete regular-file allowlist")
    for name, digest in KRB5_INPUT_FILES.items():
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1 or hashlib.sha256(
                path.read_bytes()).hexdigest() != digest:
            raise ValueError("krb5 helper differs from its reviewed immutable inputs")
    original = (root / images["postgres"]["dockerfile"]).read_text(encoding="utf-8")
    recipe = original.replace("\\\n", "")
    marker = f"FROM {images['golang']['reference']} AS krb5\n"
    if recipe.count(marker) != 1:
        raise ValueError("krb5 requires its exact independent trusted build stage")
    body = recipe.split(marker)[1].split("\nFROM ", 1)[0].strip()
    copied = " ".join(f"{KRB5_DIRECTORY}/{name}" for name in sorted(KRB5_INPUT_FILES))
    checks = " ".join(f"'{KRB5_INPUT_FILES[name]}  /krb5-helper/{name}'" for name in sorted(KRB5_INPUT_FILES))
    expected = (f"COPY {copied} /krb5-helper/\n"
                f"RUN printf '%s\\n' {checks} | sha256sum -c -     && sh /krb5-helper/build.sh fetch\n"
                "RUN --network=none --mount=type=tmpfs,target=/root/.abuild     "
                "timeout 900 sh /krb5-helper/build.sh build /out")
    if body != expected or images["golang"]["reference"] not in (directory / "README.md").read_text():
        raise ValueError("krb5 helper must retain exact hashes, offline deadline and tmpfs key mount")
    labels = {"io.shadai.maintenance.krb5": "1.22.5-r0",
              "io.shadai.maintenance.krb5.source":
                  "amd64=alpine-publisher,arm64=project-rebuild;aports=" + KRB5_COMPONENT["aports_commit"],
              "io.shadai.maintenance.krb5.publisher_check_selection": "!check",
              "io.shadai.maintenance.krb5.publisher_check_status": "not_selected"}
    if any(maintenance_recipe_labels(original, key_name=key) != [value] for key, value in labels.items()):
        raise ValueError("krb5 labels must retain truthful native source and publisher check selection")


def _check_offline_apk_install(recipe: str, stage: str, versions: dict, *, busybox: bool, krb5=False) -> None:
    recipe = recipe.replace("\\\n", "")
    mounts = f"--mount=type=bind,from={stage},source=/packages,target=/packages,ro"
    if busybox:
        mounts += (r"\s+--mount=type=bind,from=busybox,source=/out,target=/busybox,ro"
                   r"\s+--mount=type=bind,from=busybox,source=/busybox-helper,target=/busybox-helper,ro")
    if krb5:
        mounts += (r"\s+--mount=type=bind,from=krb5,source=/out,target=/krb5,ro"
                   r"\s+--mount=type=bind,from=krb5,source=/krb5-helper,target=/krb5-helper,ro")
    paths = " ".join(f"/packages/{package}.apk" for package in versions)
    checks = " ".join(f"'{package}={version}'" for package, version in versions.items())
    expected = (r"(?m)^RUN " + mounts + r"\s+apk add --no-network " + re.escape(paths) +
                r"\s+&& apk info -e " + re.escape(checks))
    if busybox:
        expected += r"\s+&& sh /busybox-helper/install\.sh install /busybox"
    if krb5:
        expected += r"\s+&& sh /krb5-helper/install\.sh install /krb5"
    expected += r"(?:\s+&&|\n)"
    if "--allow-untrusted" in recipe or "apk upgrade" in recipe or not re.search(expected, recipe):
        raise ValueError("Maintained APK installation must retain its exact read-only offline "
                         "signature/version checks")


def check_service_builds(root: Path, images: dict) -> dict:
    path = root / "requirements/service-builds/manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_service_manifest_object)
    if not isinstance(manifest, dict) or type(manifest.get("schema")) is not int or \
            type(manifest.get("recipe_version")) is not int or \
            manifest.get("schema") != 1 or manifest.get("recipe_version") != RECIPE_VERSION or \
            set(manifest.get("services", {})) != set(SERVICES):
        raise ValueError("Incomplete or unknown maintained service manifest")
    files = {f"requirements/service-builds/{component}/{name}"
             for component in GO_COMPONENTS
             for name in ("go.mod", "go.sum", "modules.txt", "LICENSE", "go.mod.diff",
                          "upstream.go.mod", "upstream.go.sum")}
    files.add("requirements/service-builds/prometheus/NOTICE")
    files |= {images[name]["dockerfile"] for name in SERVICES}
    files |= {"requirements/service-builds/.gitattributes", "deploy/service-builds/.gitattributes",
              "requirements/service-builds/NOTICE.md", "frontend/Dockerfile", "docker/install-debian-security.py",
              "frontend/.gitattributes", "docker/.gitattributes"}
    files |= {f"{directory}/{name}" for directory in BUSYBOX_DIRECTORIES for name in BUSYBOX_INPUT_FILES}
    files |= {f"{KRB5_DIRECTORY}/{name}" for name in KRB5_INPUT_FILES}
    if set(manifest.get("files", {})) != files:
        raise ValueError("Maintained service inputs are missing or unexpected")
    if manifest.get("toolchain") != {"version": "go1.27.5", "image": "golang", "goproxy": "https://proxy.golang.org",
                                     "gosumdb": "sum.golang.org", "gotoolchain": "local"}:
        raise ValueError("Maintained Go toolchain or checksum database mismatch")
    if not images["golang"]["reference"].startswith("golang:1.27.5-alpine3.24@sha256:"):
        raise ValueError("Maintained Go image must use the exact approved compiler version")
    _check_busybox_inputs(root, manifest, images)
    _check_krb5_inputs(root, manifest, images)
    for name, digest in manifest["files"].items():
        source = (root / name).resolve()
        if not source.is_relative_to(root.resolve()) or not isinstance(digest, str) or \
                not re.fullmatch(r"[a-f0-9]{64}", digest) or hashlib.sha256(source.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Maintained service input hash mismatch: {name}")
    for name, service in manifest["services"].items():
        version = service.get("functional_version")
        if version != VERSIONS[name] or service.get("base") != name + "-base" or \
                service.get("dockerfile") != images[name]["dockerfile"] or \
                service.get("runtime_tag") != images[name]["reference"] or \
                images[name]["reference"] != f"shadai/{name}:{version}-maintained.{RECIPE_VERSION}":
            raise ValueError(f"Maintained service recipe/reference mismatch: {name}")
    recipes = {name: (root / images[name]["dockerfile"]).read_text(encoding="utf-8") for name in SERVICES}
    for name, recipe in recipes.items():
        bases = re.findall(r"(?m)^FROM (\S+)", recipe)
        expected_bases = [images["golang"]["reference"], images[name + "-base"]["reference"]]
        if name in {"postgres", "clickhouse"}:
            expected_bases.insert(1, images["golang"]["reference"])
        if name == "postgres":
            expected_bases.insert(1, images["golang"]["reference"])
        if bases != expected_bases:
            raise ValueError("Maintained recipe must use its exact compiler/fetch and service base images")
        if maintenance_recipe_labels(recipe) != [str(RECIPE_VERSION)]:
            raise ValueError("Maintained recipe label must use the approved global revision")
    components = manifest.get("components", {})
    if type(components) is not dict or set(components) != {*GO_COMPONENTS, "busybox", "krb5"}:
        raise ValueError("Incomplete maintained source inventory")
    for name in GO_COMPONENTS:
        component = components[name]
        if type(component) is not dict or any(type(key) is not str for key in component) or \
                any(type(component[key]) is not str for key in component if key != "web_ui"):
            raise ValueError("Maintained source inventory requires typed string fields")
        commit = component.get("commit", "")
        bound = [component.get("source_sha256", "")]
        if name in GITHUB_ARCHIVES:
            repository, tag = GITHUB_ARCHIVES[name]
            if set(component) != {"repository", "tag", "commit", "source_url", "source_sha256", "archive_prefix"} or \
                    component["repository"] != repository or component["tag"] != tag or \
                    not re.fullmatch(r"[a-f0-9]{40}", commit) or \
                    component["source_url"] != f"https://codeload.github.com/{repository}/tar.gz/{commit}" or \
                    component["archive_prefix"] != repository.rsplit("/", 1)[1] + "-" + commit or \
                    not re.fullmatch(r"[a-f0-9]{64}", component["source_sha256"]):
                raise ValueError("Maintained source must be an exact publisher release commit and archive SHA256")
            bound.append(component["source_url"])
        else:
            repository, tag, module_version = GO_MODULE_ZIPS[name]
            module = "github.com/" + repository
            if set(component) != GO_MODULE_FIELDS or component["source_kind"] != "go-module-zip" or \
                    component["repository"] != repository or component["tag"] != tag or \
                    not re.fullmatch(r"[a-f0-9]{40}", commit) or component["module"] != module or \
                    component["module_version"] != module_version or \
                    not re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", component["zip_h1"]) or \
                    component["source_url"] != f"https://proxy.golang.org/{module}/@v/{module_version}.zip" or \
                    not re.fullmatch(r"[a-f0-9]{64}", component["source_sha256"]) or \
                    component["archive_prefix"] != f"{module}@{module_version}":
                raise ValueError("Maintained module source must be an exact publisher release commit, checksum "
                                 "database hash and zip SHA256")
            web_ui = component["web_ui"]
            if type(web_ui) is not dict or any(type(key) is not str for key in web_ui) or \
                    set(web_ui) != {"url", "sha256", "bytes"} or type(web_ui["url"]) is not str or \
                    type(web_ui["sha256"]) is not str or type(web_ui["bytes"]) is not int or \
                    web_ui["url"] != (f"https://github.com/{repository}/releases/download/{tag}/"
                                      f"prometheus-web-ui-{tag[1:]}.tar.gz") or \
                    not re.fullmatch(r"[a-f0-9]{64}", web_ui["sha256"]) or web_ui["bytes"] <= 0:
                raise ValueError("Maintained web UI assets must be the publisher's release asset pinned by SHA256")
            # The recipe compares the proxy's reported checksum-database hash and origin commit, then the
            # exact zip bytes, before unpacking; every one of those literals must be the manifest's.
            bound += [f"{module}@{module_version}", f'"Sum": "{component["zip_h1"]}",', f'"Hash": "{commit}",',
                      component["archive_prefix"], f"/go/pkg/mod/cache/download/{module}/@v/{module_version}.zip",
                      web_ui["url"], web_ui["sha256"]]
        directory = root / "requirements/service-builds" / name
        upstream = (directory / "upstream.go.mod").read_text(encoding="utf-8")
        maintained = (directory / "go.mod").read_text(encoding="utf-8")
        expected = upstream
        for before, after in GO_DELTAS[name]:
            if before not in upstream:
                raise ValueError("Approved targeted dependency update does not apply to the upstream module file")
            expected = expected.replace(before, after)
        if maintained != expected:
            raise ValueError("Maintained module changes exceed the approved targeted dependency updates")
        recipe = recipes["postgres" if name == "gosu" else name]
        if any(value not in recipe for value in bound) or \
                any(manifest["files"][f"requirements/service-builds/{name}/{filename}"] not in recipe
                    for filename in ("go.mod", "go.sum", "modules.txt")):
            raise ValueError("Maintained recipe is not bound to its exact source and module locks")
    packages = manifest.get("packages", {})
    if type(packages) is not dict or any(type(key) is not str for key in packages) or \
            set(packages) != set(APK_VERSIONS):
        raise ValueError("Missing maintained APK runtime inventory")
    for name, (alpine, versions) in APK_VERSIONS.items():
        if type(packages[name]) is not dict or any(type(key) is not str for key in packages[name]) or \
                set(packages[name]) != {"x86_64", "aarch64"}:
            raise ValueError("Maintained APKs require both native architectures")
        stage = "build" if name == "postgres" else "packages"
        rebuilt = alpine == "v3.24"
        installed = {package: version for package, version in versions.items()
                     if (not rebuilt or package not in BUSYBOX[alpine]) and package != "krb5-libs"}
        _check_offline_apk_install(recipes[name], stage, installed, busybox=rebuilt, krb5=name == "postgres")
        for arch, values in packages[name].items():
            if type(values) is not list or len(values) != len(versions) or any(
                    type(value) is not dict or any(type(key) is not str for key in value) or
                    type(value.get("package")) is not str for value in values) or \
                    {value["package"] for value in values} != set(versions):
                raise ValueError("Maintained APKs require the exact typed native package coverage")
            key = "6165ee59" if arch == "x86_64" else "616ae350"
            for value in values:
                package = value["package"]
                version = versions[package]
                if rebuilt and arch == "aarch64" and package in BUSYBOX[alpine]:
                    if value != {"architecture": arch, "version": version, "package": package,
                                 "source_kind": "project-rebuild", "component": "busybox"}:
                        raise ValueError("BusyBox ARM output must declare its exact project-rebuilt identity")
                    continue
                if arch == "aarch64" and package == "krb5-libs":
                    if value != {"architecture": arch, "version": version, "package": package,
                                 "source_kind": "project-rebuild", "component": "krb5"}:
                        raise ValueError("krb5 ARM output must declare its exact project-rebuilt identity")
                    continue
                fields = {"url", "sha256", "bytes", "architecture", "version", "package", "signature_members"}
                if set(value) != fields or any(type(value[field]) is not str
                        for field in fields - {"bytes", "signature_members"}) or type(value["bytes"]) is not int or \
                        type(value["signature_members"]) is not list or any(
                            type(signature) is not str for signature in value["signature_members"]):
                    raise ValueError("Publisher APKs require the exact typed seven-field package coverage")
                url = f"https://dl-cdn.alpinelinux.org/alpine/{alpine}/main/{arch}/{package}-{version}.apk"
                signature = f".SIGN.RSA.alpine-devel@lists.alpinelinux.org-{key}.rsa.pub"
                digest, size = APK_BYTES[alpine, arch, package]
                if value != {"architecture": arch, "version": version, "package": package, "url": url,
                             "sha256": digest, "bytes": size, "signature_members": [signature]}:
                    raise ValueError("Maintained APK publisher, architecture, hash or signature mismatch")
                if rebuilt and package in BUSYBOX[alpine]:
                    inputs = (root / BUSYBOX_COMPONENT["input_lock"]).read_text(encoding="utf-8")
                    if f"amd64 {digest} {size} publisher/{package}.apk {url}\n" not in inputs:
                        raise ValueError("BusyBox publisher bytes are not bound to the exact input lock")
                elif package == "krb5-libs":
                    inputs = (root / KRB5_COMPONENT["input_lock"]).read_text(encoding="utf-8")
                    if f"amd64 {digest} {size} publisher/{package}.apk {url}\n" not in inputs:
                        raise ValueError("krb5 publisher bytes are not bound to the exact input lock")
                elif value["sha256"] not in recipes[name] or \
                        f"/{alpine}/main/$arch/{package}-{version}.apk" not in recipes[name]:
                    raise ValueError("Maintained recipe is not bound to the exact native APK bytes")
    return manifest


def inventory(root: Path = ROOT) -> dict:
    images = json.loads((root / "requirements/images.json").read_text(encoding="utf-8"))
    validate_inventory(images)
    return images


def _check_apk_archives(packages: dict) -> None:
    """Probe only validated, immutable inputs. Native builds still verify APK signatures."""
    checked = set()
    for architectures in packages.values():
        for records in architectures.values():
            for record in records:
                if record.get("source_kind") == "project-rebuild":
                    continue  # No publisher APK URL or deterministic ephemeral-signed output bytes exist.
                url = record["url"]
                if url in checked:
                    continue
                try:
                    with urllib.request.urlopen(url, timeout=30) as response:
                        data = response.read(record["bytes"] + 1)
                except OSError as exc:
                    raise ValueError(f"Cannot retrieve pinned APK: {url}") from exc
                if len(data) != record["bytes"] or hashlib.sha256(data).hexdigest() != record["sha256"]:
                    raise ValueError(f"Pinned APK size or SHA256 mismatch: {url}")
                checked.add(url)


def check_references(root: Path = ROOT, *, apk_archives: bool = False) -> None:
    images = inventory(root)
    manifest = check_service_builds(root, images)
    if apk_archives:
        _check_apk_archives(manifest["packages"])
    references = {value["reference"] for value in images.values()}
    bases = {image["reference"] for image in images.values() if image["role"] == "build-only"}
    for path in [*sorted((root / "docker").glob("Dockerfile.*")), root / "frontend/Dockerfile",
                 *sorted((root / "deploy/service-builds").glob("Dockerfile.*"))]:
        stages = set()
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("FROM "):
                fields = line.split()
                reference = fields[1]
                if reference not in stages and reference not in bases:
                    raise ValueError(f"Unrecorded/mutable base image in {path}: {reference}")
                if len(fields) == 4 and fields[2].lower() == "as":
                    stages.add(fields[3])
    for path in [*sorted(root.glob("docker-compose*.yml")), root / "deploy/qualification/compose.yaml"]:
        content = path.read_text(encoding="utf-8")
        for reference in re.findall(r"^\s+image:\s+(\S+)", content, re.MULTILINE):
            if reference not in references:
                raise ValueError(f"Unrecorded/mutable service image in {path}: {reference}")
            image = next(value for value in images.values() if value["reference"] == reference)
            if image["role"] == "build-only":
                raise ValueError(f"Build-only image cannot be deployed as a runtime: {reference}")
        for block in re.split(r"(?m)^  [a-zA-Z0-9_-]+:\s*$", content)[1:]:
            match = re.search(r"(?m)^    image:\s+(\S+)", block)
            if match and match[1] in {images[name]["reference"] for name in SERVICES}:
                image = next(value for value in images.values() if value["reference"] == match[1])
                if not re.search(r"(?m)^    pull_policy: build\s*$", block) or \
                        not re.search(r"dockerfile:\s*" + re.escape(image["dockerfile"]) + r"[\s},]", block):
                    raise ValueError("Maintained runtime requires its exact recipe and pull_policy build")


def check_registry(images: dict) -> None:
    validate_inventory(images)
    for name, image in images.items():
        if image["role"] == "derived-runtime":
            continue  # A local recipe tag has no registry digest; its exact built OCI runtime is gated in CI.
        repository, version_digest = image["reference"].split(":", 1)
        version, digest = version_digest.split("@", 1)
        if repository.startswith("quay.io/"):
            repository = repository.removeprefix("quay.io/")
            registry = "https://quay.io"
            headers = {"Accept": ACCEPT}
        else:
            registry = "https://registry-1.docker.io"
            if "/" not in repository:
                repository = "library/" + repository
            query = urllib.parse.urlencode({"service": "registry.docker.io", "scope": f"repository:{repository}:pull"})
            with urllib.request.urlopen("https://auth.docker.io/token?" + query, timeout=30) as response:
                token = json.load(response)["token"]
            headers = {"Authorization": "Bearer " + token, "Accept": ACCEPT}
        # Both exact version and immutable digest must resolve to the recorded index bytes.
        for selector in (version, digest):
            url = f"{registry}/v2/{repository}/manifests/{selector}"
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as response:
                body = response.read()
                advertised = response.headers["Docker-Content-Digest"]
            actual = "sha256:" + hashlib.sha256(body).hexdigest()
            if advertised != digest or actual != digest:
                raise ValueError(f"Registry index mismatch for {name} ({selector})")
            manifest = json.loads(body)
            platforms = {
                f"{entry['platform']['os']}/{entry['platform']['architecture']}"
                for entry in manifest.get("manifests", [])
            }
            if not {"linux/amd64", "linux/arm64"} <= platforms:
                raise ValueError(f"Missing supported platform in {name}: {sorted(platforms)}")
        print(f"PASS: {name}, exact tag/index SHA256, linux/amd64 + linux/arm64")


def pull_trivy() -> None:
    """Fetch the pinned scanner independently. Never retry a scan or a build."""
    reference = inventory()["trivy"]["reference"]
    command = ["docker", "pull", "--quiet", reference]
    delays = iter((5, 15))
    while True:
        try:
            subprocess.run(command, check=True, stderr=subprocess.PIPE, timeout=90)
            return
        except subprocess.CalledProcessError as error:
            gateway = re.search(
                rb"unexpected status from (?:GET|HEAD) request to https://registry-1\.docker\.io/v2/"
                rb"aquasec/trivy/(?:manifests|blobs)/sha256:[a-f0-9]{64}: "
                rb"(502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout)\s*\Z",
                error.stderr or b"",
            )
            if error.returncode != 1 or gateway is None:
                raise RuntimeError("Pinned Trivy pull failed outside the retry policy") from error
            delay = next(delays, None)
            if delay is None:
                raise RuntimeError("Pinned Trivy pull failed after three attempts") from error
            status = gateway.group(1).decode("ascii")
            print(f"Docker Hub returned {status}, retrying Trivy pull in {delay}s", flush=True)
            time.sleep(delay)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", action="store_true", help="Read official public Docker registry metadata")
    parser.add_argument("--apk-archives", action="store_true", help="Download and check each pinned Alpine archive")
    parser.add_argument("--reference", choices=tuple(inventory()), help="Print one recorded reference for CI")
    parser.add_argument("--pull-trivy", action="store_true", help="Pull only the recorded Trivy image for CI")
    args = parser.parse_args()
    if args.pull_trivy:
        if args.reference or args.registry or args.apk_archives:
            parser.error("--pull-trivy must be used alone")
        pull_trivy()
        return
    if args.reference:
        if args.apk_archives:
            parser.error("--apk-archives cannot be combined with --reference")
        print(inventory()[args.reference]["reference"])
        return
    check_references(apk_archives=args.apk_archives)
    if args.registry:
        check_registry(inventory())
    print("PASS: immutable official bases and exact maintained runtime recipes")


if __name__ == "__main__":
    main()
