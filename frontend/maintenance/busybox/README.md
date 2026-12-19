BusyBox 1.37.0-r35 — maintained recipe 8

amd64 retains the exact Alpine publisher-signed packages. Alpine v3.24 has not
published fixed ARM packages, so arm64 is a project rebuild of the unmodified
official stable APKBUILD at aports commit
6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c. The signed official x86_64 APKINDEX
authenticates that source commit; its SHA256 is
bf88cbf3c799be47d2b39a3837cd1216c7ae9264808c33e54870fb40dcb0ed26,
signed with alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub.
The recipe contains all 49 patches, including the complete r33–r35 security fixes.

inputs.lock pins the official GitHub aports mirror archive, upstream tarball, exact
signed ARM compiler/build dependency closure, and publisher amd64 APK bytes.
sources.sha256 covers all 86 files in the exact aports recipe directory. The
native builder also executes the unmodified recipe's upstream SHA512 checks.
Build dependencies are verified by the immutable Alpine builder's trusted keys.
No mutable repository index is consulted during installation or compilation.

The immutable transport is:
https://codeload.github.com/alpinelinux/aports/tar.gz/6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c
SHA256 d8cef8fcaf10ce4c3f1138b020a4bd9de9ef8dc8adcefceff1f98f9edda28e65,
14,236,075 bytes, with a 32MiB fetch cap. The full repository archive remains
builder-only. Preparation selects exactly the 86 reviewed regular files below
aports-6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c/main/busybox/ and rejects
duplicates, links, traversal and extra subtree members before extraction.
It checks every existing source SHA256 and creates a compact archive containing
only those 86 files. The final source validator rechecks membership and all
86 inner hashes; it does not invent a fixed hash for generated archive bytes.

The ARM compiler runs in this exact Go 1.27.5 Alpine 3.24 image, also pinned in
requirements/images.json:
golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868
Native musl is 1.2.6-r3 and OpenSSL is 3.5.10-r0.
Only busybox, busybox-binsh and ssl_client at 1.37.0-r35 leave the trusted stage.
Their signatures use a fresh private key on BuildKit tmpfs; no signing key is
installed in the final image. The read-only handoff manifest detects corruption.
It is not a substitute for authenticated build inputs or signed final OCI
provenance. Ephemeral signing means signed APK bytes are not deterministic.
These are project-rebuilt ARM packages, not Alpine publisher-signed ARM bytes.

The entire offline build helper has one outer 900-second deadline. It runs the
standard abuild preparation, build, check and packaging phases explicitly; no
phase failure permits packaging or export. Metadata and signing retain locale C
and SOURCE_DATE_EPOCH=1797524148. The original APKBUILD, 49 patches, runtime
source and configurations are unchanged. Both dynamic and extras upstream
testsuites run, with only their check process using C.UTF-8 so Unicode tree
expectations match the configured locale support.
The watched helper retains ownership of each direct Perl supervisor and the
separate HTTP fixture through interruptible shell waits. Each supervisor creates
one command child in its own session; cancellation stops that owned process group,
including compiler/test descendants, and reaps its child before returning failure.
Group teardown precedes reaping the leader, preserving its wait identity, and
uses immediate TERM-to-KILL escalation without a fresh per-phase time budget.
Success and ordinary command failure also terminate any remaining owned group
members. Check environment changes remain confined to the command child.
Packaging, index creation and cleaning are separate supervised standard phases.
Only the index command uses abuild's official APK environment hook with
`apk --keys-dir /out/keys`, trusting the generated public key for these locally
signed packages. The directory is public-only; it is never installed into the
builder or final image's global trust store. All other phases retain their
original APK environment. Alternate output paths must be absolute with simple
ASCII path components, without whitespace, glob characters or dot traversal.

There is one explicit project test portability adaptation after standard prepare:
the 1133-byte date-timezone test must have SHA256
f1ad7bc467b8ba57c34bfa8816e68d773e4e66d8952103a9197c8bd5c3d91fa9.
Only its initial Z-positive block changes: musl 1.2.6 rejects that spelling, so
the test requires status 1, empty stdout and the exact invalid-date stderr, then
tests numeric +0000 with the original successful output assertion. All original
+0600, -0600 and four daylight-saving assertions remain byte-identical. The
bundled build.sh contains the complete adaptation and refuses any other preimage;
the original corresponding source and its 86-file hash inventory stay unchanged.

All four original wget tests run unchanged, including their actual HTTP commands
and file assertions. During check only, lowercase http_proxy points to an owned
Perl fixture bound to 127.0.0.1 on an ephemeral port. It never resolves or relays
an external request: only four exact GET http://www.google.com/ HTTP/1.1 requests
with the expected Host are accepted, each returning the fixed 28-byte body
"hermetic HTTP fixture index\n". Headers are capped at 8192 bytes and each
request has an absolute ten-second deadline. The server remains bounded by the
whole build deadline, rejects extra/invalid requests or an incorrect count, and
is reaped on success, failure and termination. Skip and proxy-bypass environment
variables are cleared; no additional tests are skipped, the original configured
selection remains, and networking stays none.

For corresponding source, the ARM image carries SOURCE.tar.gz and its SHA256
under /usr/share/shadai/busybox-source/. It contains the exact upstream source,
complete aports recipe, all patches/config/helper files, GPL license, and these
build/install scripts and input locks. No private signing key is included.
The unrelated full repository tree is not distributed in this bundle. The
transport URL, digest and source commit above remain available in these bundled
instructions and inputs.lock. The compact recipe archive can be unpacked with
`tar -xzf sources/aports-r35-busybox.tar.gz --strip-components=3 -C recipe`,
after creating recipe/. Verify its 86 files there using the bundled
build/sources.sha256; the upstream tarball and all 49 patches are included.
To reproduce, unpack SOURCE.tar.gz, then run `sh build/build.sh fetch` inside the
pinned native arm64 builder with build/ available read-only. Next run
`timeout 900 sh build/build.sh build /out` with networking disabled and a tmpfs mounted at
/root/.abuild. This uses only the exact verified inputs.lock bytes, creates a
fresh ephemeral signing key, and runs standard abuild. The official recipe also builds
unshipped subpackages in the disposable builder; only the three reviewed APKs
are exported. Validate with `sh build/install.sh verify /out`.

The canonical helper directory is requirements/service-builds/busybox. The
frontend/maintenance/busybox copy must be byte-identical and contain exactly
the same eight files, including its LF policy, as enforced by the normal image pin gate.
