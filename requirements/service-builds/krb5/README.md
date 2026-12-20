krb5-libs 1.22.5-r0 — maintained recipe 9

Only krb5-libs leaves this builder. amd64 retains the exact Alpine publisher APK,
767566 bytes, SHA256 3a900c49c9e56dd4350f53cc8bf906b7d92aaa95b7f7467d677329bce8dd01c5.
arm64 is an Open Shadow AI project rebuild, not an Alpine-published ARM binary.
Its complete unmodified official recipe has five files at aports commit
5802d23950b2684d1cd25f7103c37d7848f5d7a1, including autoconf-2.73.patch.

The authenticated x86_64 APKINDEX binding this source commit has SHA256
3b58d73136a746128f6fedc46e6b05730bd5f3f04efa5b108c9c021ef119856e,
signed with alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub (key SHA256
207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f).
The signed ARM dependency index has SHA256
805741d8c4a72840dbcf6eff6da92bb8db5050841beb46fdfc2816d857a73ae2,
key SHA256 d11f6b21c61b4274e182eb888883a8ba8acdbf820dcc7a6d82a7d9fc2fd2836d.
Indices establish input admission; builds use locked bytes and native trusted
APK signature verification without consulting mutable repository indices.

inputs.lock freezes the complete 102-package ARM compiler/abuild dependency
closure (94 aarch64 and eight architecture-independent APKs), the exact source
archive, and MIT source. Its 11 roots are abuild, build-base and the recipe's
e2fsprogs-dev, libverto-dev, openldap-dev, openssl-dev>3, keyutils-dev, bison,
flex, perl and autoconf. No cross-branch binaries or signature bypass are used.

The source transport is
https://codeload.github.com/alpinelinux/aports/tar.gz/5802d23950b2684d1cd25f7103c37d7848f5d7a1,
14236048 bytes, SHA256 f62ddc125938c9101aacf5e94fb63643dcf8693b5b38aaf153cfd42901f484dd.
This builder-only archive is capped at 32MiB. Only the exact five regular files
in archive-paths.txt are extracted and distributed, checked by sources.sha256.
The MIT 1.22.5 tarball is 8770773 bytes, SHA256
b46a99a5e56ea8f027e9315dd0a149f37b72257d56c61d415d6293d43674f43d.
All five original recipe SHA512 source checks remain unchanged and execute.

The native builder is
golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868.
Compilation and all supervised phases run offline under one outer 900-second
deadline, using the consuming Dockerfile's required /root/.abuild tmpfs.
The private signing key and adjacent public key remain on tmpfs; only its public
copy leaves that mount. Index/install commands use child-scoped public keys,
never changing /etc/apk/keys. Cancellation terminates and reaps only owned
sessions while retaining their leader identity until group teardown completes.
One flat shell controller covers extraction, dependency install, preparation,
keygen, compilation, packing and verification. Its private worker is an
exact closed-region extraction of this hash-bound helper. Signal handlers only
record cancellation until the phase PID is registered. Complete READY/status
records are published atomically; interrupted waits retry without signaling a
group after its retained leader has been reaped.

Both helper interfaces accept only the literal public destination /out. The
owned work directory is private mode 0700. A private stdlib-only utility embedded
in build.sh is compiled with the pinned native Go toolchain, clean configuration,
disabled dependency resolution and network absent, within that same deadline.
After all normal phase groups are stopped and their retained leaders reaped,
the shell installs immediate cancellation exits while /out is still absent.
It then execs the private finalizer in the SAME controller PID, with a clean
environment. Runtime-bootstrap termination therefore precedes publication.
The finalizer installs signal notification first, retains no-follow directory
descriptors and uses Linux renameat2 with RENAME_NOREPLACE for publication and
inline identity-checked revocation. There is no post-publication shell phase,
cleanup child or retained cleanup leader. A final nonblocking notification
decision commits completion; notifications recorded after that decision are
post-completion. HUP/INT/TERM notification remains active until process exit;
later events queue or drop without changing the frozen outcome. There is no
Stop/Reset/Ignore transition for those signals. This is observation-based cancellation, not a wall-clock ordering promise
for kernel signals that have not yet been delivered.

A new nonblocking append-only diagnostic descriptor for fixed /proc/self/fd/2
is prepared before publication without changing inherited stderr flags. If
unavailable, publication is refused. Cleanup refusal makes at most one short
raw best-effort write, ignores SIGPIPE/write errors and preserves the original
nonzero status. SIGPIPE is ignored once before publication. Cross-device,
occupied targets and unavailable syscall/filesystem support fail closed; there
is no copy, replacement or recursive cleanup fallback. Its source and binary
remain private and do not enter /out.

These guarantees assume the private builder namespace, authenticated commands
that do not deliberately escape their sessions, and no hostile concurrent
same-UID/root namespace mutation. STOP/SIGKILL/OOM of the controller (including
its finalizer) or death of a retained normal-phase leader, unresponsive kernel
operations, power loss and complete identifier reuse are
outside the shell retention guarantee. Identity checking does not provide an
atomic conditional-by-inode rename against an adversarial root mutation.

Publisher check selection is !check; publisher check status is not_selected.
The official options="suid !check" is preserved. Successful abuild completion
does not claim make check-unix passed. A separate project smoke initializes
krb5 and GSSAPI using /dev/null configuration, no realm, network or credentials.
Native runtime linkage, PostgreSQL startup/restore, SBOM, SCA and provenance
qualification remain separate mandatory evidence.

Only the verified completed output is renamed to /out. Within the failure model
above, failure or cancellation revokes that owned handoff before exit; cleanup
refusal is reported separately while preserving the original failure status.
No KDC/server executable, keytab, credential or
private signing material is exported. PostgreSQL krb5-conf remains inherited.
ARM corresponding source under /usr/share/shadai/krb5-source/SOURCE.tar.gz
contains pristine MIT source/NOTICE, compact complete recipe and all eight
helper files. To reproduce, extract it, run sh build/build.sh fetch in the pinned
native builder, then timeout 900 sh build/build.sh build /out with network none
and /root/.abuild mounted as tmpfs. Ephemeral signatures are not deterministic.
