#!/bin/sh
# One controller owns every retained phase session through final publication.
set -eu
set -o pipefail
export LC_ALL=C
case "$0" in */*) helper_directory=${0%/*} ;; *) helper_directory=. ;; esac
helpers=$(CDPATH= cd -- "$helper_directory" && pwd)
mode=$1
case "$mode" in fetch|build) ;; *) exit 2 ;; esac
output=${2:-/out}
test "$output" = /out || exit 2
test "$#" -le 2 || exit 2
test ! -e "$output"
test ! -L "$output"
work=/work/shadai-krb5
# BEGIN_KRB5_WORKER_FUNCTIONS
prepare_signing_key() {
  local keydir=$1 destination=$2
  test -d "$keydir"
  test ! -L "$keydir"
  awk -v target="$keydir" '$2 == target && $3 == "tmpfs" { found++ } END { exit(found != 1) }' /proc/mounts
  local private_key=$keydir/shadai-krb5-ephemeral.rsa
  test ! -e "$private_key"
  test ! -L "$private_key"
  test ! -e "$private_key.pub"
  test ! -L "$private_key.pub"
  umask 077
  openssl genrsa -out "$private_key" 3072
  openssl rsa -in "$private_key" -pubout -out "$private_key.pub"
  cp "$private_key.pub" "$destination/keys/shadai-krb5-ephemeral.rsa.pub"
  umask 022
}
prepare_aports_sources() {
  local archive=$1 destination=$2 compact=$3
  local prefix=aports-5802d23950b2684d1cd25f7103c37d7848f5d7a1/main/krb5/
  tar -tzf "$archive" | awk -v prefix="$prefix" 'index($0, prefix) == 1 && $0 != prefix { print }' \
      | sort > "$work/aports-members.txt"
  cmp "$work/aports-members.txt" "$helpers/archive-paths.txt"
  tar --no-recursion --verbatim-files-from --files-from "$helpers/archive-paths.txt" -tvzf "$archive" \
      | awk 'substr($1, 1, 1) != "-" { exit 1 } END { if (NR != 5) exit 1 }'
  test ! -e "$destination"
  test ! -L "$destination"
  mkdir -p "$destination" "$(dirname "$compact")"
  tar --no-recursion --verbatim-files-from -C "$destination" --files-from "$helpers/archive-paths.txt" \
      -xzf "$archive" --strip-components=3
  (cd "$destination"; sha256sum -c "$helpers/sources.sha256")
  awk '{ print $2 }' "$helpers/sources.sha256" > "$work/aports-source-names.txt"
  tar --sort=name --mtime=@1797700472 --owner=0 --group=0 --numeric-owner --format=ustar \
      --no-recursion --verbatim-files-from -C "$destination" --files-from "$work/aports-source-names.txt" \
      --transform="s|^|$prefix|" -cf - | gzip -n > "$compact"
  tar -tzf "$compact" | sort > "$work/aports-compact-members.txt"
  cmp "$work/aports-compact-members.txt" "$helpers/archive-paths.txt"
}
run_library_smoke() {
  local recipe=$1 libraries=$1/pkg/krb5-libs/usr/lib headers=$1/pkg/krb5-dev/usr/include
  cat > "$work/library-smoke.c" <<'C'
#include <krb5.h>
#include <gssapi/gssapi.h>
int main(void) {
    krb5_context context = 0;
    OM_uint32 minor = 0;
    gss_OID_set mechanisms = GSS_C_NO_OID_SET;
    if (krb5_init_context(&context)) return 1;
    krb5_free_context(context);
    if (gss_indicate_mechs(&minor, &mechanisms) != GSS_S_COMPLETE) return 2;
    if (gss_release_oid_set(&minor, &mechanisms) != GSS_S_COMPLETE) return 3;
    return 0;
}
C
  cc -I"$headers" "$work/library-smoke.c" \
      "$libraries/libkrb5.so.3.3" "$libraries/libgssapi_krb5.so.2.2" \
      -Wl,-rpath-link,"$libraries" -o "$work/library-smoke"
  env LD_LIBRARY_PATH="$libraries" KRB5_CONFIG=/dev/null \
      KRB5_KTNAME=FILE:/dev/null KRB5CCNAME=FILE:/dev/null "$work/library-smoke"
}
pack_corresponding_source() {
  local destination=$1
  mkdir -p "$work/corresponding-source/build" "$work/corresponding-source/sources"
  for name in .gitattributes README.md inputs.lock sources.sha256 archive-paths.txt package-paths.txt build.sh install.sh; do
    cp "$helpers/$name" "$work/corresponding-source/build/"
  done
  cp "$work"/sources/* "$work/corresponding-source/sources/"
  tar -xOzf "$work/sources/krb5-1.22.5.tar.gz" krb5-1.22.5/NOTICE > "$work/corresponding-source/NOTICE"
  printf '%s  %s\n' a11085f3471c71bead67a61038d45cb60b306434ccaaaeef2f59ffb4b474077e \
      "$work/corresponding-source/NOTICE" | sha256sum -c -
  find "$work/corresponding-source" -type f -exec chmod 644 '{}' ';'
  tar --sort=name --mtime=@1797700472 --owner=0 --group=0 --numeric-owner --format=ustar \
      -cf - -C "$work/corresponding-source" . | gzip -n > "$destination/SOURCE.tar.gz"
  (cd "$destination"; sha256sum SOURCE.tar.gz > SOURCE.sha256)
}
verify_locked_inputs() {
  local platform=$1 selected digest bytes path url extra actual_bytes
  while read -r selected digest bytes path url extra; do
    case "$selected" in '#'*|'') continue ;; esac
    test -z "${extra:-}"
    test "$selected" = "$platform" || continue
    case "$path" in
      publisher/krb5-libs.apk|dependencies/*.apk|downloads/aports-1.22.5.tar.gz|sources/krb5-1.22.5.tar.gz) ;;
      *) exit 2 ;;
    esac
    case "$path" in *..*|/*) exit 2 ;; esac
    test -f "$work/$path"
    test ! -L "$work/$path"
    actual_bytes=$(wc -c < "$work/$path" | tr -d ' ')
    test "$actual_bytes" = "$bytes"
    printf '%s  %s\n' "$digest" "$work/$path" | sha256sum -c -
  done < "$helpers/inputs.lock"
}
write_rename_utility() {
  (umask 077; set -C; cat > "$work/rename-directory.go" <<'KRB5_RENAME_GO'
// BEGIN_KRB5_RENAME_UTILITY
package main

import (
    "errors"
    "os"
    "os/signal"
    "runtime"
    "strconv"
    "strings"
    "syscall"
    "unsafe"
)

const directoryFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

type transaction struct {
    notifications chan os.Signal
    diagnosticFD int
    workFD int
    outputFD int
    expectedDev uint64
    expectedIno uint64
    originalStatus int
    mayHavePublished bool
}

func (t *transaction) observeNotification() {
    if t.originalStatus != 0 {
        return
    }
    select {
    case notification := <-t.notifications:
        switch notification {
        case syscall.SIGHUP:
            t.originalStatus = 129
        case syscall.SIGINT:
            t.originalStatus = 130
        case syscall.SIGTERM:
            t.originalStatus = 143
        }
    default:
    }
}

func (t *transaction) revokeOwned() error {
    fd, err := syscall.Openat(t.outputFD, "out", directoryFlags, 0)
    if errors.Is(err, syscall.ENOENT) {
        return nil
    }
    if err != nil {
        return err
    }
    defer syscall.Close(fd)
    status, err := inspect(fd)
    if err != nil {
        return err
    }
    if status.Dev != t.expectedDev || status.Ino != t.expectedIno {
        return errors.New("publication identity changed")
    }
    return renameNoReplace(t.outputFD, "out", t.workFD, "rejected-output")
}

func (t *transaction) finishFailure(original int) {
    if original < 1 || original > 255 {
        original = 125
    }
    // The failure is frozen. Notify stays active; later events queue or drop.
    if t.mayHavePublished && t.revokeOwned() != nil && t.diagnosticFD >= 0 {
        // One short raw nonblocking write: never poll/retry or replace status.
        _, _ = syscall.Write(t.diagnosticFD, []byte("Owned krb5 publication cleanup refused\n"))
    }
    os.Exit(original)
}

func (t *transaction) invalid() {
    t.observeNotification()
    if t.originalStatus != 0 {
        t.finishFailure(t.originalStatus)
    }
    t.finishFailure(125)
}

func absolutePath(value string) bool {
    if len(value) == 0 || len(value) > 4096 || value[0] != '/' || strings.IndexByte(value, 0) >= 0 {
        return false
    }
    if value == "/" {
        return true
    }
    for _, component := range strings.Split(value[1:], "/") {
        if component == "" || component == "." || component == ".." {
            return false
        }
    }
    return true
}

func openDirectory(value string) (int, error) {
    fd, err := syscall.Open("/", directoryFlags, 0)
    if err != nil {
        return -1, err
    }
    if value == "/" {
        return fd, nil
    }
    for _, component := range strings.Split(value[1:], "/") {
        next, openErr := syscall.Openat(fd, component, directoryFlags, 0)
        syscall.Close(fd)
        if openErr != nil {
            return -1, openErr
        }
        fd = next
    }
    return fd, nil
}

func inspect(fd int) (syscall.Stat_t, error) {
    var status syscall.Stat_t
    err := syscall.Fstat(fd, &status)
    if err == nil && (status.Mode & syscall.S_IFMT != syscall.S_IFDIR ||
        status.Uid != uint32(os.Geteuid()) || status.Mode & 0022 != 0) {
        err = errors.New("untrusted directory")
    }
    return status, err
}

func identity(value string) (uint64, error) {
    if len(value) == 0 || len(value) > 20 || (len(value) > 1 && value[0] == '0') {
        return 0, errors.New("invalid identity")
    }
    for _, character := range value {
        if character < '0' || character > '9' {
            return 0, errors.New("invalid identity")
        }
    }
    return strconv.ParseUint(value, 10, 64)
}

func leaf(parent, name string) string {
    if parent == "/" {
        return "/" + name
    }
    return parent + "/" + name
}

func overlap(left, right string) bool {
    return left == right || strings.HasPrefix(left, right + "/") || strings.HasPrefix(right, left + "/")
}

func renameNoReplace(oldFD int, oldName string, newFD int, newName string) error {
    var number uintptr
    switch runtime.GOARCH {
    case "amd64":
        number = 316
    case "arm64":
        number = 276
    default:
        return errors.New("unsupported architecture")
    }
    oldBytes, err := syscall.BytePtrFromString(oldName)
    if err != nil {
        return err
    }
    newBytes, err := syscall.BytePtrFromString(newName)
    if err != nil {
        return err
    }
    _, _, errno := syscall.Syscall6(number, uintptr(oldFD), uintptr(unsafe.Pointer(oldBytes)),
        uintptr(newFD), uintptr(unsafe.Pointer(newBytes)), 1, 0)
    runtime.KeepAlive(oldBytes)
    runtime.KeepAlive(newBytes)
    if errno != 0 {
        return errno
    }
    return nil
}

func main() {
    notifications := make(chan os.Signal, 3)
    signal.Notify(notifications, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
    signal.Ignore(syscall.SIGPIPE)
    t := &transaction{notifications: notifications, diagnosticFD: -1, workFD: -1, outputFD: -1}
    // Open a NEW nonblocking description; never alter inherited stderr flags.
    diagnosticFD, err := syscall.Open("/proc/self/fd/2",
        syscall.O_WRONLY | syscall.O_APPEND | syscall.O_NONBLOCK | syscall.O_CLOEXEC, 0)
    if err != nil {
        t.invalid()
    }
    t.diagnosticFD = diagnosticFD
    if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") ||
        len(os.Args) != 6 || os.Args[1] != "finalize" ||
        !absolutePath(os.Args[2]) || !absolutePath(os.Args[3]) {
        t.invalid()
    }
    workPath, outputPath := os.Args[2], os.Args[3]
    if overlap(workPath, leaf(outputPath, "out")) ||
        overlap(leaf(workPath, "completed-output"), leaf(outputPath, "out")) ||
        overlap(leaf(workPath, "rejected-output"), leaf(outputPath, "out")) {
        t.invalid()
    }
    expectedDev, err := identity(os.Args[4])
    if err != nil {
        t.invalid()
    }
    expectedIno, err := identity(os.Args[5])
    if err != nil || expectedIno == 0 {
        t.invalid()
    }
    workFD, err := openDirectory(workPath)
    if err != nil {
        t.invalid()
    }
    defer syscall.Close(workFD)
    t.workFD = workFD
    outputFD, err := openDirectory(outputPath)
    if err != nil {
        t.invalid()
    }
    defer syscall.Close(outputFD)
    t.outputFD = outputFD
    workStatus, err := inspect(workFD)
    if err != nil || workStatus.Mode & 0777 != 0700 {
        t.invalid()
    }
    outputStatus, err := inspect(outputFD)
    if err != nil || (workStatus.Dev == outputStatus.Dev && workStatus.Ino == outputStatus.Ino) {
        t.invalid()
    }
    t.expectedDev, t.expectedIno = expectedDev, expectedIno
    directoryFD, err := syscall.Openat(workFD, "completed-output", directoryFlags, 0)
    if err != nil {
        t.invalid()
    }
    defer syscall.Close(directoryFD)
    directoryStatus, err := inspect(directoryFD)
    if err != nil || directoryStatus.Dev != expectedDev || directoryStatus.Ino != expectedIno ||
        workStatus.Dev != outputStatus.Dev || directoryStatus.Dev != workStatus.Dev {
        t.invalid()
    }
    t.observeNotification()
    if t.originalStatus != 0 {
        t.finishFailure(t.originalStatus)
    }
    t.mayHavePublished = true
    if renameNoReplace(workFD, "completed-output", outputFD, "out") != nil {
        t.finishFailure(125)
    }
    // Exactly one final receive/default decision is the completion boundary.
    select {
    case notification := <-notifications:
        switch notification {
        case syscall.SIGHUP:
            t.originalStatus = 129
        case syscall.SIGINT:
            t.originalStatus = 130
        case syscall.SIGTERM:
            t.originalStatus = 143
        }
        t.finishFailure(t.originalStatus)
    default:
        // Completion is committed. Notify stays active; later events queue or drop.
        os.Exit(0)
    }
}
// END_KRB5_RENAME_UTILITY
KRB5_RENAME_GO
  )
}
# END_KRB5_WORKER_FUNCTIONS
record_cancel() {
  signal_generation=$((signal_generation + 1))
  if test "$cancel_status" -eq 0; then cancel_status=$1; fi
  return 0
}
observe_cancel() {
  if test "$cleanup_mode" != yes && test "$cancel_status" -ne 0; then
    exit "$cancel_status"
  fi
  return 0
}
stop_owned_phase() {
  local generation waited
  if test -n "$phase_pid"; then
    if test "$phase_ready" = yes; then
      kill -TERM -- "-$phase_pid" 2>/dev/null || :
      # The retained leader cannot exit on TERM; group teardown precedes reap.
      kill -KILL -- "-$phase_pid" 2>/dev/null || :
    elif ! kill -KILL -- "-$phase_pid" 2>/dev/null; then
      # Before GO the leader has no worker/descendants. Cover pre-setsid startup.
      kill -KILL "$phase_pid" 2>/dev/null || :
    fi
    # Caught signals can interrupt wait before it reaps. Never resignal a group
    # after any wait: the retained leader is our reservation until reaping.
    while :; do
      generation=$signal_generation
      if wait "$phase_pid" 2>/dev/null; then waited=0; else waited=$?; fi
      if test "$generation" -eq "$signal_generation"; then break; fi
    done
    phase_pid=
    phase_ready=no
  fi
  return 0
}
read_phase_record() {
  local extra
  record_value=
  test -f "$1" && test ! -L "$1" || return 1
  {
    IFS= read -r record_value || return 1
    extra=
    if IFS= read -r extra || test -n "$extra"; then return 1; fi
  } < "$1"
  return 0
}
run_owned_phase() {
  observe_cancel
  test -z "$phase_pid" || { stop_owned_phase; return 125; }
  phase_number=$((phase_number + 1))
  local marker=$work/phase-$phase_number suffix observed status
  for suffix in ready ready.tmp go go.tmp status status.tmp; do
    if test -e "$marker.$suffix" || test -L "$marker.$suffix"; then
      stop_owned_phase
      return 125
    fi
  done
  phase_ready=no
  # Noninteractive ash has job control disabled: setsid retains this direct PID.
  set +m
  (umask 077; exec /bin/busybox setsid /bin/busybox ash -c '
    marker=$1; shift
    trap ":" HUP INT TERM
    hold_leader() { while :; do /bin/busybox sleep 1; done; }
    trap hold_leader EXIT
    (umask 077; set -C; printf "%s\n" "$$" > "$marker.ready.tmp") || exit 125
    /bin/busybox mv -T -- "$marker.ready.tmp" "$marker.ready" || exit 125
    # No worker or other child is created until the controller acknowledges ownership.
    while test ! -f "$marker.go"; do :; done
    "$@" &
    worker=$!
    if wait "$worker"; then status=0; else status=$?; fi
    (umask 077; set -C; printf "%s\n" "$status" > "$marker.status.tmp") || exit 125
    /bin/busybox mv -T -- "$marker.status.tmp" "$marker.status" || exit 125
    hold_leader
  ' retained-krb5-phase "$marker" "$@") &
  # A signal in the launch/assignment gap only records cancellation. Registration
  # must finish before the first observation is allowed to enter EXIT cleanup.
  phase_pid=$!
  observe_cancel
  while test ! -f "$marker.ready"; do
    observe_cancel
    if ! kill -0 "$phase_pid" 2>/dev/null || ! /bin/busybox sleep 0.02; then
      observe_cancel
      stop_owned_phase
      return 125
    fi
  done
  observe_cancel
  if ! read_phase_record "$marker.ready" || test "$record_value" != "$phase_pid"; then
    stop_owned_phase
    return 125
  fi
  phase_ready=yes
  observe_cancel
  if ! (umask 077; set -C; : > "$marker.go"); then
    stop_owned_phase
    return 125
  fi
  observe_cancel
  while test ! -f "$marker.status"; do
    observe_cancel
    if ! kill -0 "$phase_pid" 2>/dev/null || ! /bin/busybox sleep 0.02; then
      observe_cancel
      stop_owned_phase
      return 125
    fi
  done
  observe_cancel
  if ! read_phase_record "$marker.status"; then stop_owned_phase; return 125; fi
  status=$record_value
  case "$status" in ''|*[!0-9]*|0[0-9]*) stop_owned_phase; return 125 ;; esac
  if test "${#status}" -gt 3 || test "$status" -gt 255; then
    stop_owned_phase
    return 125
  fi
  stop_owned_phase
  if test "$status" -ne 0; then return "$status"; fi
  observe_cancel
  return 0
}
cleanup_build() {
  local status=$?
  trap - EXIT
  cleanup_mode=yes
  stop_owned_phase
  if test "$status" -eq 0 && test "$cancel_status" -ne 0; then
    status=$cancel_status
  fi
  exit "$status"
}
terminal_cancel() {
  record_cancel "$1"
  exit "$cancel_status"
}
handoff_finalizer() {
  stop_owned_phase
  test -z "$phase_pid" || exit 125
  test ! -e "$output" || exit 125
  test ! -L "$output" || exit 125
  observe_cancel
  # With every normal phase reaped and /out absent, immediate exits are safe.
  trap 'terminal_cancel 129' HUP
  trap 'terminal_cancel 130' INT
  trap 'terminal_cancel 143' TERM
  observe_cancel
  trap - EXIT
  # Both execs retain the controller PID. A bootstrap death cannot leave /out.
  exec /bin/busybox env -i GOMAXPROCS=2 "$rename_utility" finalize "$work" / "$staged_device" "$staged_inode"
}
if test "$mode" = fetch; then
native_arch=$(apk --print-arch)
case "$native_arch" in
  x86_64) platform=amd64 ;;
  aarch64) platform=arm64 ;;
  *) echo 'Unsupported krb5 architecture' >&2; exit 2 ;;
esac
mkdir -p /work
(umask 077; mkdir "$work")
while read -r selected digest bytes path url extra; do
  case "$selected" in '#'*|'') continue ;; esac
  test -z "${extra:-}"
  test "$selected" = "$platform" || continue
  case "$path" in
    publisher/krb5-libs.apk|dependencies/*.apk|downloads/aports-1.22.5.tar.gz|sources/krb5-1.22.5.tar.gz) ;;
    *) exit 2 ;;
  esac
  case "$path" in *..*|/*) exit 2 ;; esac
  if test "$mode" = fetch; then
    mkdir -p "$work/$(dirname "$path")"
    if test "$path" = downloads/aports-1.22.5.tar.gz; then
      timeout 90 wget -T 30 -O - "$url" | head -c 33554432 > "$work/$path"
    else
      (ulimit -f 131072; timeout 90 wget -T 30 -O "$work/$path" "$url")
    fi
  fi
  test -f "$work/$path"
  test ! -L "$work/$path"
  actual_bytes=$(wc -c < "$work/$path" | tr -d ' ')
  test "$actual_bytes" = "$bytes"
  printf '%s  %s\n' "$digest" "$work/$path" | sha256sum -c -
done < "$helpers/inputs.lock"
exit 0

fi
phase_pid=
phase_ready=no
phase_number=0
cancel_status=0
signal_generation=0
cleanup_mode=no
staged_device=
staged_inode=
rename_utility=$work/rename-directory
trap cleanup_build EXIT
trap 'record_cancel 129' HUP
trap 'record_cancel 130' INT
trap 'record_cancel 143' TERM
test -d "$work"
test ! -L "$work"
test -O "$work"
test ! -e "$output"
test ! -L "$output"
run_owned_phase /bin/busybox stat -c '%a' "$work" > "$work/private-directory.mode"
IFS= read -r private_mode < "$work/private-directory.mode"
test "$private_mode" = 700
worker_functions=$work/worker-functions.sh
test ! -e "$worker_functions"
test ! -L "$worker_functions"
(umask 077; set -C; printf '%s\n' '#!/bin/sh' 'set -eu' 'set -o pipefail' \
    'helpers=$1; work=$2; shift 2' > "$worker_functions")
run_owned_phase /bin/busybox awk '
  $0 == "# BEGIN_KRB5_WORKER_FUNCTIONS" { if (++begin != 1 || inside) exit 1; inside=1; next }
  $0 == "# END_KRB5_WORKER_FUNCTIONS" { if (++end != 1 || !inside) exit 1; inside=0; next }
  inside { print }
  END { if (begin != 1 || end != 1 || inside) exit 1 }
' "$helpers/build.sh" >> "$worker_functions"
printf '%s\n' 'case "$1" in verify_locked_inputs|prepare_signing_key|prepare_aports_sources|run_library_smoke|pack_corresponding_source|write_rename_utility) ;; *) exit 2 ;; esac' \
    '"$@"' >> "$worker_functions"
run_owned_phase sh "$worker_functions" "$helpers" "$work" write_rename_utility
run_owned_phase /bin/busybox mkdir -m 700 "$work/go-home" "$work/go-cache" "$work/go-tmp"
run_owned_phase /bin/busybox env -i PATH=/usr/local/go/bin:/usr/bin:/bin \
    HOME="$work/go-home" TMPDIR="$work/go-tmp" GOCACHE="$work/go-cache" \
    GOTOOLCHAIN=local GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off \
    GO111MODULE=off CGO_ENABLED=0 GOMAXPROCS=2 \
    /usr/local/go/bin/go build -p 2 -trimpath -o "$rename_utility" "$work/rename-directory.go"
run_owned_phase apk --print-arch > "$work/native-arch.txt"
IFS= read -r native_arch < "$work/native-arch.txt"
case "$native_arch" in
  x86_64) platform=amd64 ;;
  aarch64) platform=arm64 ;;
  *) echo 'Unsupported krb5 architecture' >&2; exit 2 ;;
esac
run_owned_phase sh "$worker_functions" "$helpers" "$work" verify_locked_inputs "$platform"
staged=$work/completed-output
run_owned_phase /bin/busybox mkdir -m 700 "$staged"
if test "$platform" = amd64; then
  run_owned_phase /bin/busybox cp "$work/publisher/krb5-libs.apk" "$staged/"
  printf 'publisher\n' > "$staged/kind.txt"
else
  run_owned_phase apk --repositories-file /dev/null add --no-network "$work"/dependencies/*.apk
  run_owned_phase sh "$worker_functions" "$helpers" "$work" prepare_aports_sources \
      "$work/downloads/aports-1.22.5.tar.gz" "$work/aports/main/krb5" "$work/sources/aports-1.22.5-krb5.tar.gz"
  run_owned_phase /bin/busybox mkdir -p "$work/distfiles" "$work/packages" "$staged/keys"
  run_owned_phase /bin/busybox cp "$work/sources/krb5-1.22.5.tar.gz" "$work/distfiles/"
  run_owned_phase sh "$worker_functions" "$helpers" "$work" prepare_signing_key /root/.abuild "$staged"
  export PACKAGER_PRIVKEY=/root/.abuild/shadai-krb5-ephemeral.rsa
  export PACKAGER='Open Shadow AI project rebuild'
  export REPODEST="$work/packages" SRCDEST="$work/distfiles" JOBS=2 MAKEFLAGS=-j2 SOURCE_DATE_EPOCH=1797700472
  oldcwd=$PWD
  cd "$work/aports/main/krb5"
  run_owned_phase abuild-sign --installed
  run_owned_phase abuild -F -d set_source_date validate builddeps clean fetch unpack prepare
  run_owned_phase abuild -F -d mkusers build
  # The unmodified publisher recipe selects !check: never claim make check-unix ran.
  run_owned_phase abuild -F -d rootpkg
  run_owned_phase sh "$worker_functions" "$helpers" "$work" run_library_smoke "$PWD"
  run_owned_phase env APK="apk --keys-dir $staged/keys" abuild -F -d index
  run_owned_phase abuild -F -d clean
  cd "$oldcwd"
  run_owned_phase /bin/busybox cp "$work/packages/main/aarch64/krb5-libs-1.22.5-r0.apk" "$staged/krb5-libs.apk"
  printf 'project-rebuild\n' > "$staged/kind.txt"
  run_owned_phase sh "$worker_functions" "$helpers" "$work" pack_corresponding_source "$staged"
fi
printf 'publisher_check_selection=!check\npublisher_check_status=not_selected\n' > "$staged/build-checks.txt"
run_owned_phase sh -c 'cd "$1"; sha256sum krb5-libs.apk > packages.sha256' krb5-package-hashes "$staged"
run_owned_phase sh "$helpers/install.sh" verify "$staged"
run_owned_phase /bin/busybox stat -c '%d %i' "$staged" > "$work/staged.identity"
IFS=' ' read -r staged_device staged_inode < "$work/staged.identity"
test ! -e "$output"
test ! -L "$output"
handoff_finalizer
