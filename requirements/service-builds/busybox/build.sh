#!/bin/sh
# Trusted BuildKit stage only. The canonical files are mirrored byte-for-byte for frontend/.
set -eu
set -o pipefail
export LC_ALL=C
helpers=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mode=$1
case "$mode" in fetch|build) ;; *) exit 2 ;; esac
output=${2:-/out}
work=/work/shadai-busybox
prepare_signing_key() {
  local keydir=$1 output=$2
  local private_key=$keydir/shadai-busybox-ephemeral.rsa
  umask 077
  openssl genrsa -out "$private_key" 3072
  openssl rsa -in "$private_key" -pubout -out "$private_key.pub"
  cp "$private_key.pub" "$output/keys/shadai-busybox-ephemeral.rsa.pub"
  umask 022
}
prepare_aports_sources() {
  local archive=$1 destination=$2 compact=$3
  local prefix=aports-6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c/main/busybox/
  # Never extract the unrelated repository tree. Reject any unreviewed BusyBox member first.
  tar -tzf "$archive" | awk -v prefix="$prefix" 'index($0, prefix) == 1 && $0 != prefix { print }' \
      | sort > "$work/aports-members.txt"
  cmp "$work/aports-members.txt" "$helpers/archive-paths.txt"
  tar --no-recursion --verbatim-files-from --files-from "$helpers/archive-paths.txt" -tvzf "$archive" \
      | awk 'substr($1, 1, 1) != "-" { exit 1 } END { if (NR != 86) exit 1 }'
  test ! -e "$destination"
  test ! -L "$destination"
  mkdir -p "$destination" "$(dirname "$compact")"
  tar --no-recursion --verbatim-files-from -C "$destination" --files-from "$helpers/archive-paths.txt" \
      -xzf "$archive" --strip-components=3
  (cd "$destination"; sha256sum -c "$helpers/sources.sha256")
  awk '{ print $2 }' "$helpers/sources.sha256" > "$work/aports-source-names.txt"
  # The distributed archive contains only these 86 verified files, with no unrelated tree.
  tar --sort=name --mtime=@1797524148 --owner=0 --group=0 --numeric-owner --format=ustar \
      --no-recursion --verbatim-files-from -C "$destination" --files-from "$work/aports-source-names.txt" \
      --transform="s|^|$prefix|" -cf - | gzip -n > "$compact"
  tar -tzf "$compact" | sort > "$work/aports-compact-members.txt"
  cmp "$work/aports-compact-members.txt" "$helpers/archive-paths.txt"
}
native_arch=$(apk --print-arch)
case "$native_arch" in
  x86_64) platform=amd64 ;;
  aarch64) platform=arm64 ;;
  *) echo 'Unsupported BusyBox architecture' >&2; exit 2 ;;
esac
if test "$mode" = fetch; then mkdir -p /work; mkdir "$work"; fi
while read -r selected digest bytes path url extra; do
  case "$selected" in '#'*|'') continue ;; esac
  test -z "${extra:-}"
  test "$selected" = "$platform" || continue
  case "$path" in
    publisher/*.apk|dependencies/*.apk|downloads/aports-r35.tar.gz|sources/busybox-1.37.0.tar.bz2) ;;
    *) exit 2 ;;
  esac
  case "$path" in *..*|/*) exit 2 ;; esac
  if test "$mode" = fetch; then
    mkdir -p "$work/$(dirname "$path")"
    if test "$path" = downloads/aports-r35.tar.gz; then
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
if test "$mode" = fetch; then exit 0; fi
mkdir "$output"
if test "$platform" = amd64; then
  cp "$work"/publisher/*.apk "$output/"
  printf 'publisher\n' > "$output/kind.txt"
else
  # Verify signed packages against the immutable native builder's official Alpine keys.
  apk --repositories-file /dev/null add --no-network "$work"/dependencies/*.apk
  prepare_aports_sources "$work/downloads/aports-r35.tar.gz" "$work/aports/main/busybox" \
      "$work/sources/aports-r35-busybox.tar.gz"
  mkdir -p "$work/distfiles" "$work/packages" "$output/keys"
  cp "$work/sources/busybox-1.37.0.tar.bz2" "$work/distfiles/"
  # This directory MUST be the tmpfs mount required by every consuming Dockerfile.
  test -d /root/.abuild
  prepare_signing_key /root/.abuild "$output"
  export PACKAGER_PRIVKEY=/root/.abuild/shadai-busybox-ephemeral.rsa
  export PACKAGER='Open Shadow AI project rebuild'
  export REPODEST="$work/packages" SRCDEST="$work/distfiles" JOBS=2 MAKEFLAGS=-j2 SOURCE_DATE_EPOCH=1797524148
  (cd "$work/aports/main/busybox"; timeout 900 abuild -F -d)
  for package in busybox busybox-binsh ssl_client; do
    cp "$work/packages/main/aarch64/$package-1.37.0-r35.apk" "$output/$package.apk"
  done
  printf 'project-rebuild\n' > "$output/kind.txt"
  mkdir -p "$work/corresponding-source/build" "$work/corresponding-source/sources"
  for name in .gitattributes build.sh install.sh inputs.lock sources.sha256 archive-paths.txt package-paths.txt README.md; do
    cp "$helpers/$name" "$work/corresponding-source/build/"
  done
  cp "$work"/sources/* "$work/corresponding-source/sources/"
  tar -xOjf "$work/sources/busybox-1.37.0.tar.bz2" busybox-1.37.0/LICENSE > "$work/corresponding-source/LICENSE"
  printf '%s  %s\n' bbfc9843646d483c334664f651c208b9839626891d8f17604db2146962f43548 "$work/corresponding-source/LICENSE" | sha256sum -c -
  find "$work/corresponding-source" -type f -exec chmod 644 '{}' ';'
  tar --sort=name --mtime=@1797524148 --owner=0 --group=0 --numeric-owner --format=ustar \
      -cf - -C "$work/corresponding-source" . | gzip -n > "$output/SOURCE.tar.gz"
  (cd "$output"; sha256sum SOURCE.tar.gz > SOURCE.sha256)
fi
(cd "$output"; sha256sum busybox.apk busybox-binsh.apk ssl_client.apk > packages.sha256)
sh "$helpers/install.sh" verify "$output"
