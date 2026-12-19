#!/bin/sh
# Execute through the trusted BuildKit stage's read-only handoff, never as a runtime command.
set -eu
set -o pipefail
export LC_ALL=C
mode=$1
output=$2
helpers=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
temporary_binary=$(mktemp /tmp/shadai-busybox-binary.XXXXXX)
temporary_source=$(mktemp /tmp/shadai-busybox-source.XXXXXX)
trap 'rm -f "$temporary_binary" "$temporary_source"' EXIT
verify_compact_aports() {
  local compact=$1
  local prefix=aports-6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c/main/busybox/
  local compact_bytes members expected_members digest name actual_digest
  compact_bytes=$(wc -c < "$compact" | tr -d ' ')
  test "$compact_bytes" -le 1048576
  members=$(tar -tzf "$compact" | sort)
  expected_members=$(cat "$helpers/archive-paths.txt")
  test "$members" = "$expected_members"
  tar -tvzf "$compact" | awk 'substr($1, 1, 1) != "-" { exit 1 } END { if (NR != 86) exit 1 }'
  while read -r digest name; do
    actual_digest=$(tar -xOzf "$compact" "$prefix$name" | sha256sum | cut -d ' ' -f 1)
    test "$actual_digest" = "$digest"
  done < "$helpers/sources.sha256"
}
case "$mode" in verify|install) ;; *) exit 2 ;; esac
test -d "$output"
test ! -L "$output"
unsafe_entries=$(find "$output" -mindepth 1 ! -type f ! -type d -print)
test -z "$unsafe_entries"
arch=$(apk --print-arch)
case "$arch" in
  x86_64) kind=publisher; signer=.SIGN.RSA.alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub ;;
  aarch64) kind=project-rebuild; signer=.SIGN.RSA.shadai-busybox-ephemeral.rsa.pub ;;
  *) exit 2 ;;
esac
actual_kind=$(cat "$output/kind.txt")
test "$actual_kind" = "$kind"
actual=$(find "$output" -type f | while read -r path; do printf '%s\n' "${path#"$output"/}"; done | sort)
expected=$(printf '%s\n' busybox.apk busybox-binsh.apk ssl_client.apk kind.txt packages.sha256)
if test "$kind" = project-rebuild; then
  expected=$(printf '%s\n' "$expected" keys/shadai-busybox-ephemeral.rsa.pub SOURCE.tar.gz SOURCE.sha256)
fi
test "$actual" = "$(printf '%s\n' "$expected" | sort)"
manifest_names=$(awk '{print $2}' "$output/packages.sha256")
test "$manifest_names" = "$(printf '%s\n' busybox.apk busybox-binsh.apk ssl_client.apk)"
(cd "$output"; sha256sum -c packages.sha256)
if test "$kind" = publisher; then
  while read -r selected digest bytes path url extra; do
    test "$selected" = amd64 || continue
    file=${path#publisher/}
    actual_bytes=$(wc -c < "$output/$file" | tr -d ' ')
    test "$actual_bytes" = "$bytes"
    printf '%s  %s\n' "$digest" "$output/$file" | sha256sum -c -
  done < "$helpers/inputs.lock"
  apk verify "$output/busybox.apk" "$output/busybox-binsh.apk" "$output/ssl_client.apk"
else
  apk --keys-dir "$output/keys" verify "$output/busybox.apk" "$output/busybox-binsh.apk" "$output/ssl_client.apk"
  source_manifest_name=$(awk '{print $2}' "$output/SOURCE.sha256")
  test "$source_manifest_name" = SOURCE.tar.gz
  (cd "$output"; sha256sum -c SOURCE.sha256)
  expected_source=$(printf '%s\n' ./ ./LICENSE ./build/ ./sources/ \
      ./sources/aports-r35-busybox.tar.gz ./sources/busybox-1.37.0.tar.bz2)
  for name in .gitattributes build.sh install.sh inputs.lock sources.sha256 archive-paths.txt package-paths.txt README.md; do
    expected_source=$(printf '%s\n' "$expected_source" "./build/$name")
    expected_digest=$(sha256sum "$helpers/$name" | cut -d ' ' -f 1)
    actual_digest=$(tar -xOzf "$output/SOURCE.tar.gz" "./build/$name" | sha256sum | cut -d ' ' -f 1)
    test "$actual_digest" = "$expected_digest"
  done
  actual_source_members=$(tar -tzf "$output/SOURCE.tar.gz" | sort)
  test "$actual_source_members" = "$(printf '%s\n' "$expected_source" | sort)"
  while read -r selected digest bytes path url extra; do
    case "$path" in sources/*) ;; *) continue ;; esac
    actual_digest=$(tar -xOzf "$output/SOURCE.tar.gz" "./$path" | sha256sum | cut -d ' ' -f 1)
    test "$actual_digest" = "$digest"
  done < "$helpers/inputs.lock"
  tar -xOzf "$output/SOURCE.tar.gz" ./sources/aports-r35-busybox.tar.gz > "$temporary_source"
  verify_compact_aports "$temporary_source"
  license_digest=$(tar -xOzf "$output/SOURCE.tar.gz" ./LICENSE | sha256sum | cut -d ' ' -f 1)
  test "$license_digest" = bbfc9843646d483c334664f651c208b9839626891d8f17604db2146962f43548
fi
field() {
  awk -F ' = ' -v key="$1" '$1 == key { count++; value=$2 } END { if (count != 1) exit 1; print value }'
}
check_field() {
  observed_field=$(printf '%s\n' "$info" | field "$1")
  test "$observed_field" = "$2"
}
for package in busybox busybox-binsh ssl_client; do
  file="$output/$package.apk"
  observed_signer=$(tar -tzf "$file" | grep '^\.SIGN\.RSA\.')
  test "$observed_signer" = "$signer"
  actual_paths=$(tar -tvzf "$file" | awk '$6 !~ /^\.SIGN\.RSA\./ { if ($2 != "root/root" && $2 != "0/0") exit 1; printf "%s %s", $1, $6; for (i=7; i<=NF; i++) printf " %s", $i; print "" }' | sort)
  expected_paths=$(awk -v package="$package" '$1 == package { $1=""; sub(/^ /, ""); print }' "$helpers/package-paths.txt")
  test "$actual_paths" = "$expected_paths"
  info=$(tar -xOzf "$file" .PKGINFO)
  check_field pkgname "$package"
  check_field pkgver 1.37.0-r35
  check_field origin busybox
  check_field license GPL-2.0-only
  package_arch=$arch
  if test "$package" = busybox-binsh; then package_arch=noarch; fi
  check_field arch "$package_arch"
  if test "$kind" = project-rebuild; then
    check_field packager 'Open Shadow AI project rebuild'
  fi
  case "$package" in
    busybox) dependencies="so:libc.musl-$arch.so.1" ;;
    busybox-binsh) dependencies='busybox=1.37.0-r35' ;;
    ssl_client) dependencies=$(printf '%s\n' "so:libc.musl-$arch.so.1" so:libcrypto.so.3 so:libssl.so.3 | sort) ;;
  esac
  actual_dependencies=$(printf '%s\n' "$info" | awk -F ' = ' '$1 == "depend" { print $2 }' | sort)
  test "$actual_dependencies" = "$dependencies"
  if test "$package" != busybox-binsh; then
    case "$package" in busybox) binary=bin/busybox ;; ssl_client) binary=usr/bin/ssl_client ;; esac
    tar -xOzf "$file" "$binary" > "$temporary_binary"
    elf_magic=$(od -An -tx1 -N6 "$temporary_binary" | tr -d ' \n')
    test "$elf_magic" = 7f454c460201
    case "$arch" in x86_64) machine='62 0' ;; aarch64) machine='183 0' ;; esac
    actual_machine=$(od -An -tu1 -j18 -N2 "$temporary_binary" | xargs)
    test "$actual_machine" = "$machine"
  fi
done
if test "$mode" = install; then
  if test "$kind" = project-rebuild; then
    apk --repositories-file /dev/null --keys-dir "$output/keys" add --no-network \
        "$output/busybox.apk" "$output/busybox-binsh.apk" "$output/ssl_client.apk"
  else
    apk --repositories-file /dev/null add --no-network \
        "$output/busybox.apk" "$output/busybox-binsh.apk" "$output/ssl_client.apk"
  fi
  apk info -e 'busybox=1.37.0-r35' 'busybox-binsh=1.37.0-r35' 'ssl_client=1.37.0-r35'
  if test "$kind" = project-rebuild; then
    mkdir -p /usr/share/shadai/busybox-source
    cp "$output/SOURCE.tar.gz" "$output/SOURCE.sha256" /usr/share/shadai/busybox-source/
    chmod 644 /usr/share/shadai/busybox-source/SOURCE.tar.gz /usr/share/shadai/busybox-source/SOURCE.sha256
    (cd /usr/share/shadai/busybox-source; sha256sum -c SOURCE.sha256)
  fi
fi
