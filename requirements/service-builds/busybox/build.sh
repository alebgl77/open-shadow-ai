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
adapt_date_test() {
  local testfile=$1
  test -f "$testfile"
  test ! -L "$testfile"
  local bytes
  bytes=$(wc -c < "$testfile" | tr -d ' ')
  test "$bytes" = 1133
  printf '%s  %s\n' f1ad7bc467b8ba57c34bfa8816e68d773e4e66d8952103a9197c8bd5c3d91fa9 "$testfile" | sha256sum -c -
  # Test-only musl portability: retain the runtime and all original numeric/DST assertions.
  perl - "$testfile" <<'PERL'
use strict; use warnings;
my $path = shift;
open(my $file, '+<', $path) or die "date fixture open failed\n";
local $/; my $text = <$file>;
my $before = <<'BEFORE';
# 'Z' is UTC
dt=$(TZ=UTC busybox date -d '1999-1-2 3:4:5Z')
BEFORE
my $after = <<'AFTER';
# musl rejects the unsupported Z spelling; test the rejection and numeric UTC.
if TZ=UTC busybox date -d '1999-1-2 3:4:5Z' >date-timezone.stdout 2>date-timezone.stderr; then
    exit 1
else
    status=$?
fi
test "$status" -eq 1
test ! -s date-timezone.stdout
printf "%s\n" "date: invalid date '1999-1-2 3:4:5Z'" >date-timezone.expected
cmp date-timezone.stderr date-timezone.expected
rm date-timezone.stdout date-timezone.stderr date-timezone.expected
dt=$(TZ=UTC busybox date -d '1999-1-2 3:4:5 +0000')
AFTER
my $offset = index($text, $before);
$offset >= 0 && index($text, $before, $offset + 1) == -1 or die "date fixture block mismatch\n";
substr($text, $offset, length($before), $after);
seek($file, 0, 0) or die "date fixture seek failed\n";
print {$file} $text or die "date fixture write failed\n";
truncate($file, tell($file)) or die "date fixture truncate failed\n";
close($file) or die "date fixture close failed\n";
PERL
}
write_check_proxy() {
  cat > "$1" <<'PERL'
use strict; use warnings; use IO::Socket::INET; use IO::Select; use Fcntl qw(O_WRONLY O_CREAT O_EXCL);
my ($ready, $finish, $countfile) = @ARGV;
@ARGV == 3 or die "check fixture arguments rejected\n";
my $deadline = time + 900;
sub reject { die "BusyBox check fixture rejected request\n" }
$SIG{ALRM} = sub { reject() };
$SIG{TERM} = sub { exit 143 };
$SIG{INT} = sub { exit 130 };
alarm 900;
my $server = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0,
    Proto => 'tcp', Listen => 4, ReuseAddr => 1) or reject();
sysopen(my $address, "$ready.tmp", O_WRONLY | O_CREAT | O_EXCL, 0600) or reject();
print {$address} $server->sockport, "\n" or reject();
close($address) or reject();
rename("$ready.tmp", $ready) or reject();
my $selector = IO::Select->new($server);
my $body = "hermetic HTTP fixture index\n";
my $count = 0;
while (1) {
    my @ready = $selector->can_read(0.1);
    if (!@ready) {
        if (-e $finish) { $count == 4 or reject(); last }
        next;
    }
    ++$count <= 4 or reject();
    my $client = $server->accept() or reject();
    my $remaining = $deadline - time;
    $remaining > 0 or reject();
    alarm($remaining < 10 ? $remaining : 10);
    my $headers = '';
    while ($headers !~ /\r\n\r\n\z/) {
        length($headers) < 8192 or reject();
        my $char;
        my $read = sysread($client, $char, 1);
        defined($read) && $read == 1 or reject();
        $headers .= $char;
    }
    my @lines = split(/\r\n/, $headers, -1);
    shift(@lines) eq 'GET http://www.google.com/ HTTP/1.1' or reject();
    pop(@lines) eq '' && pop(@lines) eq '' or reject();
    my $hosts = 0;
    for my $line (@lines) {
        $line =~ /\A([!#\$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\x00-\x1f\x7f]*)\z/ or reject();
        if (lc($1) eq 'host') { $2 eq 'www.google.com' or reject(); ++$hosts }
        lc($1) ne 'transfer-encoding' or reject();
        if (lc($1) eq 'content-length') { $2 eq '0' or reject() }
    }
    $hosts == 1 or reject();
    my $response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
        . length($body) . "\r\nConnection: close\r\n\r\n" . $body;
    while (length($response)) {
        my $written = syswrite($client, $response);
        defined($written) && $written > 0 or reject();
        substr($response, 0, $written, '');
    }
    close($client) or reject();
    $remaining = $deadline - time;
    $remaining > 0 or reject();
    alarm $remaining;
}
close($server) or reject();
sysopen(my $countout, $countfile, O_WRONLY | O_CREAT | O_EXCL, 0600) or reject();
print {$countout} "$count\n" or reject();
close($countout) or reject();
alarm 0;
PERL
}
write_check_supervisor() {
  cat > "$1" <<'PERL'
use strict; use warnings;
use POSIX qw(setsid sigaction SIGCHLD SA_NOCLDSTOP);
my ($context, $port, @command) = @ARGV;
($context eq 'standard' || $context eq 'check') && @command
    or die "BusyBox command context rejected\n";
if ($context eq 'check') {
    $port =~ /\A[0-9]+\z/ && $port > 0 && $port <= 65535
        or die "BusyBox check port rejected\n";
}
my ($completed, $cancelled) = (0, 0);
$SIG{TERM} = sub { $cancelled = 15 };
$SIG{INT} = sub { $cancelled = 2 };
$SIG{HUP} = sub { $cancelled = 1 };
# Keep the one child's wait identity reserved until its entire owned group is stopped.
my $action = POSIX::SigAction->new(sub { $completed = 1 }, POSIX::SigSet->new(), SA_NOCLDSTOP);
sigaction(SIGCHLD, $action) or die "BusyBox command handler failed\n";
exit(128 + $cancelled) if $cancelled;
my $child = fork();
defined($child) or die "BusyBox command fork failed\n";
if ($child == 0) {
    $SIG{$_} = 'DEFAULT' for qw(TERM INT HUP CHLD);
    my $session = setsid();
    defined($session) && $session == $$ or POSIX::_exit(125);
    open(STDIN, '<', '/dev/null') or POSIX::_exit(125);
    if ($context eq 'check') {
        delete @ENV{qw(SKIP_INTERNET_TESTS no_proxy NO_PROXY)};
        $ENV{LC_ALL} = 'C.UTF-8';
        $ENV{LANG} = 'C.UTF-8';
        $ENV{http_proxy} = "http://127.0.0.1:$port";
    }
    exec {$command[0]} @command or POSIX::_exit(125);
}
$child > 1 or die "BusyBox command identity rejected\n";
while (!$completed && !$cancelled) { select(undef, undef, undef, 0.02) }
# No grace-period extension to the outer deadline. The direct-child signal also
# covers cancellation before setsid; its unreaped PID cannot have been reused.
kill 'TERM', -$child;
kill 'TERM', $child;
kill 'KILL', -$child;
kill 'KILL', $child;
my $waited;
do { $waited = waitpid($child, 0) } while ($waited == -1 && $!{EINTR});
$waited == $child or die "BusyBox command wait failed\n";
my $status = $?;
exit(128 + $cancelled) if $cancelled;
exit(($status & 127) ? 128 + ($status & 127) : $status >> 8);
PERL
}
run_supervised_command() {
  local command_status
  perl "$busybox_supervisor" "$@" &
  busybox_supervisor_pid=$!
  if wait "$busybox_supervisor_pid"; then command_status=0; else command_status=$?; fi
  busybox_supervisor_pid=
  return "$command_status"
}
run_abuild_phases() {
  # The actual watched helper owns these interruptible waits and both direct children.
  set -eu
  set -o pipefail
  local oldcwd=$PWD indexkeys=${2-/out/keys}
  # abuild expands its official APK hook as words: permit only a safe absolute path.
  case "$indexkeys" in /*) ;; *) return 2 ;; esac
  case "$indexkeys" in /|*/|*//*|*/./*|*/../*|*/.|*/..|*[!A-Za-z0-9_./-]*) return 2 ;; esac
  cd "$1"
  local fixture=$work/check-fixture port attempt observed_count fixture_status
  busybox_supervisor=$work/abuild-supervisor.pl
  busybox_supervisor_pid=
  busybox_fixture_pid=
  cleanup_check_proxy() {
    trap - EXIT
    trap '' HUP INT TERM
    if test -n "$busybox_supervisor_pid"; then
      kill -TERM "$busybox_supervisor_pid" 2>/dev/null || :
      wait "$busybox_supervisor_pid" 2>/dev/null || :
      busybox_supervisor_pid=
    fi
    if test -n "$busybox_fixture_pid"; then
      kill -TERM "$busybox_fixture_pid" 2>/dev/null || :
      kill -KILL "$busybox_fixture_pid" 2>/dev/null || :
      wait "$busybox_fixture_pid" 2>/dev/null || :
      busybox_fixture_pid=
    fi
  }
  trap cleanup_check_proxy EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  test ! -e "$busybox_supervisor"
  test ! -L "$busybox_supervisor"
  write_check_supervisor "$busybox_supervisor"
  run_supervised_command standard - abuild-sign --installed
  run_supervised_command standard - abuild -F -d set_source_date validate builddeps clean fetch unpack prepare
  adapt_date_test "$PWD/src/busybox-1.37.0/testsuite/date/date-timezone"
  run_supervised_command standard - abuild -F -d mkusers build
  mkdir "$fixture"
  write_check_proxy "$fixture/proxy.pl"
  perl "$fixture/proxy.pl" "$fixture/ready" "$fixture/finish" "$fixture/count" &
  busybox_fixture_pid=$!
  attempt=0
  while test ! -f "$fixture/ready"; do
    kill -0 "$busybox_fixture_pid"
    attempt=$((attempt + 1))
    test "$attempt" -le 50
    sleep 0.1
  done
  test ! -L "$fixture/ready"
  port=$(cat "$fixture/ready")
  case "$port" in ''|*[!0-9]*) exit 1 ;; esac
  test "$port" -gt 0
  test "$port" -le 65535
  run_supervised_command check "$port" abuild -F -d check
  : > "$fixture/finish"
  if wait "$busybox_fixture_pid"; then fixture_status=0; else fixture_status=$?; fi
  busybox_fixture_pid=
  test "$fixture_status" -eq 0
  test -f "$fixture/count"
  test ! -L "$fixture/count"
  observed_count=$(cat "$fixture/count")
  test "$observed_count" = 4
  run_supervised_command standard - abuild -F -d rootpkg
  run_supervised_command standard - env APK="apk --keys-dir $indexkeys" abuild -F -d index
  run_supervised_command standard - abuild -F -d clean
  cd "$oldcwd"
  trap - EXIT HUP INT TERM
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
  run_abuild_phases "$work/aports/main/busybox" "$output/keys"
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
