"""Exercise real BusyBox test adapters and phase ownership with loopback-only peers."""

import hashlib
import importlib.util
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "requirements/service-builds/busybox"
PREPARED_HASH = "f1ad7bc467b8ba57c34bfa8816e68d773e4e66d8952103a9197c8bd5c3d91fa9"
# Literal from the authenticated upstream date/date-timezone, after Alpine's UTC0 -> UTC preparation.
# Keeping this fixture inline makes these tests independent of downloads and local proof directories.
PREPARED_DATE = b"""# FEATURE: CONFIG_FEATURE_TIMEZONE

# 'Z' is UTC
dt=$(TZ=UTC busybox date -d '1999-1-2 3:4:5Z')
dt=$(echo "$dt" | cut -b1-19)
test x"$dt" = x"Sat Jan  2 03:04:05"

# '+0600' is six hours ahead of UTC
dt=$(TZ=UTC busybox date -d '1999-1-2 3:4:5 +0600')
dt=$(echo "$dt" | cut -b1-19)
test x"$dt" = x"Fri Jan  1 21:04:05"

# '-0600' is six hours behind UTC
dt=$(TZ=UTC busybox date -d '1999-1-2 3:4:5 -0600')
dt=$(echo "$dt" | cut -b1-19)
test x"$dt" = x"Sat Jan  2 09:04:05"

# before dst is switched on
dt=$(TZ=GMT0BST,M3.5.0/1,M10.5.0/2 busybox date -d '2021-03-28 00:59:59 +0000')
test x"$dt" = x"Sun Mar 28 00:59:59 GMT 2021"

# after dst is switched on
dt=$(TZ=GMT0BST,M3.5.0/1,M10.5.0/2 busybox date -d '2021-03-28 01:00:01 +0000')
test x"$dt" = x"Sun Mar 28 02:00:01 BST 2021"

# before dst is switched off
dt=$(TZ=GMT0BST,M3.5.0/1,M10.5.0/2 busybox date -d '2021-10-31 00:00:01 +0000')
test x"$dt" = x"Sun Oct 31 01:00:01 BST 2021"

# after dst is switched off: back to 01:00:01 but with different TZ
dt=$(TZ=GMT0BST,M3.5.0/1,M10.5.0/2 busybox date -d '2021-10-31 01:00:01 +0000')
test x"$dt" = x"Sun Oct 31 01:00:01 GMT 2021"
"""
REQUEST = b"GET http://www.google.com/ HTTP/1.1\r\nHost: www.google.com\r\n\r\n"
PHASE_GROUPS = [
    ["--installed"],
    ["set_source_date", "validate", "builddeps", "clean", "fetch", "unpack", "prepare"],
    ["mkusers", "build"],
    ["check"],
    ["rootpkg"],
    ["index"],
    ["clean"],
]
SHELL_PREFIX = """set -eu
set -o pipefail
export LC_ALL=C LANG=C SOURCE_DATE_EPOCH=1797524148
export CHECK_CONTEXT_DIRECTORY="$PWD"
. ./functions.sh
"""
IDENTITY_MODULE = r'''package CheckContextIdentity;
use strict; use warnings;
use Cwd qw(abs_path);
use File::Temp qw(tempfile);
use JSON::PP;

sub root { abs_path($ENV{CHECK_CONTEXT_DIRECTORY}) or die "identity root unavailable\n" }
sub owned_path {
    my ($role, $path) = @_;
    my $root = root();
    my %paths = (
        supervisor => ["$root/work/abuild-supervisor.pl"],
        proxy => ["$root/proxy.pl", "$root/work/check-fixture/proxy.pl"],
        grandchild => ["$root/grandchild.pl"],
        watched => ["$root/watched-shell.sh"],
        command => ["$root/shims/abuild", "$root/shims/abuild-sign"],
    );
    my $canonical = abs_path($path);
    return unless $canonical && exists($paths{$role});
    return $canonical if grep { $_ eq $canonical } @{$paths{$role}};
    return;
}
sub read_bytes {
    my ($path) = @_;
    open(my $file, '<', $path) or return;
    local $/; my $bytes = <$file>; close($file);
    return $bytes;
}
sub snapshot {
    my ($pid) = @_;
    return {availability => 'UNKNOWN'} unless defined($pid) && $pid =~ /\A[0-9]+\z/ && $pid > 1;
    my $command = read_bytes("/proc/$pid/cmdline");
    my $stat = read_bytes("/proc/$pid/stat");
    my $current = {availability => 'UNKNOWN', command => defined($command) ? unpack('H*', $command) : undef};
    if (!defined($stat)) {
        my @directory = stat("/proc/$pid");
        $current->{availability} = 'ABSENT' if !@directory && ($!{ENOENT} || $!{ESRCH});
        return $current;
    }
    if ($stat =~ s/\A([0-9]+) \(.*\) //s && $1 == $pid) {
        my @fields = split /\s+/, $stat;
        $current->{start} = $fields[19] if defined($fields[19]) && $fields[19] =~ /\A[0-9]+\z/;
        $current->{group} = $fields[2] if defined($fields[2]) && $fields[2] =~ /\A[0-9]+\z/;
        $current->{state} = $fields[0] if defined($fields[0]) && $fields[0] =~ /\A[A-Za-z]\z/;
        $current->{availability} = 'PRESENT' if defined($current->{start}) &&
            defined($current->{group}) && defined($current->{state});
    }
    return $current;
}
sub command_has_script {
    my ($hex, $script) = @_;
    for my $argument (split /\0/, pack('H*', $hex)) {
        next unless length($argument) && $argument !~ /\A-/;
        my $canonical = abs_path($argument);
        return 1 if defined($canonical) && $canonical eq $script;
    }
    return 0;
}
sub record {
    my ($pid, $role, $script) = @_;
    my $owned = owned_path($role, $script) or die "identity role/path rejected\n";
    my $state = snapshot($pid);
    $state->{availability} eq 'PRESENT' && defined($state->{start}) && defined($state->{group}) &&
        defined($state->{command}) && length($state->{command}) or die "identity process incomplete\n";
    command_has_script($state->{command}, $owned) or die "identity command rejected\n";
    my ($file, $name) = tempfile("$role-$pid-XXXXXX", DIR => root() . '/identities');
    print {$file} encode_json({pid => 0 + $pid, role => $role, script => $owned, %$state});
    close($file) or die "identity record close failed\n";
    rename($name, "$name.json") or die "identity record publish failed\n";
}
sub classify_snapshot {
    my ($record, $current) = @_;
    my $script = owned_path($record->{role}, $record->{script}) or return 'OTHER';
    defined($record->{command}) && $record->{command} =~ /\A(?:[a-fA-F0-9]{2})+\z/ &&
        command_has_script($record->{command}, $script) or return 'OTHER';
    return 'ABSENT' if ($current->{availability} // '') eq 'ABSENT';
    return 'UNKNOWN' if ($current->{availability} // '') ne 'PRESENT' ||
        !defined($current->{start}) || !defined($current->{group}) ||
        !defined($record->{start}) || !defined($record->{group});
    return 'OTHER' if $current->{start} ne $record->{start} || $current->{group} ne $record->{group};
    # A direct child's matching start identity still identifies its unreaped zombie.
    return 'OWNED' if ($current->{state} // '') eq 'Z';
    return 'UNKNOWN' unless defined($current->{command}) && length($current->{command});
    return $current->{command} eq $record->{command} ? 'OWNED' : 'OTHER';
}
sub snapshot_matches {
    return classify_snapshot(@_) eq 'OWNED';
}
sub matching {
    my ($record) = @_;
    my $current = snapshot($record->{pid});
    return snapshot_matches($record, $current);
}
sub signal_owned {
    my ($record, $signal, $group) = @_;
    return 0 unless matching($record);
    my $current = snapshot($record->{pid});
    return 0 unless snapshot_matches($record, $current);
    return 0 if ($current->{state} // '') eq 'Z';
    return 0 if $group && ($record->{role} ne 'command' ||
        !defined($record->{group}) || $record->{group} != $record->{pid});
    $signal =~ /\A(?:TERM|KILL)\z/ or die "identity signal rejected\n";
    open(my $audit, '>>', root() . '/signals.jsonl') or die "identity audit failed\n";
    print {$audit} encode_json({%$record, signal => $signal, group_signal => $group ? 1 : 0}), "\n";
    close($audit) or die "identity audit close failed\n";
    return kill($signal, $group ? -$record->{pid} : $record->{pid});
}
INIT {
    record($$, $ENV{CHECK_CONTEXT_ROLE}, $0) if length($ENV{CHECK_CONTEXT_ROLE} // '');
}
1;
'''
IDENTITY_CONTROL = r'''use strict; use warnings;
use JSON::PP;
use CheckContextIdentity ();
my ($action, @arguments) = @ARGV;
if ($action eq 'record') {
    CheckContextIdentity::record(@arguments);
} elsif ($action eq 'alive') {
    my @alive;
    for my $file (glob(CheckContextIdentity::root() . '/identities/*.json')) {
        my $record = decode_json(CheckContextIdentity::read_bytes($file));
        my ($current, $classification);
        for (1..2) {
            $current = CheckContextIdentity::snapshot($record->{pid});
            $classification = CheckContextIdentity::classify_snapshot($record, $current);
            last if $classification ne 'OWNED';
        }
        if ($classification eq 'UNKNOWN') {
            push(@alive, {%$record, classification => 'UNKNOWN', observed_state => $current->{state}});
            next;
        }
        next unless $classification eq 'OWNED';
        my $state = $current->{state};
        # Orphan descendants may await PID 1; direct owned children must have been reaped.
        next if $record->{role} eq 'grandchild' && ($state // '') eq 'Z';
        push(@alive, {%$record, classification => 'OWNED', observed_state => $state});
    }
    print encode_json(\@alive), "\n";
} elsif ($action eq 'match' || $action eq 'signal') {
    my ($path, $signal, $group) = @arguments;
    my $record = decode_json(CheckContextIdentity::read_bytes($path));
    my $matched = $action eq 'match' ? CheckContextIdentity::matching($record) :
        CheckContextIdentity::signal_owned($record, $signal, $group // 0);
    print $matched ? "1\n" : "0\n";
} else { die "identity action rejected\n" }
'''


@pytest.fixture(scope="module")
def bash():
    executable = "C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else shutil.which("bash")
    if not executable or not Path(executable).is_file():
        pytest.skip("Bash unavailable for actual BusyBox check helpers")
    probe = subprocess.run([executable, "--noprofile", "--norc", "-c", "command -v perl"],
                           capture_output=True, text=True, timeout=5)
    assert not probe.stderr, probe.stderr
    if probe.returncode:
        pytest.skip("Perl unavailable for actual BusyBox check fixture")
    return executable


@pytest.fixture
def harness(tmp_path, bash):
    text = (HELPERS / "build.sh").read_text(encoding="utf-8")
    # Source only definitions, never top-level mode/architecture/package operations.
    functions = text[text.index("prepare_signing_key() {\n"):text.index("\nnative_arch=$(apk --print-arch)")]
    (tmp_path / "functions.sh").write_text(functions + "\n", encoding="utf-8", newline="\n")
    (tmp_path / "identities").mkdir()
    (tmp_path / "CheckContextIdentity.pm").write_text(IDENTITY_MODULE, encoding="utf-8", newline="\n")
    (tmp_path / "identity-control.pl").write_text(IDENTITY_CONTROL, encoding="utf-8", newline="\n")
    assert len(PREPARED_DATE) == 1133
    assert hashlib.sha256(PREPARED_DATE).hexdigest() == PREPARED_HASH
    env = {**os.environ}
    for name in ("BASH_ENV", "ENV"):
        env.pop(name, None)

    def command(script, extra_env=None):
        return ([bash, "--noprofile", "--norc", "-c", SHELL_PREFIX + script],
                {**env, **(extra_env or {})})

    def run(script, extra_env=None, timeout=15):
        args, process_env = command(script, extra_env)
        return subprocess.run(args, cwd=tmp_path, env=process_env, capture_output=True, text=True, timeout=timeout)

    return tmp_path, command, run


def identity_action(run, action, record=None, *, signal="TERM", group=False):
    result = run('CHECK_CONTEXT_ROLE= perl -I "$PWD" "$PWD/identity-control.pl" '
                 '"$CHECK_IDENTITY_ACTION" "$CHECK_IDENTITY_RECORD" "$CHECK_IDENTITY_SIGNAL" '
                 '"$CHECK_IDENTITY_GROUP"',
                 {"CHECK_IDENTITY_ACTION": action, "CHECK_IDENTITY_RECORD": record.as_posix() if record else "",
                  "CHECK_IDENTITY_SIGNAL": signal, "CHECK_IDENTITY_GROUP": "1" if group else "0"})
    assert result.returncode == 0, (result.stdout, result.stderr)
    return json.loads(result.stdout)


def cleanup_owned(directory, run, roles):
    for role, signal, group in roles:
        for record in sorted((directory / "identities").glob(f"{role}-*.json")):
            identity_action(run, "signal", record, signal=signal, group=group)


@pytest.mark.parametrize("mutation", ["wrong-role", "changed-command", "reused-start", "foreign-path"])
def test_process_identity_guard_never_signals_a_reused_or_different_role(harness, mutation):
    directory, command, run = harness
    (directory / "grandchild.pl").write_text('''use strict; use warnings;
open(my $ready, '>', $ARGV[0]) or die "identity peer ready failed\\n";
close($ready); while (1) { select(undef, undef, undef, 60) }
''', encoding="utf-8", newline="\n")
    args, env = command('export CHECK_CONTEXT_ROLE=grandchild\n'
                        'exec perl -I "$PWD" -MCheckContextIdentity "$PWD/grandchild.pl" "$PWD/peer-ready"')
    process = subprocess.Popen(args, cwd=directory, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_file(directory / "peer-ready", process)
        original = next((directory / "identities").glob("grandchild-*.json"))
        record = json.loads(original.read_text(encoding="utf-8"))
        assert identity_action(run, "match", original) == 1
        if mutation == "wrong-role":
            record["role"] = "supervisor"
        elif mutation == "changed-command":
            record["command"] += b"--different-invocation\0".hex()
        elif mutation == "reused-start":
            assert record["start"] is not None, "Process start identity is required on this /proc platform"
            record["start"] = str(int(record["start"]) + 1)
        else:
            record["script"] = (directory.parent / "grandchild.pl").as_posix()
        stale = directory / "stale-identity.json"
        stale.write_text(json.dumps(record), encoding="utf-8")
        assert identity_action(run, "match", stale) == 0
        assert identity_action(run, "signal", stale) == 0
        assert identity_action(run, "signal", stale, signal="KILL", group=True) == 0
        assert not (directory / "signals.jsonl").exists()
        assert process.poll() is None
        assert identity_action(run, "match", original) == 1
    finally:
        cleanup_owned(directory, run, [("grandchild", "TERM", False)])
        process.communicate(timeout=5)


def test_process_identity_guard_reports_an_unreaped_direct_child_zombie(harness):
    directory, command, run = harness
    (directory / "work").mkdir()
    (directory / "work/abuild-supervisor.pl").write_text('''use strict; use warnings;
exit 0 if @ARGV;
my $child = fork(); defined($child) or die "zombie peer fork failed\\n";
if (!$child) {
    exec $^X, '-I', $ENV{CHECK_CONTEXT_DIRECTORY}, '-MCheckContextIdentity', $0, 'child';
    exit 125;
}
$SIG{TERM} = sub { waitpid($child, 0); exit 143 };
open(my $ready, '>', "$ENV{CHECK_CONTEXT_DIRECTORY}/zombie-parent-ready") or die "zombie ready failed\\n";
close($ready) or die "zombie ready close failed\\n";
while (1) { select(undef, undef, undef, 60) }
''', encoding="utf-8", newline="\n")
    args, env = command('export CHECK_CONTEXT_ROLE=supervisor\n'
                        'exec perl -I "$PWD" -MCheckContextIdentity "$PWD/work/abuild-supervisor.pl"')
    process = subprocess.Popen(args, cwd=directory, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_file(directory / "zombie-parent-ready", process)
        deadline = time.monotonic() + 5
        while True:
            survivors = identity_action(run, "alive")
            zombies = [record for record in survivors if record["observed_state"] == "Z"]
            if zombies:
                break
            assert process.poll() is None, process.communicate()
            assert time.monotonic() < deadline, survivors
            time.sleep(0.02)
        assert len(zombies) == 1
        assert zombies[0]["role"] == "supervisor"
        assert zombies[0]["start"] is not None
    finally:
        if (directory / "zombie-parent-ready").is_file():
            cleanup_owned(directory, run, [("supervisor", "TERM", False)])
        process.communicate(timeout=5)
    assert identity_action(run, "alive") == []


@pytest.mark.parametrize("action,changed_field", [
    ("signal", "start"), ("signal", "group"), ("signal", "command"), ("signal", "unchanged"),
    ("alive", "start"), ("alive", "group"), ("alive", "command"),
])
def test_process_identity_guard_revalidates_the_last_snapshot_for_signals_and_survivors(harness, action, changed_field):
    directory, _, run = harness
    # Intercept kill at compile time, so even a regression cannot signal any real process.
    (directory / "grandchild.pl").write_text(r'''use strict; use warnings;
our $kill_calls;
BEGIN { *CORE::GLOBAL::kill = sub { ++$kill_calls; return 1 } }
use JSON::PP;
use CheckContextIdentity ();
$kill_calls = 0;
my $current = CheckContextIdentity::snapshot($$);
my $record = {pid => $$, role => 'grandchild', script => Cwd::abs_path($0), %$current};
my $replacement = {%$current};
my ($action, $field) = @ARGV;
if ($field eq 'command') { $replacement->{$field} .= unpack('H*', "--other-role\0") }
elsif ($field ne 'unchanged') {
    defined($replacement->{$field}) or die "identity field unavailable\n"; ++$replacement->{$field};
}
my @observations = ($current, $replacement);
my ($reads, $issued, $survivors) = (0, 0, 0);
{
    no warnings 'redefine';
    local *CheckContextIdentity::snapshot = sub { ++$reads; return shift @observations };
    if ($action eq 'signal') { $issued = CheckContextIdentity::signal_owned($record, 'TERM', 0) }
    else {
        my $output = '';
        open(my $capture, '>', \$output) or die "identity capture failed\n";
        {
            local *STDOUT = $capture;
            local @ARGV = ('alive');
            my $controller = CheckContextIdentity::root() . '/identity-control.pl';
            my $loaded = do $controller;
            defined($loaded) or die "identity controller failed: $@ $!\n";
        }
        close($capture);
        $survivors = scalar @{decode_json($output)};
    }
}
print encode_json({reads => $reads, issued => $issued, kill_calls => $kill_calls, survivors => $survivors}), "\n";
''', encoding="utf-8", newline="\n")
    result = run('export CHECK_CONTEXT_ROLE=grandchild\n'
                 'exec perl -I "$PWD" "$PWD/grandchild.pl" "$CHECK_IDENTITY_ACTION" "$CHECK_CHANGED_FIELD"',
                 {"CHECK_IDENTITY_ACTION": action, "CHECK_CHANGED_FIELD": changed_field})
    assert result.returncode == 0, (result.stdout, result.stderr)
    positive = changed_field == "unchanged"
    assert json.loads(result.stdout) == {"reads": 2, "issued": int(positive),
                                        "kill_calls": int(positive), "survivors": 0}
    assert (directory / "signals.jsonl").exists() == positive


@pytest.mark.parametrize("case,observation", [
    ("absent", "first"), ("different-start", "first"), ("different-command", "first"),
    ("owned", "latest"), ("direct-zombie", "latest"),
    *[(case, observation) for case in ("unreadable-command", "empty-command", "malformed-stat", "unreadable-stat")
      for observation in ("first", "latest")],
])
def test_process_identity_guard_fails_closed_for_incomplete_proc_observations(harness, case, observation):
    directory, _, run = harness
    (directory / "work").mkdir()
    (directory / "work/abuild-supervisor.pl").write_text(r'''use strict; use warnings;
our $kill_calls;
BEGIN { *CORE::GLOBAL::kill = sub { ++$kill_calls; return 1 } }
use JSON::PP;
use CheckContextIdentity ();
$kill_calls = 0;
my ($case, $observation) = @ARGV;
my $current = CheckContextIdentity::snapshot($$);
my $record = {pid => $$, role => 'supervisor', script => Cwd::abs_path($0), %$current};
my $replacement = {%$current};
my $record_rejected = 0;
if ($case eq 'absent') {
    my $missing = 1000000000;
    !-e "/proc/$missing" or die "absent test PID exists\n";
    $replacement = CheckContextIdentity::snapshot($missing);
    $record_rejected = !eval { CheckContextIdentity::record($missing, 'supervisor', $0); 1 };
} elsif ($case eq 'different-start') { ++$replacement->{start} }
elsif ($case eq 'different-command') { $replacement->{command} .= unpack('H*', "--other-role\0") }
elsif ($case eq 'direct-zombie') { $replacement->{state} = 'Z'; $replacement->{command} = '' }
elsif ($case ne 'owned') {
    my $reader = \&CheckContextIdentity::read_bytes;
    no warnings 'redefine';
    local *CheckContextIdentity::read_bytes = sub {
        my ($path) = @_;
        return undef if ($case eq 'unreadable-command' && $path eq "/proc/$$/cmdline") ||
            ($case eq 'unreadable-stat' && $path eq "/proc/$$/stat");
        return '' if $case eq 'empty-command' && $path eq "/proc/$$/cmdline";
        return 'malformed stat' if $case eq 'malformed-stat' && $path eq "/proc/$$/stat";
        return $reader->($path);
    };
    $replacement = CheckContextIdentity::snapshot($$);
    $record_rejected = !eval { CheckContextIdentity::record($$, 'supervisor', $0); 1 };
}
my $classification = CheckContextIdentity::classify_snapshot($record, $replacement);
my %result = (classification => $classification, availability => $replacement->{availability},
    record_rejected => $record_rejected ? 1 : 0);
$result{records} = scalar @{[glob(CheckContextIdentity::root() . '/identities/*.json')]};
for my $action ('signal', 'alive') {
    my @observations = $observation eq 'first' ? ($replacement, $current) : ($current, $replacement);
    my $reads = 0;
    no warnings 'redefine';
    local *CheckContextIdentity::snapshot = sub { ++$reads; return shift @observations };
    if ($action eq 'signal') { $result{issued} = CheckContextIdentity::signal_owned($record, 'TERM', 0) }
    else {
        my $output = '';
        open(my $capture, '>', \$output) or die "identity capture failed\n";
        {
            local *STDOUT = $capture;
            local @ARGV = ('alive');
            my $controller = CheckContextIdentity::root() . '/identity-control.pl';
            my $loaded = do $controller;
            defined($loaded) or die "identity controller failed: $@ $!\n";
        }
        close($capture);
        $result{survivors} = decode_json($output);
    }
    $result{"${action}_reads"} = $reads;
}
$result{kill_calls} = $kill_calls;
print encode_json(\%result), "\n";
''', encoding="utf-8", newline="\n")
    result = run('export CHECK_CONTEXT_ROLE=supervisor\n'
                 'exec perl -I "$PWD" "$PWD/work/abuild-supervisor.pl" "$CHECK_PROC_CASE" "$CHECK_PROC_OBSERVATION"',
                 {"CHECK_PROC_CASE": case, "CHECK_PROC_OBSERVATION": observation})
    assert result.returncode == 0, (result.stdout, result.stderr)
    outcome = json.loads(result.stdout)
    unknown = case in ("unreadable-command", "empty-command", "malformed-stat", "unreadable-stat")
    expected = "UNKNOWN" if unknown else (
        "OWNED" if case in ("owned", "direct-zombie") else "ABSENT" if case == "absent" else "OTHER")
    assert outcome["classification"] == expected
    assert outcome["availability"] == (
        "ABSENT" if case == "absent" else "UNKNOWN" if case in ("malformed-stat", "unreadable-stat") else "PRESENT")
    assert outcome["signal_reads"] == outcome["alive_reads"] == (1 if observation == "first" else 2)
    assert outcome["records"] == 1
    assert outcome["record_rejected"] == int(unknown or case == "absent")
    assert outcome["issued"] == outcome["kill_calls"] == int(case == "owned")
    assert (directory / "signals.jsonl").exists() == (case == "owned")
    if expected in ("OWNED", "UNKNOWN"):
        assert len(outcome["survivors"]) == 1
        assert outcome["survivors"][0]["classification"] == expected
        if case == "direct-zombie":
            assert outcome["survivors"][0]["observed_state"] == "Z"
    else:
        assert outcome["survivors"] == []


def test_date_adapter_requires_exact_preimage_and_preserves_mode_and_numeric_dst_suffix(harness):
    directory, _, run = harness
    target = directory / "date-timezone"
    target.write_bytes(PREPARED_DATE)
    target.chmod(0o751)
    before_mode = stat.S_IMODE(target.stat().st_mode)
    result = run('adapt_date_test "$PWD/date-timezone"')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert stat.S_IMODE(target.stat().st_mode) == before_mode
    suffix = PREPARED_DATE[PREPARED_DATE.index(b"# '+0600'"):]
    assert target.read_bytes().endswith(suffix)
    assert target.read_bytes().count(suffix) == 1
    assert target.read_bytes() != PREPARED_DATE
    adapted = target.read_bytes()
    second = run('adapt_date_test "$PWD/date-timezone"')
    assert second.returncode != 0
    assert target.read_bytes() == adapted


@pytest.mark.parametrize("mutation", ["same-size", "truncated", "appended", "missing", "directory", "symlink"])
def test_date_adapter_refuses_unreviewed_or_linked_preimage_without_writing(harness, mutation):
    directory, _, run = harness
    target = directory / "date-timezone"
    original = directory / "original"
    original.write_bytes(PREPARED_DATE)
    if mutation == "directory":
        target.mkdir()
    elif mutation == "symlink":
        try:
            target.symlink_to(original)
        except OSError as error:
            pytest.skip(f"Native symlinks unavailable: {error}")
    elif mutation != "missing":
        content = {"same-size": PREPARED_DATE.replace(b"1999", b"1998", 1),
                   "truncated": PREPARED_DATE[:-1], "appended": PREPARED_DATE + b"\n"}[mutation]
        target.write_bytes(content)
    before = target.read_bytes() if target.is_file() else None
    result = run('adapt_date_test "$PWD/date-timezone"')
    assert result.returncode != 0, (result.stdout, result.stderr)
    assert original.read_bytes() == PREPARED_DATE
    if before is not None:
        assert target.read_bytes() == before
    assert not list(directory.glob("date-timezone.*"))


@pytest.mark.parametrize("behavior", ["expected", "accept-z", "wrong-status", "stdout", "stderr", "numeric"])
def test_adapted_date_script_enforces_z_rejection_and_numeric_success(harness, behavior):
    directory, _, run = harness
    (directory / "date-timezone").write_bytes(PREPARED_DATE)
    shims = directory / "shims"
    shims.mkdir()
    stub = """#!/bin/sh
test "$1 $2" = 'date -d' || exit 98
printf '%s\\n' "$3" >> "$CHECK_DATE_TRACE"
case "$3" in
  '1999-1-2 3:4:5Z')
    case "$CHECK_DATE_BEHAVIOR" in
      accept-z) printf 'Sat Jan  2 03:04:05 UTC 1999\\n'; exit 0 ;;
      stdout) printf 'unexpected output\\n' ;;
    esac
    if test "$CHECK_DATE_BEHAVIOR" = stderr; then
      printf 'wrong diagnostic\\n' >&2
    else
      printf "%s\\n" "date: invalid date '1999-1-2 3:4:5Z'" >&2
    fi
    test "$CHECK_DATE_BEHAVIOR" != wrong-status || exit 2
    exit 1 ;;
  '1999-1-2 3:4:5 +0000')
    test "$CHECK_DATE_BEHAVIOR" != numeric || exit 1
    printf 'Sat Jan  2 03:04:05 UTC 1999\\n' ;;
  '1999-1-2 3:4:5 +0600') printf 'Fri Jan  1 21:04:05 UTC 1999\\n' ;;
  '1999-1-2 3:4:5 -0600') printf 'Sat Jan  2 09:04:05 UTC 1999\\n' ;;
  '2021-03-28 00:59:59 +0000') printf 'Sun Mar 28 00:59:59 GMT 2021\\n' ;;
  '2021-03-28 01:00:01 +0000') printf 'Sun Mar 28 02:00:01 BST 2021\\n' ;;
  '2021-10-31 00:00:01 +0000') printf 'Sun Oct 31 01:00:01 BST 2021\\n' ;;
  '2021-10-31 01:00:01 +0000') printf 'Sun Oct 31 01:00:01 GMT 2021\\n' ;;
  *) exit 99 ;;
esac
"""
    (shims / "busybox").write_text(stub, encoding="utf-8", newline="\n")
    (shims / "busybox").chmod(0o755)
    result = run('adapt_date_test "$PWD/date-timezone"\n'
                 'export PATH="$PWD/shims:$PATH" CHECK_DATE_TRACE="$PWD/date-trace"\n'
                 '"$BASH" -e ./date-timezone', {"CHECK_DATE_BEHAVIOR": behavior})
    assert (result.returncode == 0) == (behavior == "expected"), (result.stdout, result.stderr)
    calls = (directory / "date-trace").read_text(encoding="utf-8").splitlines()
    assert calls[0] == "1999-1-2 3:4:5Z"
    if behavior == "expected":
        assert calls == ["1999-1-2 3:4:5Z", "1999-1-2 3:4:5 +0000", "1999-1-2 3:4:5 +0600",
                         "1999-1-2 3:4:5 -0600", "2021-03-28 00:59:59 +0000", "2021-03-28 01:00:01 +0000",
                         "2021-10-31 00:00:01 +0000", "2021-10-31 01:00:01 +0000"]
        assert not list(directory.glob("date-timezone.*"))


def wait_file(path, process, timeout=5):
    deadline = time.monotonic() + timeout
    while not path.is_file():
        assert process.poll() is None, process.communicate()
        assert time.monotonic() < deadline, f"Fixture did not create {path.name}"
        time.sleep(0.02)


@contextmanager
def proxy(harness):
    directory, command, run = harness
    args, env = command('write_check_proxy "$PWD/proxy.pl"\n'
                        'export CHECK_CONTEXT_ROLE=proxy\n'
                        'exec perl -I "$PWD" -MCheckContextIdentity '
                        '"$PWD/proxy.pl" "$PWD/ready" "$PWD/finish" "$PWD/count"')
    process = subprocess.Popen(args, cwd=directory, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_file(directory / "ready", process)
        port = int((directory / "ready").read_text(encoding="ascii"))
        assert 0 < port <= 65535
        yield process, port
    finally:
        if process.poll() is None:
            cleanup_owned(directory, run, [("proxy", "TERM", False)])
        process.communicate(timeout=5)


def exchange(port, request=REQUEST):
    response = bytearray()
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        try:
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            while block := client.recv(4096):
                response.extend(block)
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            pass
    return bytes(response)


def assert_rejected(process, directory):
    stdout, stderr = process.communicate(timeout=5)
    assert process.returncode != 0
    assert stdout == ""
    assert stderr == "BusyBox check fixture rejected request\n"
    assert not (directory / "count").exists()


def test_actual_proxy_requires_four_requests_and_returns_fixed_28_byte_body(harness):
    directory, _, _ = harness
    with proxy(harness) as (process, port):
        bodies = []
        for _ in range(4):
            response = exchange(port)
            headers, body = response.split(b"\r\n\r\n", 1)
            assert headers.split(b"\r\n")[0] == b"HTTP/1.1 200 OK"
            assert b"Content-Length: 28" in headers.split(b"\r\n")
            assert b"Connection: close" in headers.split(b"\r\n")
            assert len(body) == 28
            bodies.append(body)
        assert len(set(bodies)) == 1
        assert process.poll() is None
        assert not (directory / "count").exists()
        (directory / "finish").touch()
        assert process.communicate(timeout=5) == ("", "")
        assert process.returncode == 0
        assert (directory / "count").read_bytes() == b"4\n"


@pytest.mark.parametrize("wire_request", [
    REQUEST.replace(b"GET ", b"POST ", 1),
    REQUEST.replace(b"http://www.google.com/", b"http://www.google.com/private"),
    REQUEST.replace(b"http://www.google.com/", b"http://other.invalid/"),
    REQUEST.replace(b"Host: www.google.com", b"Host: secret.invalid"),
    REQUEST.replace(b"Host: www.google.com\r\n", b""),
    REQUEST.replace(b"Host: www.google.com\r\n", b"Host: www.google.com\r\nHost: www.google.com\r\n"),
    REQUEST.replace(b"HTTP/1.1", b"HTTP/1.0"),
    REQUEST.replace(b"\r\n\r\n", b"\r\nMalformed secret\r\n\r\n"),
    REQUEST.replace(b"\r\n\r\n", b"\r\nTransfer-Encoding: chunked\r\n\r\n"),
    REQUEST.replace(b"\r\n\r\n", b"\r\nContent-Length: 1\r\n\r\n"),
    REQUEST[:-1],
    REQUEST[:-2] + b"X-Fill: " + b"s" * 8192 + b"\r\n\r\n",
], ids=["method", "path", "uri-host", "host", "missing-host", "duplicate-host", "version", "malformed",
        "transfer-encoding", "body", "truncated", "oversized"])
def test_actual_proxy_refuses_outside_request_contract_with_generic_diagnostic(harness, wire_request):
    directory, _, _ = harness
    with proxy(harness) as (process, port):
        assert exchange(port, wire_request) == b""
        assert_rejected(process, directory)


@pytest.mark.parametrize("requests", [0, 3, 5])
def test_actual_proxy_rejects_short_or_fifth_request(harness, requests):
    directory, _, _ = harness
    with proxy(harness) as (process, port):
        for index in range(requests):
            response = exchange(port)
            assert bool(response) == (index < 4)
        if requests < 4:
            (directory / "finish").touch()
        assert_rejected(process, directory)


def test_actual_proxy_caps_complete_headers_at_8192_bytes(harness):
    directory, _, _ = harness
    prefix = REQUEST[:-2] + b"X-Fill: "
    boundary = prefix + b"a" * (8192 - len(prefix) - 4) + b"\r\n\r\n"
    assert len(boundary) == 8192
    with proxy(harness) as (process, port):
        assert exchange(port, boundary).startswith(b"HTTP/1.1 200 OK\r\n")
        assert exchange(port, boundary.replace(b"a\r\n\r\n", b"aa\r\n\r\n")) == b""
        assert_rejected(process, directory)


def test_actual_proxy_request_deadline_is_absolute_under_continuing_input(harness):
    directory, _, _ = harness
    with proxy(harness) as (process, port):
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
            while process.poll() is None and time.monotonic() - started < 13:
                try:
                    client.sendall(b"G")
                except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
                    break
                time.sleep(0.15)
        assert_rejected(process, directory)
        assert 8 <= time.monotonic() - started < 13


PHASE_MOCK = r'''import json
import os
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

directory = Path(os.environ["CHECK_CONTEXT_DIRECTORY"])
tool, *arguments = sys.argv[1:]
phases = arguments if tool == "abuild-sign" else arguments[2:]
group = "sign" if tool == "abuild-sign" else (
    "source" if phases[0] == "set_source_date" else
    "build" if phases[0] == "mkusers" else "check" if phases[0] == "check" else "package")
record = {"tool": tool, "args": arguments, "cwd": Path.cwd().as_posix(),
          "env": {name: os.environ.get(name) for name in
                  ("LC_ALL", "LANG", "SOURCE_DATE_EPOCH", "http_proxy", "SKIP_INTERNET_TESTS",
                   "no_proxy", "NO_PROXY", "APK")}}
with (directory / "calls.jsonl").open("a", encoding="utf-8") as output:
    output.write(json.dumps(record) + "\n")
for phase in phases:
    label = group + ":" + phase
    with (directory / "phases.txt").open("a", encoding="utf-8") as output:
        output.write(label + "\n")
    if os.environ.get("CHECK_CONTEXT_FAIL") == label:
        sys.exit(47)
    if phase == "check":
        (directory / "check-started").touch()
        if os.environ.get("CHECK_CONTEXT_TERM"):
            while True:
                time.sleep(60)
        address = urlsplit(os.environ["http_proxy"])
        assert address.scheme == "http" and address.hostname == "127.0.0.1"
        requests = int(os.environ.get("CHECK_CONTEXT_REQUESTS", "4"))
        for _ in range(requests):
            with socket.create_connection((address.hostname, address.port), timeout=3) as client:
                client.sendall(b"GET http://www.google.com/ HTTP/1.1\r\nHost: www.google.com\r\n\r\n")
                response = b""
                while block := client.recv(4096):
                    response += block
                assert response.endswith(b"hermetic HTTP fixture index\n")
'''


@pytest.fixture
def phases(harness):
    directory, command, run = harness
    source = directory / "recipe/src/busybox-1.37.0/testsuite/date/date-timezone"
    source.parent.mkdir(parents=True)
    source.write_bytes(PREPARED_DATE)
    (directory / "work").mkdir()
    shims = directory / "shims"
    shims.mkdir()
    (directory / "phase_mock.py").write_text(PHASE_MOCK, encoding="utf-8", newline="\n")
    (directory / "grandchild.pl").write_text('''use strict; use warnings;
open(my $pid, '>', $ARGV[0]) or die "grandchild PID failed\\n";
print {$pid} "$$\\n"; close($pid) or die "grandchild PID close failed\\n";
while (1) { select(undef, undef, undef, 60) }
''', encoding="utf-8", newline="\n")
    for tool in ("abuild", "abuild-sign"):
        shim = shims / tool
        shim.write_text('''#!/bin/sh
CHECK_CONTEXT_ROLE= "$CHECK_CONTEXT_REAL_PERL" -I "$CHECK_CONTEXT_DIRECTORY" \
  "$CHECK_CONTEXT_DIRECTORY/identity-control.pl" record "$$" command "$0" || exit 93
if test "${CHECK_CONTEXT_GRANDCHILD-}" = 1 && test "$*" = '-F -d check'; then
  CHECK_CONTEXT_ROLE=grandchild "$CHECK_CONTEXT_REAL_PERL" -I "$CHECK_CONTEXT_DIRECTORY" \
    -MCheckContextIdentity "$CHECK_CONTEXT_DIRECTORY/grandchild.pl" \
    "$CHECK_CONTEXT_DIRECTORY/grandchild-pid" &
  attempt=0
  while test ! -f "$CHECK_CONTEXT_DIRECTORY/grandchild-pid"; do
    attempt=$((attempt + 1)); test "$attempt" -lt 100 || exit 91
    sleep 0.02
  done
fi
if "$CHECK_CONTEXT_PYTHON" "$CHECK_CONTEXT_MOCK" '''
                        + tool + ' "$@"; then status=0; else status=$?; fi\nexit "$status"\n',
                        encoding="utf-8", newline="\n")
        shim.chmod(0o755)
    perl = shims / "perl"
    perl.write_text('''#!/bin/sh
case "$1" in
  */check-fixture/proxy.pl) role=proxy ;;
  */abuild-supervisor.pl) role=supervisor ;;
  *) exec "$CHECK_CONTEXT_REAL_PERL" "$@" ;;
esac
export CHECK_CONTEXT_ROLE=$role
exec "$CHECK_CONTEXT_REAL_PERL" -I "$CHECK_CONTEXT_DIRECTORY" -MCheckContextIdentity "$@"
''', encoding="utf-8", newline="\n")
    perl.chmod(0o755)
    setup = '''export CHECK_CONTEXT_REAL_PERL=$(command -v perl)
export CHECK_CONTEXT_DIRECTORY="$PWD" CHECK_CONTEXT_MOCK="$PWD/phase_mock.py"
export PATH="$PWD/shims:$PATH"
export SKIP_INTERNET_TESTS=1 no_proxy='*' NO_PROXY='*' http_proxy='http://untrusted.invalid:9'
work=$PWD/work
'''

    def execute(extra_env=None, termination=False):
        script = SHELL_PREFIX + setup + '''CHECK_CONTEXT_ROLE= "$CHECK_CONTEXT_REAL_PERL" \
  -I "$CHECK_CONTEXT_DIRECTORY" "$CHECK_CONTEXT_DIRECTORY/identity-control.pl" \
  record "$$" watched "$0"
printf 'apk --keys-dir %s\\n' "${CHECK_CONTEXT_INDEX_KEYS-$PWD/work/public-keys}" \
  > "$CHECK_CONTEXT_DIRECTORY/expected-index-apk"
run_abuild_phases "$PWD/recipe" "${CHECK_CONTEXT_INDEX_KEYS-$PWD/work/public-keys}"
test "$PWD" = "$CHECK_CONTEXT_DIRECTORY"
: > "$CHECK_CONTEXT_DIRECTORY/export-reached"
trap -p > "$CHECK_CONTEXT_DIRECTORY/parent-traps"
printf '%s\\n' "${APK-unset}" > "$CHECK_CONTEXT_DIRECTORY/parent-apk"
'''
        script += '''printf '%s|%s|%s|%s|%s|%s|%s\\n' "$LC_ALL" "$LANG" "$SOURCE_DATE_EPOCH" \
  "$SKIP_INTERNET_TESTS" "$no_proxy" "$NO_PROXY" "$http_proxy" > "$CHECK_CONTEXT_DIRECTORY/parent-context"
'''
        env = {"CHECK_CONTEXT_PYTHON": Path(sys.executable).as_posix(), **(extra_env or {})}
        watched_script = directory / "watched-shell.sh"
        watched_script.write_text(script, encoding="utf-8", newline="\n")
        base_args, process_env = command("", env)
        args = [*base_args[:3], watched_script.as_posix()]
        process = subprocess.Popen(args, cwd=directory, env=process_env, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)

        def emergency_cleanup():
            cleanup_owned(directory, run, [("supervisor", "TERM", False), ("command", "KILL", True),
                                            ("grandchild", "KILL", False), ("proxy", "KILL", False),
                                            ("watched", "TERM", False), ("watched", "KILL", False)])

        try:
            if termination:
                wait_file(directory / "check-started", process, timeout=10)
                # Signal the foreground shell that actually called the helper, with no background function wrapper.
                records = list((directory / "identities").glob("watched-*.json"))
                assert len(records) == 1
                assert identity_action(run, "signal", records[0]) == 1
            stdout, stderr = process.communicate(timeout=10 if termination else 25)
            result = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
        finally:
            if process.poll() is None:
                emergency_cleanup()
                process.communicate(timeout=5)
        calls_file, trace_file = directory / "calls.jsonl", directory / "phases.txt"
        calls = ([json.loads(line) for line in calls_file.read_text(encoding="utf-8").splitlines()]
                 if calls_file.exists() else [])
        trace = trace_file.read_text(encoding="utf-8").splitlines() if trace_file.exists() else []
        # Inspect actual process command/start identities; historical/reused PIDs do not identify survivors.
        survivors = identity_action(run, "alive")
        if survivors:
            emergency_cleanup()
        assert survivors == [], survivors
        if (directory / "work/check-fixture/ready").exists():
            port = int((directory / "work/check-fixture/ready").read_text(encoding="ascii"))
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1)
        return result, calls, trace

    return directory, source, execute


def test_actual_phase_runner_orders_preparation_check_and_packaging_with_scoped_context(phases):
    directory, source, execute = phases
    result, calls, _ = execute()
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert [call["args"] for call in calls] == [PHASE_GROUPS[0], *[["-F", "-d", *group] for group in PHASE_GROUPS[1:]]]
    assert [call["tool"] for call in calls] == ["abuild-sign", *["abuild"] * 6]
    assert all(Path(call["cwd"]).resolve() == (directory / "recipe").resolve() for call in calls)
    assert source.read_bytes().endswith(PREPARED_DATE[PREPARED_DATE.index(b"# '+0600'"):])
    assert source.read_bytes() != PREPARED_DATE
    for index, call in enumerate(calls):
        context = call["env"]
        assert context["SOURCE_DATE_EPOCH"] == "1797524148"
        assert context["LC_ALL"] == ("C.UTF-8" if index == 3 else "C")
        assert context["LANG"] == ("C.UTF-8" if index == 3 else "C")
        if index == 5:
            assert context["APK"] == (directory / "expected-index-apk").read_text(encoding="utf-8").rstrip("\n")
        else:
            assert context["APK"] is None
        if index != 3:
            assert [context[name] for name in ("SKIP_INTERNET_TESTS", "no_proxy", "NO_PROXY")] == ["1", "*", "*"]
            assert context["http_proxy"] == "http://untrusted.invalid:9"
    check = calls[3]["env"]
    assert check["http_proxy"].startswith("http://127.0.0.1:")
    assert all(check[name] is None for name in ("SKIP_INTERNET_TESTS", "no_proxy", "NO_PROXY"))
    assert (directory / "parent-context").read_text(encoding="utf-8") == (
        "C|C|1797524148|1|*|*|http://untrusted.invalid:9\n")
    assert (directory / "work/check-fixture/count").read_bytes() == b"4\n"
    assert (directory / "export-reached").is_file()
    assert (directory / "parent-traps").read_bytes() == b""
    assert (directory / "parent-apk").read_text(encoding="utf-8") == "unset\n"


def test_actual_index_trust_context_does_not_replace_parent_or_other_phase_apk(phases):
    directory, _, execute = phases
    result, calls, _ = execute({"APK": "parent-apk-sentinel"})
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert len(calls) == 7
    assert calls[5]["args"] == ["-F", "-d", "index"]
    assert calls[5]["env"]["APK"] == (directory / "expected-index-apk").read_text(encoding="utf-8").rstrip("\n")
    assert all(call["env"]["APK"] == "parent-apk-sentinel" for call in calls[:5] + calls[6:])
    assert (directory / "parent-apk").read_text(encoding="utf-8") == "parent-apk-sentinel\n"


@pytest.mark.parametrize("keydir", ["", "relative/keys", "/", "/out/keys/", "/out//keys", "/out/./keys",
                                     "/out/../keys", "/out/keys/..", "/out/key dir", "/out/key\tdir",
                                     "/out/key\ndir", "/out/*", "/out/key?", "/out/[keys]", "/out/$key"])
def test_actual_index_key_directory_rejects_split_glob_relative_and_traversal_paths(phases, keydir):
    directory, _, execute = phases
    result, calls, trace = execute({"CHECK_CONTEXT_INDEX_KEYS": keydir})
    assert result.returncode == 2, (result.stdout, result.stderr)
    assert calls == []
    assert trace == []
    assert not (directory / "export-reached").exists()


@pytest.mark.parametrize("failure", ["sign:--installed", *["source:" + phase for phase in PHASE_GROUPS[1]],
                                     "build:mkusers", "build:build", "check:check"])
def test_actual_phase_runner_stops_before_packaging_and_reaps_fixture_after_any_earlier_failure(phases, failure):
    directory, _, execute = phases
    result, calls, trace = execute({"CHECK_CONTEXT_FAIL": failure})
    assert result.returncode == 47, (result.stdout, result.stderr)
    assert trace[-1] == failure
    assert not any("rootpkg" in call["args"] for call in calls)
    assert not (directory / "work/check-fixture/count").exists()
    assert not (directory / "export-reached").exists()


@pytest.mark.parametrize("failure", ["package:rootpkg", "package:index", "package:clean"])
def test_actual_phase_runner_stops_final_phases_before_export_after_packaging_failure(phases, failure):
    directory, _, execute = phases
    result, calls, trace = execute({"CHECK_CONTEXT_FAIL": failure})
    assert result.returncode == 47, (result.stdout, result.stderr)
    assert len(calls) == {"package:rootpkg": 5, "package:index": 6, "package:clean": 7}[failure]
    assert trace[-1] == failure
    assert (directory / "work/check-fixture/count").read_bytes() == b"4\n"
    assert not (directory / "export-reached").exists()


def test_actual_phase_runner_rejects_failed_date_adaptation_before_build(phases):
    _, source, execute = phases
    source.write_bytes(PREPARED_DATE.replace(b"1999", b"1998", 1))
    result, calls, _ = execute()
    assert result.returncode != 0
    assert len(calls) == 2


@pytest.mark.parametrize("requests", [0, 3, 5])
def test_actual_phase_runner_requires_four_observed_requests_before_packaging(phases, requests):
    directory, _, execute = phases
    result, calls, _ = execute({"CHECK_CONTEXT_REQUESTS": str(requests)})
    assert result.returncode != 0, (result.stdout, result.stderr)
    assert not any("rootpkg" in call["args"] for call in calls)
    assert not (directory / "work/check-fixture/count").exists()


def test_actual_phase_runner_reaps_owned_fixture_on_term_without_packaging(phases):
    directory, _, execute = phases
    result, calls, _ = execute({"CHECK_CONTEXT_TERM": "1", "CHECK_CONTEXT_GRANDCHILD": "1"}, termination=True)
    assert result.returncode == 143, (result.stdout, result.stderr)
    assert not any("rootpkg" in call["args"] for call in calls)
    assert (directory / "grandchild-pid").is_file()
    assert not (directory / "export-reached").exists()


@pytest.mark.parametrize("failure", ["", "check:check"])
def test_actual_phase_supervisor_removes_hanging_grandchildren_on_success_and_failure(phases, failure):
    directory, _, execute = phases
    result, calls, _ = execute({"CHECK_CONTEXT_GRANDCHILD": "1", "CHECK_CONTEXT_FAIL": failure})
    assert result.returncode == (47 if failure else 0), (result.stdout, result.stderr)
    assert (directory / "grandchild-pid").is_file()
    assert any("rootpkg" in call["args"] for call in calls) == (not failure)
    assert (directory / "export-reached").exists() == (not failure)


@pytest.mark.parametrize("service", ["postgres", "clickhouse", "frontend"])
@pytest.mark.parametrize("mutation", ["baseline", "absent-timeout", "changed-budget", "extra-phase-timer"])
def test_actual_stage_gate_requires_the_single_outer_900_second_budget(tmp_path, service, mutation):
    spec = importlib.util.spec_from_file_location("check_context_image_pins", ROOT / "scripts/verify-image-pins.py")
    pins = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pins)
    images = json.loads((ROOT / "requirements/images.json").read_text(encoding="utf-8"))
    compiler = images["golang"]["reference"]
    relative = "frontend/Dockerfile" if service == "frontend" else images[service]["dockerfile"]
    directory = "maintenance/busybox" if service == "frontend" else "requirements/service-builds/busybox"
    original = ROOT / relative
    if mutation == "baseline":
        pins._check_busybox_stage(original, directory, compiler)
        return
    command = "timeout 900 sh /busybox-helper/build.sh build /out"
    replacement = {
        "absent-timeout": "sh /busybox-helper/build.sh build /out",
        "changed-budget": "timeout 901 sh /busybox-helper/build.sh build /out",
        "extra-phase-timer": "timeout 30 abuild -F -d check && " + command,
    }[mutation]
    recipe = original.read_text(encoding="utf-8")
    assert recipe.count(command) == 1
    changed = tmp_path / "Dockerfile"
    changed.write_text(recipe.replace(command, replacement), encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="BusyBox helper stage must retain its exact context"):
        pins._check_busybox_stage(changed, directory, compiler)
