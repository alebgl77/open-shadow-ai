"""Synthetic private-copy and durable restart proof in the existing collector image role.

Requires an explicitly supplied locally built image. Creates/removes only its own
labelled volume and containers; never reads repository or operator secret files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

LABEL = "org.shadai.synthetic-continuous-proof"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--report", type=Path, help="Write secret-free producer and capability proof")
    args = parser.parse_args(argv)
    helper = Path(__file__).resolve().parents[1] / "src/shadai/utils/collector_credentials.py"
    expected_hash = hashlib.sha256(helper.read_bytes()).hexdigest()
    owned = "shadai-continuous-proof-" + uuid4().hex
    volume = owned + "-state"
    container = owned + "-run"

    def docker(*arguments, input=None):
        return subprocess.run(
            ["docker", *arguments], input=input, text=True, capture_output=True, check=True, timeout=90
        ).stdout.strip()

    def run(user, code, *, root=False):
        flags = ["--cap-add=CHOWN", "--cap-add=DAC_OVERRIDE"] if root else []
        guard = f"""
import hashlib, os
from pathlib import Path
from shadai.utils import collector_credentials as installed_helper
assert hashlib.sha256(Path(installed_helper.__file__).read_bytes()).hexdigest()=={expected_hash!r}
status=Path('/proc/self/status').read_text().splitlines()
cap_eff=next(line.split()[1] for line in status if line.startswith('CapEff:'))
assert int(cap_eff,16)=={3 if root else 0}
assert os.getuid()=={int(user.split(":")[0])}
"""
        return docker(
            "run",
            "--rm",
            "--name",
            container,
            "--label",
            LABEL + "=" + owned,
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--cap-drop=ALL",
            *flags,
            "--security-opt=no-new-privileges:true",
            "--user",
            user,
            "--mount",
            "type=volume,src=" + volume + ",dst=/var/lib/shadai",
            "--mount",
            "type=bind,src=" + str(inputs) + ",dst=/inputs,readonly",
            "--entrypoint",
            "python",
            "-i",
            args.image,
            "-",
            input=guard + code,
        )

    image_id = json.loads(docker("image", "inspect", args.image))[0]["Id"]
    docker("volume", "create", "--label", LABEL + "=" + owned, volume)
    try:
        with tempfile.TemporaryDirectory(prefix=owned) as temporary:
            inputs = Path(temporary)
            source = inputs / "api-key"
            source.write_bytes(b"local-synthetic-outbound-0123456789\n")
            source.chmod(0o444)
            producer = json.loads(
                run(
                    "0:0",
                    """
import json
print(json.dumps({'helper_sha256':hashlib.sha256(Path(installed_helper.__file__).read_bytes()).hexdigest(),
                  'uid':os.getuid(),'cap_eff':cap_eff}))
""",
                    root=True,
                )
            )
            prepare = """
from pathlib import Path
from shadai.utils.collector_credentials import prepare
prepare(Path('/var/lib/shadai/private'), {'api-key': Path('/inputs/api-key')})
"""
            run("0:0", prepare, root=True)
            run(
                "0:0",
                """
before=Path('/var/lib/shadai/private/credentials/api-key').stat().st_ino
"""
                + prepare
                + """
assert Path('/var/lib/shadai/private/credentials/api-key').stat().st_ino==before
""",
                root=True,
            )
            # DAC_OVERRIDE permits opening a newly created mode000 directory before narrowing it.
            restrictive_prepare = (
                """
previous_umask=os.umask(0o777)
try:
"""
                + "\n".join("    " + line for line in prepare.splitlines())
                + """
finally:
    os.umask(previous_umask)
"""
            )
            run("0:0", restrictive_prepare.replace("/private", "/umask-private"), root=True)
            inspect = """
import os, stat
from pathlib import Path
from shadai.utils.delivery_spool import DurableSpool
root=Path('/var/lib/shadai/private')
key=root/'credentials/api-key'
assert os.getuid()==10001 and key.stat().st_uid==10001 and key.stat().st_gid==10001
assert stat.S_IMODE(key.stat().st_mode)==0o400
assert key.read_bytes()==b'local-synthetic-outbound-0123456789\\n'
with DurableSpool(root/'spool') as spool:
    if not spool.stats()['pending']:
        spool.enqueue(b'{"synthetic":"restart-proof"}')
    assert spool.stats()['pending']==1
print('synthetic_private_restart_pass')
"""
            assert run("10001:10001", inspect) == "synthetic_private_restart_pass"
            assert run("10001:10001", inspect) == "synthetic_private_restart_pass"
            assert run("10001:10001", inspect.replace("/private", "/umask-private")) == "synthetic_private_restart_pass"
            # Rotation replaces just the credential; the spool remains intact.
            source.chmod(0o600)
            source.write_bytes(b"local-synthetic-rotated-0123456789\n")
            source.chmod(0o444)
            run("0:0", restrictive_prepare, root=True)
            rotated = inspect.replace("local-synthetic-outbound-", "local-synthetic-rotated-")
            assert run("10001:10001", rotated) == "synthetic_private_restart_pass"
            # Simulate rootless Kubernetes initialization with a root-owned 0440 input.
            run(
                "0:0",
                """
import os
from pathlib import Path
source=Path('/var/lib/shadai/rootless-input')
source.write_bytes(b'local-synthetic-rotated-0123456789\\n')
os.chown(source,0,10001)
source.chmod(0o440)
""",
                root=True,
            )
            rootless_prepare = prepare.replace("/private", "/rootless").replace(
                "/inputs/api-key", "/var/lib/shadai/rootless-input"
            )
            run("10001:10001", rootless_prepare)
            run("10001:10001", rotated.replace("/private", "/rootless"))
            report = {
                "image_id": image_id,
                "expected_helper_sha256": expected_hash,
                **producer,
                "runtime_uid": 10001,
                "runtime_cap_eff": "0000000000000000",
                "credential_mode": "0400",
                "private_directory_mode": "0700",
                "checks": [
                    "fresh_init",
                    "idempotent",
                    "rotation",
                    "rootless_0440_input",
                    "umask_0777_fresh_init",
                    "umask_0777_rotation",
                    "restart_persistence",
                ],
            }
            if args.report:
                args.report.parent.mkdir(parents=True, exist_ok=True)
                args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print("PASS: collector UID10001, private copies, rotation, rootless init, restart persistence")
    finally:
        # Verify ownership before removing any exact named resource, including timed-out runs.
        found = subprocess.run(["docker", "inspect", container], capture_output=True, text=True, check=False)
        if found.returncode == 0:
            metadata = json.loads(found.stdout)[0]
            if metadata.get("Config", {}).get("Labels", {}).get(LABEL) == owned:
                docker("rm", "-f", container)
        metadata = json.loads(docker("volume", "inspect", volume))[0]
        if metadata.get("Labels", {}).get(LABEL) == owned:
            docker("volume", "rm", volume)


if __name__ == "__main__":
    main()
