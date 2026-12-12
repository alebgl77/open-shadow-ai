"""Publish only aggregate observations from the disposable 100k baseline."""

import hashlib
import json
import math
import re
import sys
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shadai.qualification.schemas import canonical_bytes, load_profile, read_json  # noqa: E402


def summarize(report, revision):
    profile = load_profile(ROOT / "deploy/qualification/profiles/lab-100k.json")
    profile_hash = hashlib.sha256(canonical_bytes(profile)).hexdigest()
    evidence = report["evidence"]
    scenario, = report["scenarios"]
    if not (
        type(report["schema"]) is int and report["schema"] == 1
        and report["scope"] == "disposable_lab" and evidence["laboratory_only"] is True
        and "failure" not in evidence and report["profile_sha256"] == profile_hash
        and type(report["exit_code"]) is int and report["exit_code"] == 0 and report["missing_evidence"] == []
        and scenario["scenario"] == "baseline" and scenario["required"] is True
        and scenario["executed"] is True and scenario["status"] == "passed"
        and re.fullmatch("[0-9a-f]{40}", revision) and evidence["source"]["revision"] == revision
    ):
        raise ValueError("Expected a complete disposable baseline from this checkout")
    load = scenario["measurements"]["load"]
    verification = scenario["measurements"]["verification"]
    ids = load["accepted_scoped_ids"]
    counts = {key: load[key] for key in ("attempted", "accepted")}
    counts.update({key: verification[key] for key in (
        "expected_logical_events", "persisted", "receipts", "correlation_receipts", "unique_physical_ids",
    )})
    if (
        profile["load"]["total_events"] != 100_000
        or any(type(value) is not int or value != 100_000 for value in counts.values())
        or type(load["schema"]) is not int or load["schema"] != 1 or load["case"] != "baseline"
        or load["cancelled"] is not False or type(ids) is not list or len(ids) != 100_000
        or len({UUID(value) for value in ids}) != 100_000
        or any(verification[key] != [] for key in ("missing", "missing_receipts", "missing_correlations"))
    ):
        raise ValueError("Expected 100,000 distinct events at every stage")
    rows = verification["physical_rows"]
    if type(rows) is not int or rows < counts["persisted"]:
        raise ValueError("Physical row count is incomplete")
    if verification["end_to_end_latency_provenance"] != "lab shared-host clock event scheduled emission to PG receipt":
        raise ValueError("Unexpected latency measurement")
    timing = {
        "sender_elapsed_seconds": load["elapsed_seconds"],
        "http_p95_seconds": load["http_latency_p95_seconds"],
        "scheduled_to_pg_receipt_p95_seconds": verification["end_to_end_latency_p95_seconds"],
    }
    if any(type(value) not in (int, float) or not math.isfinite(value) or value < 0 for value in timing.values()):
        raise ValueError("Invalid benchmark timing")
    return {
        "scope": "disposable_lab", "synthetic": True, "revision": revision, "profile_sha256": profile_hash,
        "offered_events_per_second": profile["load"]["events_per_second"],
        "physical_rows": rows, **counts, **timing,
    }


if __name__ == "__main__":
    data = read_json(sys.argv[1], maximum=8 * 1024 * 1024)
    print(json.dumps(summarize(data, sys.argv[2]), sort_keys=True))
