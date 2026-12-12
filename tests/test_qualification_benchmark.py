"""Synthetic matching, per-device scope and the bounded ingestion result."""

import hashlib
import importlib.util
import json
from pathlib import Path
from uuid import UUID

import pytest

from shadai.models.event import CanonicalEvent
from shadai.qualification import benchmark, benchmark_cases
from shadai.qualification.schemas import QualificationError, canonical_bytes, load_profile

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "catalog/builtin"
PROFILE = ROOT / "deploy/qualification/profiles/lab-100k.json"


def test_frozen_catalog_rejects_an_empty_attribution(tmp_path):
    (tmp_path / "empty.yaml").write_text("id: ''\ncanonical_name: Empty\ncategory: test\n")
    with pytest.raises(QualificationError):
        benchmark.frozen_matcher(tmp_path)


def test_replay_labels_are_explicit_and_independent(monkeypatch):
    assert benchmark_cases.TOTAL_CASES == 100_000
    monkeypatch.setattr(benchmark_cases, "REPETITIONS", 1)
    monkeypatch.setattr(benchmark_cases, "TOTAL_CASES", 40)
    events = list(benchmark_cases.cases())
    assert len({name for name, *_ in events}) == len({event.event_id for _, event, *_ in events}) == 40
    assert all(not event.catalog_match_id and not event.match_field for _, event, *_ in events)
    assert events == list(benchmark_cases.cases())
    report = benchmark.benchmark(CATALOG)
    assert report["synthetic"] is True
    assert report["coverage"]["total"] == 40
    assert report["coverage"]["unknown_truth"] == 4
    assert report["coverage"]["ambiguous"] >= 1
    assert report["families"]["unknown_ip"]["false_positive_rate"] is None
    assert report["families"]["collision_port"]["fp"] == 1
    assert report["families"]["collision_image"]["tn"] == 1
    assert report["families"]["private_inference"]["fn"] == 1
    observed, immediate = (report["policies"][key] for key in ("all_matches", "defer_port_only"))
    assert observed["tp"] + observed["fn"] == 16
    assert observed["tn"] + observed["fp"] == 20
    assert observed["false_positive_rate"] == observed["fp"] / 20
    assert observed["fp"] - immediate["fp"] == 2
    assert observed["tp"] - immediate["tp"] == 1
    assert "inventory-agent" not in json.dumps(report)
    cohort = report["cohort"]
    assert cohort["migration"]["paired_exits"] == 20 and cohort["migration"]["paired_entries"] == 5
    assert cohort["migration"]["net_reduction"] == 15
    assert cohort["unchanged"]["net_reduction"] == 0
    assert cohort["lost_visibility"]["paired"] == 80
    assert cohort["lost_visibility"]["net_reduction"] is None


def test_equal_sizes_cannot_hide_different_or_unclassified_devices():
    for after in ({"b": False}, {"a": None}):
        result = benchmark.compare_inventory({"a": True}, after)
        assert result["status"] == "incomplete_coverage"
        assert result["net_reduction"] is None


@pytest.mark.parametrize("suffix", ["", ":latest", ":0.9.0", "@sha256:" + "a" * 64])
def test_ollama_exact_repository_ids_are_preserved(suffix):
    matcher, _ = benchmark.frozen_matcher(CATALOG)
    event = CanonicalEvent(source_type="endpoint", container_image="ollama/ollama" + suffix)
    assert matcher.match_event(event).catalog_item_id == "ollama"


def test_public_load_report_rejects_missing_or_unrelated_evidence():
    spec = importlib.util.spec_from_file_location("summary", ROOT / "scripts/summarize-benchmark.py")
    summary = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(summary)
    profile = load_profile(PROFILE)
    assert profile["scenarios"] == ["baseline"]
    sha = "a" * 40
    ids = [str(UUID(int=i)) for i in range(100_000)]
    load = {
        "schema": 1, "case": "baseline",
        "accepted_scoped_ids": ids, "attempted": len(ids), "accepted": len(ids),
        "cancelled": False, "elapsed_seconds": 999.4, "http_latency_p95_seconds": 0.1,
    }
    verification = {
        "expected_logical_events": len(ids), "persisted": len(ids), "receipts": len(ids),
        "correlation_receipts": len(ids), "unique_physical_ids": len(ids),
        "physical_rows": len(ids) + 1, "end_to_end_latency_p95_seconds": 2.5,
        "end_to_end_latency_provenance": "lab shared-host clock event scheduled emission to PG receipt",
        "missing": [], "missing_receipts": [], "missing_correlations": [],
    }
    scenario = {
        "scenario": "baseline", "status": "passed", "executed": True, "required": True,
        "measurements": {"load": load, "verification": verification},
    }
    report = {
        "schema": 1,
        "evidence": {"laboratory_only": True, "source": {"revision": sha}},
        "profile_sha256": hashlib.sha256(canonical_bytes(profile)).hexdigest(),
        "scope": "disposable_lab", "scenarios": [scenario], "missing_evidence": [], "exit_code": 0,
    }
    public = summary.summarize(report, sha)
    assert public["physical_rows"] == 100_001
    assert public["scheduled_to_pg_receipt_p95_seconds"] == 2.5
    assert ids[0] not in json.dumps(public)
    with pytest.raises(ValueError):
        summary.summarize(report, "b" * 40)
    for record, key, invalid in (
        (report, "exit_code", False), (report, "schema", True), (report, "missing_evidence", None),
        (scenario, "required", False), (load, "case", "other"),
        (verification, "end_to_end_latency_provenance", "other"),
    ):
        original, record[key] = record[key], invalid
        with pytest.raises(ValueError):
            summary.summarize(report, sha)
        record[key] = original
    verification["missing_correlations"] = [ids[0]]
    with pytest.raises(ValueError):
        summary.summarize(report, sha)
    verification["missing_correlations"] = []
    ids[1] = ids[0]
    with pytest.raises(ValueError):
        summary.summarize(report, sha)
