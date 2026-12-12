"""Reproducible, streaming evaluation of synthetic signals and an illustrative inventory change."""

import hashlib
from collections import Counter, defaultdict
from time import perf_counter

from shadai.models.event import CanonicalEvent
from shadai.qualification import benchmark_cases
from shadai.qualification.provenance import source_stamp
from shadai.qualification.quality import classification_key, frozen_matcher, match_status, metrics
from shadai.qualification.schemas import QualificationError, canonical_bytes


def rates(counts):
    result = metrics(counts)
    negative = result["fp"] + result["tn"]
    result["false_positive_rate"] = result["fp"] / negative if negative else None
    if not negative:
        result["undefined"]["false_positive_rate"] = "zero_denominator"
    return result


def compare_inventory(before, after):
    """Measure change only for the same, fully classified endpoint cohort."""
    common = before.keys() & after.keys()
    pairs = [(before[key], after[key]) for key in common if before[key] is not None and after[key] is not None]
    complete = bool(pairs) and len(pairs) == len(before) == len(after)
    removed = sum(old and not new for old, new in pairs)
    added = sum(new and not old for old, new in pairs)
    return {
        "before_observed": len(before),
        "after_observed": len(after),
        "paired": len(pairs),
        "before_unsanctioned": sum(value is True for value in before.values()),
        "after_unsanctioned": sum(value is True for value in after.values()),
        "paired_exits": removed,
        "paired_entries": added,
        "net_reduction": removed - added if complete else None,
        "status": "complete" if complete else "incomplete_coverage",
    }


def inventory_example(matcher):
    # A fictional organization's fixed policy. Each endpoint reports exactly one application.
    unsanctioned = {"ollama": True, "lm-studio": False}

    def observe(device, process):
        event = CanonicalEvent(source_type="endpoint", evidence_type="inventory",
                               device_id=f"lab-{device}", process_name=process)
        match = matcher.match_event(event)
        return unsanctioned.get(match.catalog_item_id) if match else None

    before = {i: observe(i, "ollama" if i < 40 else "LM Studio") for i in range(100)}
    migrated = {i: observe(i, "ollama" if 20 <= i < 45 else "LM Studio") for i in range(100)}
    incomplete = {i: value for i, value in before.items() if i >= 20}
    return {
        "measurement": "synthetic_endpoint_inventory_only",
        "policy_unsanctioned": unsanctioned,
        "unchanged": compare_inventory(before, before),
        "migration": compare_inventory(before, migrated),
        "lost_visibility": compare_inventory(before, incomplete),
    }


def benchmark(catalog):
    """Resolve each event once, then compare two triage choices on identical evidence."""
    matcher, hashes = frozen_matcher(catalog)
    digest = hashlib.sha256()
    coverage = Counter(attribution_errors=0, unknown_truth=0, labelled=0, port_only_for_review=0)
    observed, immediate = Counter(), Counter()
    families = defaultdict(Counter)
    started = perf_counter()
    for family, event, truth, expected in benchmark_cases.cases():
        # Include the observed inputs and independent labels in a single ordered digest.
        fields = event.model_dump(mode="json", exclude_unset=True)
        digest.update(canonical_bytes([family, fields, truth, expected]) + b"\n")
        resolution = matcher.resolve_event(event)
        match = resolution.match
        coverage["total"] += 1
        coverage[match_status(event, resolution)] += 1
        deferred = match is not None and match.matched_field == "local_port"
        if deferred:
            coverage["port_only_for_review"] += 1
        if truth is None:
            coverage["unknown_truth"] += 1
            continue
        coverage["labelled"] += 1
        if match and expected is not None and match.catalog_item_id != expected:
            coverage["attribution_errors"] += 1
        key = classification_key(truth, match is not None)
        observed[key] += 1
        families[family][key] += 1
        immediate[classification_key(truth, match is not None and not deferred)] += 1

    elapsed = perf_counter() - started
    if coverage["total"] != benchmark_cases.TOTAL_CASES:
        raise QualificationError("Incomplete benchmark stream")
    return {
        "schema": 1,
        "measurement": "synthetic_normalized_metadata_replay",
        "synthetic": True,
        "source": source_stamp(),
        "templates": len(benchmark_cases.TEMPLATES),
        "repetitions": benchmark_cases.REPETITIONS,
        "corpus_sha256": digest.hexdigest(),
        "catalog_sha256": hashes,
        "elapsed_seconds": elapsed,
        "coverage": dict(coverage),
        "policies": {"all_matches": rates(observed), "defer_port_only": rates(immediate)},
        "families": {family: rates(families[family]) for family, *_ in benchmark_cases.TEMPLATES},
        "cohort": inventory_example(matcher),
        "limitations": ["repeated_synthetic_templates", "not_capture_or_model_use", "not_production_throughput"],
    }
