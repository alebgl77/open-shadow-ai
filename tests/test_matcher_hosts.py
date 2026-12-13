"""Host evidence must agree across domain lookup and scoped request signatures."""

import pytest

from shadai.engine.catalog_loader import build_catalog_index
from shadai.engine.matcher import CatalogMatcher
from shadai.models.catalog import CatalogItemRead
from shadai.models.event import CanonicalEvent


@pytest.fixture(scope="module")
def matcher():
    item = CatalogItemRead(
        catalog_item_id="service", canonical_name="Service", category="ai_platform",
        domains=["service.example"], url_patterns=["/infer/*"], user_agent_patterns=["client/*"],
    )
    return CatalogMatcher(build_catalog_index([item]))


@pytest.mark.parametrize("host,confidence,suffix", [
    ("SERVICE.EXAMPLE.:443", 0.85, ""),
    ("service.example:1", 0.85, ""),
    ("eu.service.example:65535", 0.75, " (via service.example)"),
])
def test_proxy_authority_matches_without_a_path(matcher, host, confidence, suffix):
    event = CanonicalEvent(source_type="proxy", url_host=host)
    match = matcher.match_event(event)
    assert match.catalog_item_id == "service"
    assert match.matched_field == "domain"
    assert match.match_confidence == confidence
    assert match.matched_value == host + suffix
    assert event.url_host == host


def test_duplicate_signals_preserve_the_original_url_host(matcher):
    event = CanonicalEvent(source_type="proxy", url_host="SERVICE.EXAMPLE:443", domain="service.example")
    assert matcher.match_event(event).matched_value == "SERVICE.EXAMPLE:443"


@pytest.mark.parametrize("fields,expected", [
    ({"url_path": "/infer/123"}, "url_pattern"),
    ({"user_agent": "client/2"}, "user_agent"),
])
def test_request_signatures_use_the_same_normalized_host(matcher, fields, expected):
    event = CanonicalEvent(source_type="proxy", url_host="EU.Service.Example.:8443", **fields)
    assert matcher.match_event(event).matched_field == expected


@pytest.mark.parametrize("host", [
    "service.example:", "service.example:0", "service.example:65536", "service.example:443.",
    "service.example:+443", "service.example:４４３", "service.example:443:80",
    "user@eu.service.example:443", "user@eu.service.example", "other:eu.service.example",
    "https://eu.service.example:443", "eu..service.example:443", "[2001:db8::1]:443",
    "notservice.example:443", "service.example.other:443",
])
def test_invalid_or_unrelated_authorities_never_scope_a_signature(matcher, host):
    event = CanonicalEvent(source_type="proxy", url_host=host, url_path="/infer/1", user_agent="client/1")
    assert matcher.match_event(event) is None


@pytest.mark.parametrize("field", ["domain", "sni"])
@pytest.mark.parametrize("invalid", ["service.example:443", "user@eu.service.example", "other:eu.service.example"])
def test_dns_and_sni_are_names_not_authorities(matcher, field, invalid):
    fields = {field: invalid}
    event = CanonicalEvent(source_type="proxy", url_path="/infer/1", user_agent="client/1", **fields)
    assert matcher.match_event(event) is None
    valid = CanonicalEvent(source_type="proxy", url_host="bad:host", **{field: "SERVICE.EXAMPLE."})
    assert matcher.match_event(valid).matched_value == "SERVICE.EXAMPLE."
