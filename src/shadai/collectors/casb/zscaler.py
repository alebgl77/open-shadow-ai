"""Zscaler Cloud NSS custom Web JSON records, never SaaS activity or inference usage."""

from __future__ import annotations

import re

from .projection import (
    MAX_BODY_BYTES,
    MAX_RECORDS,
    ProjectionError,
    decode_json,
    encode_batches,
    label,
    observation,
    unique_events,
)

ADAPTER_VERSION = "zscaler-cloud-nss-web-v1"


def parse_zscaler_web(body: bytes, *, feed: str, collector_id: str = "", site_id: str = "default",
                      max_bytes=MAX_BODY_BYTES, max_records=MAX_RECORDS, format="json") -> list[dict]:
    """Validate every record before returning only allowlisted canonical observations.

    Feed configuration must output a JSON array with recordid, epochtime and appname.
    Other Web log fields (including prompt_req) are discarded, never copied to events.
    """
    label(feed)
    label(collector_id, optional=True)
    label(site_id)
    if format != "json":
        raise ProjectionError("unsupported_web_format")

    def project(record):
        identity = record.get("recordid")
        if type(identity) is int and identity >= 0:
            identity = str(identity)
        if not isinstance(identity, str) or not re.fullmatch(r"[0-9]{1,128}", identity):
            raise ProjectionError("invalid_record_identity")
        return observation(adapter=ADAPTER_VERSION, origin=feed, record_id=identity,
                           timestamp=record.get("epochtime"), app=record.get("appname"), source_type="proxy",
                           collector_id=collector_id, site_id=site_id)

    events = unique_events(decode_json(body, max_bytes=max_bytes), project, max_records=max_records)
    if not events:
        raise ProjectionError("empty_web_batch")
    return events


def zscaler_web_batches(body: bytes, **kwargs) -> list[bytes]:
    return encode_batches(parse_zscaler_web(body, **kwargs))
