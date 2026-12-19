"""Optional administrator mappings for exact, adapter-scoped application reports.

These names associate observations with catalog entries; they are not host signatures,
usage verification, or model attribution. Configuration is read only at matcher reload.
"""

from __future__ import annotations

import json
import os
import stat
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from shadai.config import CatalogSettings
    from shadai.engine.catalog_loader import CatalogIndex
    from shadai.engine.matcher import CatalogMatcher

DeclaredApplicationKey = tuple[str, str, str]
DeclaredApplicationMap = Mapping[DeclaredApplicationKey, str]
MAX_CONFIG_BYTES = 64 * 1024
MAX_APPLICATIONS = 256
CONFIGURATION_ERROR = "Invalid declared application mapping configuration"
SUPPORTED_ADAPTERS = frozenset({
    ("netskope-application-v1", "casb"),
    ("zscaler-cloud-nss-web-v1", "proxy"),
})


class DeclaredApplicationsConfigurationError(RuntimeError):
    """Fixed operator-facing error: never include file paths, IDs or file contents."""

    def __init__(self):
        super().__init__(CONFIGURATION_ERROR)


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def _reject_constant(_value: str):
    raise ValueError()


def _bounded_string(value: object, limit: int) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and not any(unicodedata.category(char) in {"Cc", "Cs"} for char in value)
    )


def _read_configuration(path: str) -> bytes:
    # ConfigMap links are allowed. Check both the resolved path and opened file;
    # O_NONBLOCK prevents a regular-file-to-FIFO replacement from blocking startup.
    resolved = Path(path).resolve(strict=True)
    if not stat.S_ISREG(resolved.stat().st_mode):
        raise ValueError()
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(resolved, flags)
    with os.fdopen(fd, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_CONFIG_BYTES:
            raise ValueError()
        content = source.read(MAX_CONFIG_BYTES + 1)
    if len(content) > MAX_CONFIG_BYTES:
        raise ValueError()
    return content


def load_declared_applications(path: str | None, index: CatalogIndex) -> DeclaredApplicationMap:
    """Validate the entire bounded mapping before publishing any rules."""
    if path is None:
        return MappingProxyType({})
    try:
        if not path:
            raise ValueError()
        document = json.loads(
            _read_configuration(path).decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        if (
            not isinstance(document, dict)
            or set(document) != {"version", "applications"}
            or type(document["version"]) is not int
            or document["version"] != 1
            or not isinstance(document["applications"], list)
            or len(document["applications"]) > MAX_APPLICATIONS
        ):
            raise ValueError()
        rules: dict[DeclaredApplicationKey, str] = {}
        for rule in document["applications"]:
            if not isinstance(rule, dict) or set(rule) != {
                "parser_version", "source_type", "reported_name", "catalog_item_id"
            }:
                raise ValueError()
            if not all(_bounded_string(rule[key], limit) for key, limit in (
                ("parser_version", 255), ("source_type", 255),
                ("reported_name", 2048), ("catalog_item_id", 100),
            )):
                raise ValueError()
            adapter = (rule["parser_version"], rule["source_type"])
            key = (*adapter, rule["reported_name"])
            target = index.items.get(rule["catalog_item_id"])
            if adapter not in SUPPORTED_ADAPTERS or key in rules or target is None or target.status != "active":
                raise ValueError()
            rules[key] = rule["catalog_item_id"]
        return MappingProxyType(rules)
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
        raise DeclaredApplicationsConfigurationError() from None


def configured_catalog_matcher(index: CatalogIndex, settings: CatalogSettings) -> CatalogMatcher:
    """The common factory for ingestion boundaries and the ingestion worker."""
    from shadai.engine.matcher import CatalogMatcher

    return CatalogMatcher(index, declared_applications=load_declared_applications(
        settings.declared_applications_path, index,
    ))
