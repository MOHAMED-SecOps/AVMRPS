"""End-of-Life (EOL) runtime and technology support checker backed by local eol_catalog.json."""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Optional

CATALOG_PATH = Path(__file__).resolve().parent.parent / "data" / "eol_catalog.json"
VERSION_EXTRACT_RE = re.compile(r"(\d+(?:\.\d+){0,3})")

EOL_STATUS_END_OF_LIFE = "END_OF_LIFE"
EOL_STATUS_APPROACHING = "APPROACHING_EOL"
EOL_STATUS_SUPPORTED = "SUPPORTED"
EOL_STATUS_UNKNOWN = "UNKNOWN"


@lru_cache(maxsize=1)
def _load_catalog() -> tuple[int, dict[str, dict[str, Any]], dict[str, str]]:
    raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    approaching_days = int(raw.get("metadata", {}).get("approaching_window_days", 90))
    products: dict[str, dict[str, Any]] = raw.get("products", {})
    alias_map: dict[str, str] = {}
    for slug, info in products.items():
        alias_map[slug.lower()] = slug
        display = str(info.get("display_name") or "").strip().lower()
        if display:
            alias_map[display] = slug
        for alias in info.get("aliases", []):
            a = str(alias).strip().lower()
            if a:
                alias_map[a] = slug
    return approaching_days, products, alias_map


def _resolve_product_slug(name: str, alias_map: dict[str, str]) -> Optional[str]:
    norm = (name or "").strip().lower()
    if not norm:
        return None
    if norm in alias_map:
        return alias_map[norm]
    # Handle strings like "Alpine Linux 3.21" or "Ubuntu 22.04" where version may be embedded in name
    for alias in sorted(alias_map.keys(), key=len, reverse=True):
        if norm.startswith(alias + " ") or norm.startswith(alias + "/") or norm.startswith(alias + "-"):
            return alias_map[alias]
    return None


def _match_cycle(version_text: str, cycles: dict[str, str]) -> Optional[tuple[str, str]]:
    match = VERSION_EXTRACT_RE.search(version_text or "")
    if not match:
        return None
    parts = match.group(1).split(".")
    # Try longest prefix first (major.minor.patch -> major.minor -> major)
    candidates: list[str] = []
    for length in range(len(parts), 0, -1):
        candidates.append(".".join(parts[:length]))
    for cand in candidates:
        if cand in cycles:
            return cand, cycles[cand]
    return None


def evaluate_technology_eol(
    name: str,
    version: Optional[str],
    *,
    reference_date: Optional[date] = None,
) -> dict[str, Any]:
    """Evaluate EOL status for a detected technology/version against the local catalog."""
    approaching_days, products, alias_map = _load_catalog()
    ref_date = reference_date or datetime.now(timezone.utc).date()

    slug = _resolve_product_slug(name, alias_map)
    if slug is None:
        return {
            "eol_status": EOL_STATUS_UNKNOWN,
            "eol_date": None,
            "eol_days_remaining": None,
            "eol_cycle": None,
            "eol_message": None,
        }

    version_source = (version or "").strip()
    if not version_source:
        # Also allow version embedded inside OS string such as "Alpine Linux 3.19.1"
        m = VERSION_EXTRACT_RE.search(name or "")
        if m:
            version_source = m.group(1)

    if not version_source:
        return {
            "eol_status": EOL_STATUS_UNKNOWN,
            "eol_date": None,
            "eol_days_remaining": None,
            "eol_cycle": None,
            "eol_message": None,
        }

    cycles = products[slug].get("cycles", {})
    matched = _match_cycle(version_source, cycles)
    if matched is None:
        return {
            "eol_status": EOL_STATUS_UNKNOWN,
            "eol_date": None,
            "eol_days_remaining": None,
            "eol_cycle": None,
            "eol_message": None,
        }

    cycle_key, eol_iso = matched
    eol_dt = date.fromisoformat(eol_iso)
    days_remaining = (eol_dt - ref_date).days

    if days_remaining < 0:
        return {
            "eol_status": EOL_STATUS_END_OF_LIFE,
            "eol_date": eol_iso,
            "eol_days_remaining": days_remaining,
            "eol_cycle": cycle_key,
            "eol_message": f"End-of-Life since {eol_iso}",
        }
    if days_remaining <= approaching_days:
        return {
            "eol_status": EOL_STATUS_APPROACHING,
            "eol_date": eol_iso,
            "eol_days_remaining": days_remaining,
            "eol_cycle": cycle_key,
            "eol_message": f"Approaching EOL in {days_remaining}d ({eol_iso})",
        }
    return {
        "eol_status": EOL_STATUS_SUPPORTED,
        "eol_date": eol_iso,
        "eol_days_remaining": days_remaining,
        "eol_cycle": cycle_key,
        "eol_message": f"Supported until {eol_iso}",
    }


def annotate_technologies_with_eol(
    technologies: Optional[Iterable[dict[str, Any]]],
    *,
    reference_date: Optional[date] = None,
) -> list[dict[str, Any]]:
    """Return a copy of detected technology dicts annotated with EOL support metadata."""
    enriched: list[dict[str, Any]] = []
    for raw in technologies or []:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        eol = evaluate_technology_eol(
            str(item.get("name") or ""),
            item.get("version"),
            reference_date=reference_date,
        )
        item.update(eol)
        enriched.append(item)
    return enriched
