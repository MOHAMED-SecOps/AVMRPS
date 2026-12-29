"""Lightweight stdlib 5-field cron validator and next-run UTC calculator for scan schedules."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

PRESET_CRONS: dict[str, str] = {
    "daily": "0 2 * * *",
    "weekly": "0 3 * * 1",
}


def resolve_cron_expression(schedule_preset: str, cron_expression: Optional[str]) -> str:
    """Resolve and validate a 5-field UTC cron expression from a preset or custom string."""
    preset = (schedule_preset or "").strip().lower()
    if preset in PRESET_CRONS:
        expr = PRESET_CRONS[preset]
    elif preset == "custom":
        expr = (cron_expression or "").strip()
        if not expr:
            raise ValueError("cron_expression is required when schedule_preset is 'custom'")
    else:
        raise ValueError("schedule_preset must be 'daily', 'weekly', or 'custom'")

    # Validate syntax eagerly
    parse_cron_fields(expr)
    return expr


def _parse_field(field: str, min_val: int, max_val: int, *, is_dow: bool = False) -> set[int]:
    values: set[int] = set()
    for part in field.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Empty cron token in '{field}'")

        step = 1
        if "/" in part:
            base, step_str = part.split("/", 1)
            if not step_str.isdigit() or int(step_str) <= 0:
                raise ValueError(f"Invalid cron step '{part}'")
            step = int(step_str)
        else:
            base = part

        if base == "*":
            start, end = min_val, max_val
        elif "-" in base:
            s_str, e_str = base.split("-", 1)
            if not (s_str.isdigit() and e_str.isdigit()):
                raise ValueError(f"Invalid cron range '{part}'")
            start, end = int(s_str), int(e_str)
        else:
            if not base.isdigit():
                raise ValueError(f"Invalid cron value '{part}'")
            start = end = int(base)

        if is_dow:
            if start == 7:
                start = 0
            if end == 7:
                end = 0
        if start < min_val or end > max_val or start > end:
            raise ValueError(f"Cron value out of range in '{part}' ({min_val}-{max_val})")

        for val in range(start, end + 1, step):
            values.add(0 if (is_dow and val == 7) else val)

    if not values:
        raise ValueError(f"Cron field '{field}' matched no values")
    return values


def parse_cron_fields(cron_expression: str) -> tuple[set[int], set[int], set[int], set[int], set[int]]:
    """Parse a standard 5-field cron expression (min hour dom month dow)."""
    parts = cron_expression.strip().split()
    if len(parts) != 5:
        raise ValueError("Cron expression must have exactly 5 fields: 'minute hour day month weekday'")
    minutes = _parse_field(parts[0], 0, 59)
    hours = _parse_field(parts[1], 0, 23)
    doms = _parse_field(parts[2], 1, 31)
    months = _parse_field(parts[3], 1, 12)
    dows = _parse_field(parts[4], 0, 7, is_dow=True)
    return minutes, hours, doms, months, dows


def compute_next_run(
    cron_expression: str,
    *,
    after: Optional[datetime] = None,
) -> datetime:
    """Compute the next UTC datetime strictly after `after` matching the 5-field cron expression."""
    minutes, hours, doms, months, dows = parse_cron_fields(cron_expression)
    parts = cron_expression.strip().split()
    dom_wildcard = parts[2] == "*"
    dow_wildcard = parts[4] == "*"

    ref = after or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    candidate = ref.replace(second=0, microsecond=0) + timedelta(minutes=1)
    limit = candidate + timedelta(days=366 * 2)

    while candidate <= limit:
        if candidate.month not in months:
            if candidate.month == 12:
                candidate = candidate.replace(year=candidate.year + 1, month=1, day=1, hour=0, minute=0)
            else:
                candidate = candidate.replace(month=candidate.month + 1, day=1, hour=0, minute=0)
            continue

        # Convert Python weekday (Mon=0..Sun=6) to standard cron weekday (Sun=0, Mon=1..Sat=6)
        cron_dow = (candidate.weekday() + 1) % 7
        dom_match = candidate.day in doms
        dow_match = cron_dow in dows
        if dom_wildcard and dow_wildcard:
            day_ok = True
        elif dom_wildcard:
            day_ok = dow_match
        elif dow_wildcard:
            day_ok = dom_match
        else:
            day_ok = dom_match or dow_match

        if not day_ok:
            candidate = (candidate + timedelta(days=1)).replace(hour=0, minute=0)
            continue

        if candidate.hour not in hours:
            candidate = (candidate + timedelta(hours=1)).replace(minute=0)
            continue

        if candidate.minute not in minutes:
            candidate = candidate + timedelta(minutes=1)
            continue

        return candidate

    raise ValueError(f"Could not compute next run for cron expression '{cron_expression}'")
