"""Redis-backed scan cancellation flags (with in-memory fallback for offline/unit tests)."""

from __future__ import annotations

import logging
import time
from typing import Optional
from uuid import UUID

import redis

from app.core.config import get_settings

logger = logging.getLogger(__name__)

CANCEL_KEY_PREFIX = "scan:cancel:"
CANCEL_TTL_SECONDS = 3600

# In-memory fallback map (job_id -> expiry monotonic timestamp) when Redis is unavailable
_FALLBACK_CANCELLED: dict[str, float] = {}


class ScanCancelledError(Exception):
    """Raised when an active scan job is cancelled by an operator."""


def _redis_client() -> Optional[redis.Redis]:
    try:
        settings = get_settings()
        return redis.Redis.from_url(
            settings.REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
        )
    except Exception:
        return None


def _cancel_key(job_id: str | UUID) -> str:
    return f"{CANCEL_KEY_PREFIX}{str(job_id)}"


def mark_scan_cancelled(job_id: str | UUID, ttl_seconds: int = CANCEL_TTL_SECONDS) -> None:
    """Set scan:cancel:{job_id} in Redis (TTL 1h) and in-process fallback."""
    jid = str(job_id)
    _FALLBACK_CANCELLED[jid] = time.monotonic() + ttl_seconds
    client = _redis_client()
    if client is not None:
        try:
            client.set(_cancel_key(jid), "1", ex=ttl_seconds)
        except Exception as exc:
            logger.debug("Redis cancel flag set failed for %s (using fallback): %s", jid, exc)


def is_scan_cancelled(job_id: str | UUID) -> bool:
    """Return True if scan:cancel:{job_id} is set in Redis or fallback store."""
    jid = str(job_id)
    fallback_exp = _FALLBACK_CANCELLED.get(jid)
    if fallback_exp is not None:
        if fallback_exp > time.monotonic():
            return True
        _FALLBACK_CANCELLED.pop(jid, None)

    client = _redis_client()
    if client is not None:
        try:
            return bool(client.exists(_cancel_key(jid)))
        except Exception as exc:
            logger.debug("Redis cancel check failed for %s: %s", jid, exc)
    return False


def clear_scan_cancelled(job_id: str | UUID) -> None:
    """Clear cancellation state for a job (used in tests or cleanup)."""
    jid = str(job_id)
    _FALLBACK_CANCELLED.pop(jid, None)
    client = _redis_client()
    if client is not None:
        try:
            client.delete(_cancel_key(jid))
        except Exception:
            pass
