"""Redis-backed sliding-window rate limiter for authentication endpoints.

Uses an atomic Redis Lua script on a sorted set (ZSET) per (scope, client_ip) bucket,
returning accurate Retry-After seconds on 429 responses. Falls back gracefully to a
process-local thread-safe sliding window if Redis is unreachable (e.g. unit tests).
"""

from __future__ import annotations

import logging
import math
import secrets
import threading
import time
from collections import deque
from typing import Callable, Optional

import redis
from fastapi import HTTPException, Request, Response, status

from app.core.config import get_settings

logger = logging.getLogger(__name__)

RATE_LIMIT_KEY_PREFIX = "ratelimit:auth:"

# Atomic sliding-window check-and-record Lua script:
# Returns {allowed (1|0), remaining, retry_after_seconds}
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if oldest and #oldest >= 2 then
        retry_ms = math.max(1000, (tonumber(oldest[2]) + window_ms) - now_ms)
    end
    return {0, 0, math.ceil(retry_ms / 1000)}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 1000)
return {1, limit - count - 1, 0}
"""

_FALLBACK_LOCK = threading.Lock()
_FALLBACK_BUCKETS: dict[str, deque[float]] = {}
_REDIS_CLIENT: Optional[redis.Redis] = None
_REDIS_URL_CACHE: Optional[str] = None


def _get_redis_client() -> Optional[redis.Redis]:
    global _REDIS_CLIENT, _REDIS_URL_CACHE
    try:
        settings = get_settings()
        url = settings.REDIS_URL
        if _REDIS_CLIENT is None or _REDIS_URL_CACHE != url:
            _REDIS_CLIENT = redis.Redis.from_url(
                url,
                decode_responses=True,
                socket_connect_timeout=1.0,
                socket_timeout=1.0,
            )
            _REDIS_URL_CACHE = url
        return _REDIS_CLIENT
    except Exception:
        return None


def reset_rate_limiter_state() -> None:
    """Clear in-memory fallback buckets (used in unit tests)."""
    with _FALLBACK_LOCK:
        _FALLBACK_BUCKETS.clear()


def extract_client_ip(request: Request) -> str:
    """Extract client IP, honoring first X-Forwarded-For hop behind Nginx proxy."""
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        first_hop = forwarded.split(",")[0].strip()
        if first_hop:
            return first_hop[:64]
    real_ip = request.headers.get("x-real-ip", "").strip()
    if real_ip:
        return real_ip[:64]
    if request.client and request.client.host:
        return str(request.client.host)[:64]
    return "unknown"


def _check_fallback_sliding_window(
    bucket_key: str,
    *,
    limit: int,
    window_seconds: int,
) -> tuple[bool, int, int]:
    now = time.monotonic()
    cutoff = now - float(window_seconds)
    with _FALLBACK_LOCK:
        q = _FALLBACK_BUCKETS.setdefault(bucket_key, deque())
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= limit:
            retry_after = max(1, int(math.ceil((q[0] + float(window_seconds)) - now)))
            return False, 0, retry_after
        q.append(now)
        remaining = max(0, limit - len(q))
        return True, remaining, 0


def check_rate_limit(
    *,
    scope: str,
    identifier: str,
    limit: int,
    window_seconds: int,
) -> tuple[bool, int, int]:
    """Check and record one request against a sliding window.

    Returns (allowed, remaining, retry_after_seconds).
    """
    safe_limit = max(1, int(limit))
    safe_window = max(1, int(window_seconds))
    bucket_key = f"{RATE_LIMIT_KEY_PREFIX}{scope}:{identifier}"

    client = _get_redis_client()
    if client is not None:
        try:
            now_ms = int(time.time() * 1000)
            window_ms = safe_window * 1000
            member = f"{now_ms}:{secrets.token_hex(6)}"
            result = client.eval(
                _SLIDING_WINDOW_LUA,
                1,
                bucket_key,
                now_ms,
                window_ms,
                safe_limit,
                member,
            )
            allowed = bool(int(result[0]))
            remaining = max(0, int(result[1]))
            retry_after = max(0, int(result[2]))
            return allowed, remaining, retry_after
        except Exception as exc:
            logger.debug(
                "Redis rate limiter unavailable for %s (using local fallback): %s",
                bucket_key,
                exc,
            )

    return _check_fallback_sliding_window(
        bucket_key,
        limit=safe_limit,
        window_seconds=safe_window,
    )


def auth_rate_limit(
    scope: str,
    *,
    limit_setting: str,
    window_setting: str,
) -> Callable[[Request, Response], None]:
    """FastAPI dependency enforcing a Redis sliding-window rate limit on an auth route."""

    def _dependency(request: Request, response: Response) -> None:
        settings = get_settings()
        if not settings.AUTH_RATE_LIMIT_ENABLED:
            return
        limit = int(getattr(settings, limit_setting))
        window = int(getattr(settings, window_setting))
        client_ip = extract_client_ip(request)
        allowed, remaining, retry_after = check_rate_limit(
            scope=scope,
            identifier=client_ip,
            limit=limit,
            window_seconds=window,
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication requests. Please retry after the cooldown window.",
                headers={
                    "Retry-After": str(max(1, retry_after)),
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                },
            )
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)

    return _dependency
