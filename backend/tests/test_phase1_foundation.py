import secrets
from pathlib import Path

import pyotp
import pytest
from cryptography.fernet import Fernet

from app.core import mfa, rate_limiter
from app.core.celery_app import (
    QUEUE_NOTIFICATIONS,
    QUEUE_SCANS_FAST,
    QUEUE_SCANS_HEAVY,
    celery_app,
    resolve_task_queue,
)
from app.core.config import get_settings
from app.core.security import get_password_hash
from app.db.models import User, UserRole


def test_celery_queue_routing_and_beat_schedule():
    """Verify tasks route across notifications, scans_fast, and scans_heavy + beat schedule."""
    # Notifications queue
    for task_name in (
        "app.tasks.notification_tasks.send_remediation_email_task",
        "app.tasks.notification_tasks.send_critical_batch_email_task",
        "app.tasks.notification_tasks.send_comment_notification_email_task",
        "app.tasks.notification_tasks.send_password_reset_email_task",
        "app.tasks.notification_tasks.check_overdue_slas_task",
    ):
        assert resolve_task_queue(task_name) == QUEUE_NOTIFICATIONS
        routed = celery_app.amqp.router.route({}, task_name, args=(), kwargs={})
        assert routed["queue"].name == QUEUE_NOTIFICATIONS

    # Fast scans queue (uploads, async reports, Trivy, Nmap Vulners, Nuclei)
    assert resolve_task_queue("app.tasks.ingestion_tasks.ingest_scan_task") == QUEUE_SCANS_FAST
    assert resolve_task_queue("app.tasks.notification_tasks.send_report_email_task") == QUEUE_SCANS_FAST
    for fast_scanner in ("TRIVY", "NMAP_VULNERS", "NUCLEI"):
        routed = celery_app.amqp.router.route(
            {},
            "app.tasks.ingestion_tasks.run_active_scan_task",
            args=("job-1", fast_scanner, "target"),
            kwargs={},
        )
        assert routed["queue"].name == QUEUE_SCANS_FAST

    # Heavy scans queue (OpenVAS, Strix)
    routed_openvas = celery_app.amqp.router.route(
        {},
        "app.tasks.ingestion_tasks.run_openvas_scan",
        args=("job-2", "192.168.1.50"),
        kwargs={},
    )
    assert routed_openvas["queue"].name == QUEUE_SCANS_HEAVY

    routed_strix = celery_app.amqp.router.route(
        {},
        "app.tasks.ingestion_tasks.run_active_scan_task",
        args=("job-3", "STRIX", "http://lab-sqli-web:5000"),
        kwargs={},
    )
    assert routed_strix["queue"].name == QUEUE_SCANS_HEAVY

    # Worker stability & beat schedule settings
    assert celery_app.conf.worker_prefetch_multiplier == 1
    assert celery_app.conf.worker_max_tasks_per_child == 50
    beat_entry = celery_app.conf.beat_schedule["check-overdue-slas-every-15-minutes"]
    assert beat_entry["task"] == "app.tasks.notification_tasks.check_overdue_slas_task"
    assert beat_entry["options"]["queue"] == QUEUE_NOTIFICATIONS


def test_mfa_encryption_key_decoupling_multifernet_and_transparent_reencryption(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    """Legacy JWT-encrypted MFA secrets must decrypt via MultiFernet and re-encrypt onto MFA_ENCRYPTION_KEY on verify."""
    legacy_jwt = secrets.token_hex(32)
    monkeypatch.setenv("JWT_SECRET_KEY", legacy_jwt)
    monkeypatch.delenv("MFA_ENCRYPTION_KEY", raising=False)
    get_settings.cache_clear()

    raw_totp_secret = mfa.generate_totp_secret()
    legacy_ciphertext = mfa.encrypt_mfa_secret(raw_totp_secret)
    legacy_plain_codes, legacy_hashed_codes = mfa.generate_recovery_codes(count=2)

    password = "StrongPhase1Password!2026"
    user = User(
        email="mfa-rotate@avmrps.local",
        hashed_password=get_password_hash(password),
        full_name="MFA Rotate User",
        role=UserRole.ADMIN.value,
        is_active=True,
        mfa_enabled=True,
        mfa_secret=legacy_ciphertext,
        mfa_recovery_codes=legacy_hashed_codes,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)

    # Now enable a dedicated MFA_ENCRYPTION_KEY (standard Fernet key)
    dedicated_key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", dedicated_key)
    get_settings.cache_clear()

    # Legacy ciphertext is detected as needing rotation, yet still decrypts cleanly via MultiFernet
    assert mfa.needs_mfa_reencryption(legacy_ciphertext) is True
    assert mfa.decrypt_mfa_secret(legacy_ciphertext) == raw_totp_secret

    # Legacy recovery code created under JWT key still validates during transition
    ok_rec, remaining = mfa.consume_recovery_code(legacy_plain_codes[0], list(legacy_hashed_codes))
    assert ok_rec is True
    assert len(remaining) == 1

    # Logging in with TOTP transparently re-encrypts user.mfa_secret onto MFA_ENCRYPTION_KEY
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": password},
    )
    assert login_resp.status_code == 200
    mfa_token = login_resp.json()["mfa_token"]
    assert mfa_token

    live_code = pyotp.TOTP(raw_totp_secret).now()
    verify_resp = client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": mfa_token, "code": live_code},
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["access_token"]

    db_session.refresh(user)
    assert user.mfa_secret != legacy_ciphertext
    assert mfa.needs_mfa_reencryption(user.mfa_secret) is False

    # Rotating JWT_SECRET_KEY afterwards does NOT break MFA decryption (fully decoupled)
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_hex(32))
    get_settings.cache_clear()
    assert mfa.decrypt_mfa_secret(user.mfa_secret) == raw_totp_secret
    get_settings.cache_clear()


def test_auth_endpoints_rate_limiting_429_and_retry_after(
    client, db_session, monkeypatch: pytest.MonkeyPatch
):
    """All 5 auth endpoints must return 429 Too Many Requests with Retry-After once limit is exceeded."""
    monkeypatch.setenv("AUTH_RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("AUTH_LOGIN_RATE_LIMIT", "2")
    monkeypatch.setenv("AUTH_LOGIN_RATE_WINDOW_SECONDS", "60")
    monkeypatch.setenv("AUTH_MFA_RATE_LIMIT", "2")
    monkeypatch.setenv("AUTH_MFA_RATE_WINDOW_SECONDS", "60")
    monkeypatch.setenv("AUTH_PASSWORD_RESET_RATE_LIMIT", "2")
    monkeypatch.setenv("AUTH_PASSWORD_RESET_RATE_WINDOW_SECONDS", "120")
    get_settings.cache_clear()

    endpoints = [
        ("/api/v1/auth/login", {"email": "nobody@avmrps.local", "password": "badpassword123"}),
        ("/api/v1/auth/login/mfa", {"mfa_token": "invalid-token", "code": "123456"}),
        ("/api/v1/auth/login/mfa-setup/verify", {"mfa_token": "invalid-token", "code": "123456"}),
        ("/api/v1/auth/forgot-password", {"email": "nobody@avmrps.local"}),
        ("/api/v1/auth/reset-password", {"token": "invalid-reset-token-value", "new_password": "NewPassword2026!"}),
    ]

    for path, body in endpoints:
        r1 = client.post(path, json=body, headers={"X-Forwarded-For": "10.0.0.55"})
        r2 = client.post(path, json=body, headers={"X-Forwarded-For": "10.0.0.55"})
        assert r1.status_code != 429, f"Unexpected 429 on first call to {path}"
        assert r2.status_code != 429, f"Unexpected 429 on second call to {path}"

        r3 = client.post(path, json=body, headers={"X-Forwarded-For": "10.0.0.55"})
        assert r3.status_code == 429, f"Expected 429 on third call to {path}, got {r3.status_code}"
        assert "Retry-After" in r3.headers
        assert int(r3.headers["Retry-After"]) >= 1
        assert r3.headers.get("X-RateLimit-Remaining") == "0"

        # Different client IP is isolated and not blocked
        r_other = client.post(path, json=body, headers={"X-Forwarded-For": "10.0.0.99"})
        assert r_other.status_code != 429

    get_settings.cache_clear()


def test_rate_limiter_uses_redis_lua_eval(monkeypatch: pytest.MonkeyPatch):
    """Verify Redis sliding-window Lua script path executes and maps return tuple accurately."""
    calls: list[tuple] = []

    class _FakeRedis:
        def eval(self, script, numkeys, key, now_ms, window_ms, limit, member):
            calls.append((numkeys, key, window_ms, limit))
            if len(calls) <= 2:
                return [1, int(limit) - len(calls), 0]
            return [0, 0, 42]

    monkeypatch.setattr(rate_limiter, "_get_redis_client", lambda: _FakeRedis())

    a1 = rate_limiter.check_rate_limit(scope="login", identifier="10.1.1.1", limit=2, window_seconds=60)
    a2 = rate_limiter.check_rate_limit(scope="login", identifier="10.1.1.1", limit=2, window_seconds=60)
    a3 = rate_limiter.check_rate_limit(scope="login", identifier="10.1.1.1", limit=2, window_seconds=60)

    assert a1 == (True, 1, 0)
    assert a2 == (True, 0, 0)
    assert a3 == (False, 0, 42)
    assert calls[0][1] == "ratelimit:auth:login:10.1.1.1"
    assert calls[0][2] == 60000


def test_compose_isolates_docker_sock_to_worker_heavy():
    """Only worker_heavy may mount /var/run/docker.sock; fast/notifications/beat stay isolated."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    if not compose_path.exists():
        # Inside container (/app/tests), docker-compose.yml is outside /app; skip gracefully there
        pytest.skip("docker-compose.yml is outside container /app mount")

    content = compose_path.read_text(encoding="utf-8")
    assert content.count("/var/run/docker.sock") == 1
    assert "worker_notifications:" in content
    assert "worker_fast:" in content
    assert "worker_heavy:" in content
    assert "celery-beat:" in content
    assert "--max-tasks-per-child=50" in content
    assert "--prefetch-multiplier=1" in content
