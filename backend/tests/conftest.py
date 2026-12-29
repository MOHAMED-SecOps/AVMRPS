import os
import secrets
from pathlib import Path
from typing import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

# Configure ephemeral test environment before importing app modules
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ["JWT_SECRET_KEY"] = secrets.token_hex(32)
os.environ.pop("BOOTSTRAP_ADMIN_EMAIL", None)
os.environ.pop("BOOTSTRAP_ADMIN_PASSWORD", None)

from app.core.config import get_settings
from app.core.rate_limiter import reset_rate_limiter_state
from app.core.security import create_access_token, get_password_hash
from app.db.models import Base, User, UserRole
from app.db.session import get_db
from app.main import app
from app.tasks import notification_tasks

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def reset_auth_rate_limiter(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure every test starts with clean isolated rate-limiter buckets (no cross-test Redis leakage)."""
    from app.core import rate_limiter

    monkeypatch.setattr(rate_limiter, "_get_redis_client", lambda: None)
    reset_rate_limiter_state()
    yield
    reset_rate_limiter_state()


@pytest.fixture(autouse=True)
def disable_celery_email_dispatch(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Prevent test runs from pushing real SMTP tasks onto Redis."""
    dispatched: list[dict] = []
    monkeypatch.setattr(
        notification_tasks.send_remediation_email_task,
        "delay",
        lambda **kwargs: dispatched.append(kwargs),
    )
    monkeypatch.setattr(
        notification_tasks.send_critical_batch_email_task,
        "delay",
        lambda **kwargs: dispatched.append(kwargs),
    )
    monkeypatch.setattr(
        notification_tasks.send_report_email_task,
        "delay",
        lambda **kwargs: dispatched.append(kwargs),
    )
    monkeypatch.setattr(
        notification_tasks.send_comment_notification_email_task,
        "delay",
        lambda **kwargs: dispatched.append(kwargs),
    )
    monkeypatch.setattr(
        notification_tasks.send_password_reset_email_task,
        "delay",
        lambda **kwargs: dispatched.append(kwargs),
    )
    monkeypatch.setattr(
        notification_tasks.send_webhook_notification_task,
        "delay",
        lambda **kwargs: None,
    )
    monkeypatch.setattr(
        notification_tasks.generate_pdf_report_task,
        "delay",
        lambda *args, **kwargs: None,
    )
    return dispatched


@pytest.fixture
def test_upload_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("UPLOAD_DIR", str(upload_dir))
    get_settings.cache_clear()
    yield upload_dir
    get_settings.cache_clear()


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autocommit=False, autoflush=False, class_=Session
    )
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def client(db_session: Session, test_upload_dir: Path) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def create_test_user(
    db: Session,
    email: str,
    role: UserRole,
    full_name: str = "Test User",
) -> tuple[User, dict[str, str]]:
    ephemeral_secret = secrets.token_urlsafe(20)
    user = User(
        email=email,
        hashed_password=get_password_hash(ephemeral_secret),
        full_name=full_name,
        role=role.value,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    token = create_access_token(subject=user.id, role=user.role)
    return user, {"Authorization": f"Bearer {token}"}
