from urllib.parse import urlparse
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.schemas import (
    WebhookCreate,
    WebhookOut,
    WebhookTestOut,
    WebhookUpdate,
)
from app.core.security import require_roles
from app.db.models import AuditLog, User, UserRole, WebhookIntegration
from app.db.session import get_db
from app.tasks.notification_tasks import deliver_webhook_payload

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


def _validate_webhook_url(raw_url: str) -> str:
    cleaned = (raw_url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Webhook URL must be a valid http:// or https:// URL",
        )
    if parsed.hostname == "169.254.169.254":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Cloud metadata IP addresses are not permitted for webhook URLs",
        )
    return cleaned


def _serialize_webhook(hook: WebhookIntegration) -> WebhookOut:
    return WebhookOut(
        id=hook.id,
        name=hook.name,
        url=hook.url,
        events=list(hook.events or []),
        has_secret=bool(hook.secret_header),
        is_active=bool(hook.is_active),
        created_at=hook.created_at,
    )


@router.get("", response_model=list[WebhookOut])
def list_webhooks(
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> list[WebhookOut]:
    hooks = list(
        db.scalars(select(WebhookIntegration).order_by(WebhookIntegration.created_at.desc())).all()
    )
    return [_serialize_webhook(h) for h in hooks]


@router.post("", response_model=WebhookOut, status_code=status.HTTP_201_CREATED)
def create_webhook(
    payload: WebhookCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> WebhookOut:
    url = _validate_webhook_url(payload.url)
    events = list(dict.fromkeys(payload.events))
    hook = WebhookIntegration(
        name=payload.name.strip(),
        url=url,
        events=events,
        secret_header=payload.secret_header.strip() if payload.secret_header and payload.secret_header.strip() else None,
        is_active=bool(payload.is_active),
    )
    db.add(hook)
    db.flush()
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="WEBHOOK_CREATED",
            state_before=None,
            state_after={
                "webhook_id": str(hook.id),
                "name": hook.name,
                "url": hook.url,
                "events": events,
                "is_active": hook.is_active,
            },
        )
    )
    db.commit()
    db.refresh(hook)
    return _serialize_webhook(hook)


@router.patch("/{webhook_id}", response_model=WebhookOut)
def update_webhook(
    webhook_id: UUID,
    payload: WebhookUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> WebhookOut:
    hook = db.scalar(select(WebhookIntegration).where(WebhookIntegration.id == webhook_id))
    if hook is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")

    before = {"name": hook.name, "url": hook.url, "events": hook.events, "is_active": hook.is_active}
    if payload.name is not None:
        hook.name = payload.name.strip()
    if payload.url is not None:
        hook.url = _validate_webhook_url(payload.url)
    if payload.events is not None:
        hook.events = list(dict.fromkeys(payload.events))
    if "secret_header" in payload.model_fields_set:
        hook.secret_header = (
            payload.secret_header.strip()
            if payload.secret_header and payload.secret_header.strip()
            else None
        )
    if payload.is_active is not None:
        hook.is_active = bool(payload.is_active)

    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="WEBHOOK_UPDATED",
            state_before=before,
            state_after={
                "webhook_id": str(hook.id),
                "name": hook.name,
                "url": hook.url,
                "events": hook.events,
                "is_active": hook.is_active,
            },
        )
    )
    db.commit()
    db.refresh(hook)
    return _serialize_webhook(hook)


@router.delete("/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_webhook(
    webhook_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> Response:
    hook = db.scalar(select(WebhookIntegration).where(WebhookIntegration.id == webhook_id))
    if hook is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")

    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="WEBHOOK_DELETED",
            state_before={"webhook_id": str(hook.id), "name": hook.name, "url": hook.url},
            state_after=None,
        )
    )
    db.delete(hook)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{webhook_id}/test", response_model=WebhookTestOut)
def test_webhook(
    webhook_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> WebhookTestOut:
    hook = db.scalar(select(WebhookIntegration).where(WebhookIntegration.id == webhook_id))
    if hook is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")

    res = deliver_webhook_payload(
        url=hook.url,
        event_type="WEBHOOK_TEST",
        payload={
            "webhook_name": hook.name,
            "triggered_by": current_user.email,
            "message": "Test notification from AVMRPS Outbound Webhooks.",
        },
        secret_header=hook.secret_header,
    )
    return WebhookTestOut(
        webhook_id=hook.id,
        event="WEBHOOK_TEST",
        delivered=bool(res["delivered"]),
        status_code=res.get("status_code"),
        error=res.get("error"),
    )
