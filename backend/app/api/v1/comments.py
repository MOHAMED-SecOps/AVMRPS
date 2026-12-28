import json
import mimetypes
import re
from pathlib import Path
from typing import Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.v1.schemas import (
    CommentAttachmentOut,
    MentionableUserOut,
    VulnerabilityCommentOut,
)
from app.core.config import get_settings
from app.core.scoping import assert_finding_access
from app.core.security import get_current_user
from app.db.models import (
    AuditLog,
    CommentAttachment,
    RemediationTicket,
    ScanFinding,
    User,
    VulnerabilityComment,
)
from app.db.session import get_db
from app.tasks.notification_tasks import dispatch_comment_notification_email

router = APIRouter(tags=["comments"])

ALLOWED_ATTACHMENT_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".pdf",
    ".txt",
    ".log",
    ".md",
    ".csv",
    ".json",
    ".xml",
    ".yaml",
    ".yml",
    ".har",
    ".pcap",
    ".zip",
    ".docx",
    ".xlsx",
}
MAX_ATTACHMENTS_PER_COMMENT = 5
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]")


def compute_initials(full_name: str, email: str) -> str:
    parts = [p for p in (full_name or "").strip().split() if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[-1][0]).upper()
    if len(parts) == 1 and len(parts[0]) >= 2:
        return parts[0][:2].upper()
    cleaned_email = (email or "U").split("@")[0]
    return cleaned_email[:2].upper() or "U"


def _sanitize_filename(raw_name: str) -> str:
    base = Path(raw_name or "attachment.bin").name.strip()
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip(". ")
    if not cleaned:
        cleaned = "attachment"
    return cleaned[:200]


def _comments_storage_root() -> Path:
    settings = get_settings()
    root = (Path(settings.UPLOAD_DIR).resolve() / "comments").resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _to_mentionable(user: User) -> MentionableUserOut:
    return MentionableUserOut(
        id=user.id,
        full_name=user.full_name,
        email=user.email,
        role=user.role,
        initials=compute_initials(user.full_name, user.email),
    )


def _to_comment_out(
    comment: VulnerabilityComment,
    users_by_id: dict[str, User],
) -> VulnerabilityCommentOut:
    author = comment.author
    mentioned: list[MentionableUserOut] = []
    seen_ids: set[str] = set()
    for raw_uid in comment.mentioned_user_ids or []:
        key = str(raw_uid)
        if key in seen_ids:
            continue
        seen_ids.add(key)
        u = users_by_id.get(key)
        if u is not None:
            mentioned.append(_to_mentionable(u))

    attachments_out = [
        CommentAttachmentOut(
            id=att.id,
            filename=att.filename,
            content_type=att.content_type,
            size_bytes=att.size_bytes,
            uploaded_at=att.uploaded_at,
            download_url=f"/api/v1/comments/attachments/{att.id}",
        )
        for att in comment.attachments
    ]

    return VulnerabilityCommentOut(
        id=comment.id,
        finding_id=comment.finding_id,
        author_id=comment.author_id,
        author_name=author.full_name if author else "Unknown User",
        author_email=author.email if author else "",
        author_role=author.role if author else "",
        author_initials=compute_initials(
            author.full_name if author else "",
            author.email if author else "",
        ),
        body=comment.body,
        mentioned_users=mentioned,
        attachments=attachments_out,
        created_at=comment.created_at,
    )


def _parse_mentioned_user_ids(
    raw_ids: Optional[str],
    body: str,
    active_users: list[User],
) -> list[User]:
    """Combine explicitly passed mention UUIDs with @Name / @email matches in body."""
    users_by_id = {str(u.id): u for u in active_users}
    resolved: dict[str, User] = {}

    if raw_ids and raw_ids.strip():
        parsed_tokens: list[str] = []
        stripped = raw_ids.strip()
        if stripped.startswith("["):
            try:
                loaded = json.loads(stripped)
                if isinstance(loaded, list):
                    parsed_tokens = [str(item).strip() for item in loaded if item]
            except json.JSONDecodeError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="mentioned_user_ids must be a valid JSON list or comma-separated UUIDs",
                ) from exc
        else:
            parsed_tokens = [tok.strip() for tok in stripped.split(",") if tok.strip()]

        for tok in parsed_tokens:
            try:
                uid_str = str(UUID(tok))
            except ValueError:
                continue
            if uid_str in users_by_id:
                resolved[uid_str] = users_by_id[uid_str]

    lowered_body = body.lower()
    for user in active_users:
        name_token = f"@{user.full_name.strip().lower()}"
        email_token = f"@{user.email.strip().lower()}"
        if (user.full_name.strip() and name_token in lowered_body) or email_token in lowered_body:
            resolved[str(user.id)] = user

    return list(resolved.values())


@router.get("/users/mentionable", response_model=list[MentionableUserOut])
def list_mentionable_users(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[MentionableUserOut]:
    users = list(
        db.scalars(
            select(User)
            .where(User.is_active.is_(True))
            .order_by(User.full_name.asc(), User.email.asc())
        ).all()
    )
    return [_to_mentionable(u) for u in users]


@router.get(
    "/findings/{finding_id}/comments",
    response_model=list[VulnerabilityCommentOut],
)
def list_finding_comments(
    finding_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[VulnerabilityCommentOut]:
    assert_finding_access(db, current_user, finding_id)
    finding = db.scalar(select(ScanFinding.id).where(ScanFinding.id == finding_id))
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    comments = list(
        db.scalars(
            select(VulnerabilityComment)
            .options(
                joinedload(VulnerabilityComment.author),
                joinedload(VulnerabilityComment.attachments),
            )
            .where(VulnerabilityComment.finding_id == finding_id)
            .order_by(VulnerabilityComment.created_at.asc())
        )
        .unique()
        .all()
    )

    mentioned_uuid_objs: set[UUID] = set()
    for c in comments:
        for raw_uid in c.mentioned_user_ids or []:
            try:
                mentioned_uuid_objs.add(UUID(str(raw_uid)))
            except ValueError:
                continue

    users_by_id: dict[str, User] = {}
    if mentioned_uuid_objs:
        for u in db.scalars(select(User).where(User.id.in_(mentioned_uuid_objs))).all():
            users_by_id[str(u.id)] = u

    return [_to_comment_out(c, users_by_id) for c in comments]


@router.post(
    "/findings/{finding_id}/comments",
    response_model=VulnerabilityCommentOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_finding_comment(
    finding_id: UUID,
    body: str = Form(...),
    mentioned_user_ids: Optional[str] = Form(default=None),
    files: list[UploadFile] = File(default=[]),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> VulnerabilityCommentOut:
    cleaned_body = (body or "").strip()
    if not cleaned_body:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Comment message body cannot be empty",
        )
    if len(cleaned_body) > 10_000:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Comment message exceeds maximum length of 10,000 characters",
        )

    assert_finding_access(db, current_user, finding_id)
    finding = db.scalar(
        select(ScanFinding)
        .options(
            joinedload(ScanFinding.asset),
            joinedload(ScanFinding.vulnerability),
            joinedload(ScanFinding.ticket).joinedload(RemediationTicket.assigned_user),
        )
        .where(ScanFinding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    non_empty_files = [f for f in (files or []) if f is not None and f.filename]
    if len(non_empty_files) > MAX_ATTACHMENTS_PER_COMMENT:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Maximum {MAX_ATTACHMENTS_PER_COMMENT} attachments allowed per message",
        )

    settings = get_settings()
    prepared_files: list[tuple[UUID, str, str, str, bytes]] = []
    for upload in non_empty_files:
        safe_name = _sanitize_filename(upload.filename or "attachment")
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_ATTACHMENT_EXTENSIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attachment file type '{ext or 'none'}' is not permitted",
            )
        raw_bytes = await upload.read()
        if len(raw_bytes) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Attachment '{safe_name}' is empty",
            )
        if len(raw_bytes) > settings.MAX_COMMENT_ATTACHMENT_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Attachment '{safe_name}' exceeds maximum size of 10 MB",
            )
        content_type = (
            upload.content_type
            or mimetypes.guess_type(safe_name)[0]
            or "application/octet-stream"
        )[:128]
        prepared_files.append((uuid4(), safe_name, ext, content_type, raw_bytes))

    active_users = list(db.scalars(select(User).where(User.is_active.is_(True))).all())
    mentioned_users = _parse_mentioned_user_ids(mentioned_user_ids, cleaned_body, active_users)
    mentioned_id_strings = [str(u.id) for u in mentioned_users]

    comment = VulnerabilityComment(
        finding_id=finding.id,
        author_id=current_user.id,
        body=cleaned_body,
        mentioned_user_ids=mentioned_id_strings,
    )
    db.add(comment)
    db.flush()

    storage_root = _comments_storage_root()
    written_paths: list[Path] = []
    try:
        for att_id, safe_name, ext, content_type, raw_bytes in prepared_files:
            stored_name = f"{att_id}{ext}"
            dest_path = (storage_root / stored_name).resolve()
            if storage_root not in dest_path.parents:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid attachment storage path",
                )
            dest_path.write_bytes(raw_bytes)
            written_paths.append(dest_path)
            db.add(
                CommentAttachment(
                    id=att_id,
                    comment_id=comment.id,
                    filename=safe_name,
                    file_path=stored_name,
                    content_type=content_type,
                    size_bytes=len(raw_bytes),
                )
            )

        db.add(
            AuditLog(
                ticket_id=finding.ticket.id if finding.ticket else None,
                actor_id=current_user.id,
                action="FINDING_COMMENT_ADDED",
                state_before=None,
                state_after={
                    "finding_id": str(finding.id),
                    "comment_id": str(comment.id),
                    "cve_id": finding.vulnerability.cve_id,
                    "mentioned_user_ids": mentioned_id_strings,
                    "attachment_count": len(prepared_files),
                    "body_preview": cleaned_body[:160],
                },
            )
        )
        db.commit()
    except Exception:
        db.rollback()
        for path in written_paths:
            path.unlink(missing_ok=True)
        raise

    reloaded = db.scalar(
        select(VulnerabilityComment)
        .options(
            joinedload(VulnerabilityComment.author),
            joinedload(VulnerabilityComment.attachments),
        )
        .where(VulnerabilityComment.id == comment.id)
    )
    assert reloaded is not None

    # Build deduplicated SMTP notification targets (excluding author)
    author_email_lower = current_user.email.strip().lower()
    targets: dict[str, tuple[str, Optional[str], str]] = {}
    for mu in mentioned_users:
        if mu.id == current_user.id or mu.email.strip().lower() == author_email_lower:
            continue
        targets[mu.email.strip().lower()] = (
            mu.email.strip(),
            mu.full_name,
            f"{current_user.full_name} @mentioned you in a vulnerability conversation",
        )

    assigned_user = finding.ticket.assigned_user if finding.ticket else None
    if (
        assigned_user is not None
        and assigned_user.is_active
        and assigned_user.id != current_user.id
        and assigned_user.email.strip().lower() not in targets
        and assigned_user.email.strip().lower() != author_email_lower
    ):
        targets[assigned_user.email.strip().lower()] = (
            assigned_user.email.strip(),
            assigned_user.full_name,
            f"{current_user.full_name} posted a new message on a finding assigned to you",
        )

    for recipient_email, recipient_name, reason in targets.values():
        dispatch_comment_notification_email(
            recipient=recipient_email,
            cve_id=finding.vulnerability.cve_id,
            hostname=finding.asset.hostname,
            author_name=current_user.full_name,
            author_role=current_user.role,
            reason=reason,
            comment_body=cleaned_body,
            attachment_count=len(prepared_files),
            recipient_name=recipient_name,
        )

    return _to_comment_out(reloaded, {str(u.id): u for u in mentioned_users})


@router.get("/comments/attachments/{attachment_id}")
def download_comment_attachment(
    attachment_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    attachment = db.scalar(
        select(CommentAttachment)
        .options(joinedload(CommentAttachment.comment))
        .where(CommentAttachment.id == attachment_id)
    )
    if attachment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attachment not found")
    if attachment.comment is not None:
        assert_finding_access(db, current_user, attachment.comment.finding_id)

    storage_root = _comments_storage_root()
    resolved_path = (storage_root / Path(attachment.file_path).name).resolve()
    if storage_root not in resolved_path.parents or not resolved_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment file is missing from storage",
        )

    safe_disp = _sanitize_filename(attachment.filename).replace('"', "_")
    return Response(
        content=resolved_path.read_bytes(),
        media_type=attachment.content_type or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_disp}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
