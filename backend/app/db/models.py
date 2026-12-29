import enum
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


INETType = INET().with_variant(String(45), "sqlite")
JSONBType = JSONB().with_variant(JSON(), "sqlite")


class UserRole(str, enum.Enum):
    ADMIN = "Admin"
    SECOPS = "SecOps"
    DEVELOPER = "Developer"
    DEVOPS_LEAD = "DevOps_Lead"
    AUDITOR = "Auditor"


class ScannerType(str, enum.Enum):
    NESSUS = "NESSUS"
    OPENVAS = "OPENVAS"
    TRIVY = "TRIVY"
    NMAP_VULNERS = "NMAP_VULNERS"
    NUCLEI = "NUCLEI"
    STRIX = "STRIX"


class ScanMode(str, enum.Enum):
    SAFE = "SAFE"
    ACTIVE = "ACTIVE"


class FindingConfidence(str, enum.Enum):
    CONFIRMED = "CONFIRMED"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ValidationStatus(str, enum.Enum):
    UNVERIFIED = "UNVERIFIED"
    VALIDATING = "VALIDATING"
    VALIDATED_EXPLOITABLE = "VALIDATED_EXPLOITABLE"
    LIKELY_FALSE_POSITIVE = "LIKELY_FALSE_POSITIVE"


class ExceptionStatus(str, enum.Enum):
    NONE = "NONE"
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class ScanJobStatus(str, enum.Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class FindingStatus(str, enum.Enum):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    UNDER_VERIFICATION = "UNDER_VERIFICATION"
    REMEDIATED = "REMEDIATED"
    ACCEPTED_RISK = "ACCEPTED_RISK"


class SeverityLabel(str, enum.Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class AssetEnvironment(str, enum.Enum):
    PRODUCTION = "Production"
    STAGING = "Staging"
    DMZ = "DMZ"
    INTERNAL = "Internal"
    LAB = "Lab"


class ReportJobStatus(str, enum.Enum):
    QUEUED = "QUEUED"
    GENERATING = "GENERATING"
    READY = "READY"
    FAILED = "FAILED"


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default=UserRole.SECOPS.value)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_secret: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mfa_recovery_codes: Mapped[list[str]] = mapped_column(JSONBType, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    scan_jobs: Mapped[list["ScanJob"]] = relationship(
        back_populates="uploaded_by", foreign_keys="ScanJob.user_id"
    )
    assigned_tickets: Mapped[list["RemediationTicket"]] = relationship(back_populates="assigned_user")
    finding_access_grants: Mapped[list["FindingAccess"]] = relationship(
        back_populates="user",
        foreign_keys="FindingAccess.user_id",
        cascade="all, delete-orphan",
    )
    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="actor")


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint("criticality_tier >= 1 AND criticality_tier <= 5", name="ck_asset_tier_range"),
        UniqueConstraint("ip_address", "hostname", name="uq_assets_ip_hostname"),
        Index(
            "uq_assets_hostname_null_ip",
            "hostname",
            unique=True,
            postgresql_where=text("ip_address IS NULL"),
            sqlite_where=text("ip_address IS NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(INETType, nullable=True, index=True)
    operating_system: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    criticality_tier: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    environment: Mapped[str] = mapped_column(
        String(32), nullable=False, default=AssetEnvironment.LAB.value, index=True
    )
    project_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    exposure: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    compensating_controls: Mapped[list[str]] = mapped_column(
        JSONBType, nullable=False, default=list
    )
    owner_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    detected_technologies: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONBType, nullable=False, default=list
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    findings: Mapped[list["ScanFinding"]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cve_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    cvss_base_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    in_cisa_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    epss_probability: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cached_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    findings: Mapped[list["ScanFinding"]] = relationship(back_populates="vulnerability")


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id"), nullable=False)
    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)
    scanner_type: Mapped[str] = mapped_column(String(32), nullable=False)
    scan_mode: Mapped[str] = mapped_column(
        String(16), nullable=False, default=ScanMode.SAFE.value
    )
    target: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    target_hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    authorized_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ScanJobStatus.QUEUED.value, index=True
    )
    celery_task_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    external_task_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    total_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    detected_technologies: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONBType, nullable=False, default=list
    )
    scan_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSONBType, nullable=False, default=dict
    )
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    uploaded_by: Mapped["User"] = relationship(
        back_populates="scan_jobs", foreign_keys=[user_id]
    )
    authorized_by: Mapped[Optional["User"]] = relationship(
        foreign_keys=[authorized_by_user_id]
    )
    findings: Mapped[list["ScanFinding"]] = relationship(back_populates="scan_job")


class ScanFinding(Base):
    __tablename__ = "scan_findings"
    __table_args__ = (
        UniqueConstraint(
            "asset_id", "vuln_id", "port", "protocol", name="uq_finding_asset_vuln_port_proto"
        ),
        Index("ix_scan_findings_risk_desc", "calculated_risk"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    vuln_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("vulnerabilities.id"), nullable=False, index=True
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_jobs.id"), nullable=False, index=True
    )
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    protocol: Mapped[str] = mapped_column(String(32), nullable=False, default="tcp")
    cwe_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    endpoint_url: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    http_method: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    parameter: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    confidence: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    validation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ValidationStatus.UNVERIFIED.value, index=True
    )
    validation_evidence: Mapped[Optional[dict[str, Any]]] = mapped_column(
        JSONBType, nullable=True
    )
    exception_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ExceptionStatus.NONE.value, index=True
    )
    exception_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    exception_duration_days: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    exception_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    exception_requested_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    exception_approved_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    detected_by_scanners: Mapped[list[str]] = mapped_column(
        JSONBType, nullable=False, default=list
    )
    confirmation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    risk_breakdown: Mapped[dict[str, Any]] = mapped_column(
        JSONBType, nullable=False, default=dict
    )
    compensating_controls: Mapped[list[str]] = mapped_column(
        JSONBType, nullable=False, default=list
    )
    calculated_risk: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    severity_label: Mapped[str] = mapped_column(
        String(16), nullable=False, default=SeverityLabel.LOW.value, index=True
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=FindingStatus.OPEN.value, index=True
    )
    first_detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    asset: Mapped["Asset"] = relationship(back_populates="findings")
    vulnerability: Mapped["Vulnerability"] = relationship(back_populates="findings")
    scan_job: Mapped["ScanJob"] = relationship(back_populates="findings")
    ticket: Mapped[Optional["RemediationTicket"]] = relationship(
        back_populates="finding", uselist=False, cascade="all, delete-orphan"
    )
    comments: Mapped[list["VulnerabilityComment"]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        order_by="VulnerabilityComment.created_at.asc()",
    )


class RemediationTicket(Base):
    __tablename__ = "remediation_tickets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_findings.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    assigned_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=FindingStatus.OPEN.value, index=True
    )
    sla_due_date: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    finding: Mapped["ScanFinding"] = relationship(back_populates="ticket")
    assigned_user: Mapped[Optional["User"]] = relationship(back_populates="assigned_tickets")
    audit_logs: Mapped[list["AuditLog"]] = relationship(
        back_populates="ticket", cascade="all, delete-orphan", order_by="AuditLog.created_at.desc()"
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ticket_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("remediation_tickets.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    actor_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    state_before: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONBType, nullable=True)
    state_after: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONBType, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    ticket: Mapped["RemediationTicket"] = relationship(back_populates="audit_logs")
    actor: Mapped[Optional["User"]] = relationship(back_populates="audit_logs")


class VulnerabilityComment(Base):
    __tablename__ = "vulnerability_comments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    author_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id"),
        nullable=False,
        index=True,
    )
    body: Mapped[str] = mapped_column(Text, nullable=False)
    mentioned_user_ids: Mapped[list[str]] = mapped_column(
        JSONBType, nullable=False, default=list
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    finding: Mapped["ScanFinding"] = relationship(back_populates="comments")
    author: Mapped["User"] = relationship()
    attachments: Mapped[list["CommentAttachment"]] = relationship(
        back_populates="comment",
        cascade="all, delete-orphan",
        order_by="CommentAttachment.uploaded_at.asc()",
    )


class CommentAttachment(Base):
    __tablename__ = "comment_attachments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    comment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerability_comments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    content_type: Mapped[str] = mapped_column(
        String(128), nullable=False, default="application/octet-stream"
    )
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    comment: Mapped["VulnerabilityComment"] = relationship(back_populates="attachments")


class FindingAccess(Base):
    __tablename__ = "finding_access"
    __table_args__ = (
        UniqueConstraint("user_id", "finding_id", name="uq_finding_access_user_finding"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    granted_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    user: Mapped["User"] = relationship(
        back_populates="finding_access_grants", foreign_keys=[user_id]
    )
    finding: Mapped["ScanFinding"] = relationship()
    granted_by: Mapped[Optional["User"]] = relationship(foreign_keys=[granted_by_user_id])


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    user: Mapped["User"] = relationship()


class ScanSchedule(Base):
    __tablename__ = "scan_schedules"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scanner_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    target_hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    schedule_preset: Mapped[str] = mapped_column(String(16), nullable=False, default="daily")
    cron_expression: Mapped[str] = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    last_scan_job_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    created_by: Mapped["User"] = relationship()
    last_scan_job: Mapped[Optional["ScanJob"]] = relationship()


class ApiToken(Base):
    __tablename__ = "api_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    token_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    scopes: Mapped[list[str]] = mapped_column(JSONBType, nullable=False, default=list)
    created_by: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    creator: Mapped["User"] = relationship()


class WebhookIntegration(Base):
    __tablename__ = "webhook_integrations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    events: Mapped[list[str]] = mapped_column(JSONBType, nullable=False, default=list)
    secret_header: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class ReportJob(Base):
    __tablename__ = "report_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    requested_by: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    format: Mapped[str] = mapped_column(String(16), nullable=False, default="pdf")
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ReportJobStatus.QUEUED.value, index=True
    )
    filters: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    file_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    requester: Mapped["User"] = relationship()
