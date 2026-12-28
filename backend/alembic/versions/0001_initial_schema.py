"""initial avmrps schema

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-26 16:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("hashed_password", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    op.create_table(
        "assets",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column(
            "ip_address",
            postgresql.INET().with_variant(sa.String(length=45), "sqlite"),
            nullable=True,
        ),
        sa.Column("operating_system", sa.String(length=255), nullable=True),
        sa.Column("criticality_tier", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("owner_email", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("criticality_tier >= 1 AND criticality_tier <= 5", name="ck_asset_tier_range"),
        sa.UniqueConstraint("ip_address", "hostname", name="uq_assets_ip_hostname"),
    )
    op.create_index("ix_assets_hostname", "assets", ["hostname"], unique=False)
    op.create_index("ix_assets_ip_address", "assets", ["ip_address"], unique=False)
    op.create_index(
        "uq_assets_hostname_null_ip",
        "assets",
        ["hostname"],
        unique=True,
        postgresql_where=sa.text("ip_address IS NULL"),
        sqlite_where=sa.text("ip_address IS NULL"),
    )

    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("cve_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("cvss_base_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("cvss_vector", sa.String(length=255), nullable=True),
        sa.Column("in_cisa_kev", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("epss_probability", sa.Float(), nullable=True),
        sa.Column("cached_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("cve_id", name="uq_vulnerabilities_cve_id"),
    )
    op.create_index("ix_vulnerabilities_cve_id", "vulnerabilities", ["cve_id"], unique=True)

    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("original_filename", sa.String(length=512), nullable=False),
        sa.Column("scanner_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="QUEUED"),
        sa.Column("total_findings", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_jobs_status", "scan_jobs", ["status"], unique=False)

    op.create_table(
        "scan_findings",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "asset_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "vuln_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("vulnerabilities.id"),
            nullable=False,
        ),
        sa.Column(
            "scan_job_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("scan_jobs.id"),
            nullable=False,
        ),
        sa.Column("port", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("protocol", sa.String(length=32), nullable=False, server_default="tcp"),
        sa.Column("calculated_risk", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("severity_label", sa.String(length=16), nullable=False, server_default="Low"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="OPEN"),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint(
            "asset_id", "vuln_id", "port", "protocol", name="uq_finding_asset_vuln_port_proto"
        ),
    )
    op.create_index("ix_scan_findings_asset_id", "scan_findings", ["asset_id"], unique=False)
    op.create_index("ix_scan_findings_vuln_id", "scan_findings", ["vuln_id"], unique=False)
    op.create_index("ix_scan_findings_scan_job_id", "scan_findings", ["scan_job_id"], unique=False)
    op.create_index("ix_scan_findings_risk_desc", "scan_findings", ["calculated_risk"], unique=False)
    op.create_index("ix_scan_findings_severity_label", "scan_findings", ["severity_label"], unique=False)
    op.create_index("ix_scan_findings_status", "scan_findings", ["status"], unique=False)

    op.create_table(
        "remediation_tickets",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "finding_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("scan_findings.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "assigned_user_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id"),
            nullable=True,
        ),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="OPEN"),
        sa.Column("sla_due_date", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_remediation_tickets_assigned_user_id", "remediation_tickets", ["assigned_user_id"], unique=False)
    op.create_index("ix_remediation_tickets_status", "remediation_tickets", ["status"], unique=False)
    op.create_index("ix_remediation_tickets_sla_due_date", "remediation_tickets", ["sla_due_date"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "ticket_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("remediation_tickets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("actor_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column(
            "state_before",
            postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite"),
            nullable=True,
        ),
        sa.Column(
            "state_after",
            postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_logs_ticket_id", "audit_logs", ["ticket_id"], unique=False)
    op.create_index("ix_audit_logs_actor_id", "audit_logs", ["actor_id"], unique=False)
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_table("audit_logs")
    op.drop_table("remediation_tickets")
    op.drop_table("scan_findings")
    op.drop_table("scan_jobs")
    op.drop_table("vulnerabilities")
    op.drop_table("assets")
    op.drop_table("users")
