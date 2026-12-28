"""add time-bound risk exceptions, scoped CI/CD api_tokens, and webhook_integrations

Revision ID: 0013_automation_exceptions
Revises: 0012_exploit_validation
Create Date: 2026-12-28 23:15:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0013_automation_exceptions"
down_revision: Union[str, None] = "0012_exploit_validation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONBType = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    # 1. Time-bound ACCEPTED_RISK exception fields on scan_findings
    op.add_column(
        "scan_findings",
        sa.Column(
            "exception_status",
            sa.String(length=32),
            nullable=False,
            server_default="NONE",
        ),
    )
    op.add_column("scan_findings", sa.Column("exception_reason", sa.Text(), nullable=True))
    op.add_column(
        "scan_findings", sa.Column("exception_duration_days", sa.Integer(), nullable=True)
    )
    op.add_column(
        "scan_findings",
        sa.Column("exception_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "scan_findings",
        sa.Column(
            "exception_requested_by",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "scan_findings",
        sa.Column(
            "exception_approved_by",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_scan_findings_exception_status", "scan_findings", ["exception_status"])
    op.create_index("ix_scan_findings_exception_expires_at", "scan_findings", ["exception_expires_at"])

    # 2. Scoped CI/CD API tokens table
    op.create_table(
        "api_tokens",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("token_prefix", sa.String(length=24), nullable=False),
        sa.Column(
            "scopes",
            JSONBType,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
        sa.Column(
            "created_by",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_api_tokens_token_hash", "api_tokens", ["token_hash"], unique=True)
    op.create_index("ix_api_tokens_created_by", "api_tokens", ["created_by"])

    # 3. Outbound webhook integrations table
    op.create_table(
        "webhook_integrations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("url", sa.String(length=1024), nullable=False),
        sa.Column(
            "events",
            JSONBType,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
        sa.Column("secret_header", sa.String(length=255), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_webhook_integrations_is_active", "webhook_integrations", ["is_active"])


def downgrade() -> None:
    op.drop_index("ix_webhook_integrations_is_active", table_name="webhook_integrations")
    op.drop_table("webhook_integrations")
    op.drop_index("ix_api_tokens_created_by", table_name="api_tokens")
    op.drop_index("ix_api_tokens_token_hash", table_name="api_tokens")
    op.drop_table("api_tokens")
    op.drop_index("ix_scan_findings_exception_expires_at", table_name="scan_findings")
    op.drop_index("ix_scan_findings_exception_status", table_name="scan_findings")
    op.drop_column("scan_findings", "exception_approved_by")
    op.drop_column("scan_findings", "exception_requested_by")
    op.drop_column("scan_findings", "exception_expires_at")
    op.drop_column("scan_findings", "exception_duration_days")
    op.drop_column("scan_findings", "exception_reason")
    op.drop_column("scan_findings", "exception_status")
