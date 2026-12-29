"""add asset environment/project_name tagging and async report_jobs table

Revision ID: 0014_exec_roi_async_reports
Revises: 0013_automation_exceptions
Create Date: 2026-12-29 09:40:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0014_exec_roi_async_reports"
down_revision: Union[str, None] = "0013_automation_exceptions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONBType = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    # 1. Project / Environment tagging on assets
    op.add_column(
        "assets",
        sa.Column(
            "environment",
            sa.String(length=32),
            nullable=False,
            server_default="Lab",
        ),
    )
    op.add_column(
        "assets",
        sa.Column("project_name", sa.String(length=128), nullable=True),
    )
    op.create_index("ix_assets_environment", "assets", ["environment"])
    op.create_index("ix_assets_project_name", "assets", ["project_name"])

    # 2. Async report generation jobs table
    op.create_table(
        "report_jobs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "requested_by",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "format",
            sa.String(length=16),
            nullable=False,
            server_default="pdf",
        ),
        sa.Column(
            "status",
            sa.String(length=32),
            nullable=False,
            server_default="QUEUED",
        ),
        sa.Column(
            "filters",
            JSONBType,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column("file_path", sa.String(length=512), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_report_jobs_requested_by", "report_jobs", ["requested_by"])
    op.create_index("ix_report_jobs_status", "report_jobs", ["status"])
    op.create_index("ix_report_jobs_created_at", "report_jobs", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_report_jobs_created_at", table_name="report_jobs")
    op.drop_index("ix_report_jobs_status", table_name="report_jobs")
    op.drop_index("ix_report_jobs_requested_by", table_name="report_jobs")
    op.drop_table("report_jobs")
    op.drop_index("ix_assets_project_name", table_name="assets")
    op.drop_index("ix_assets_environment", table_name="assets")
    op.drop_column("assets", "project_name")
    op.drop_column("assets", "environment")
