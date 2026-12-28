"""add scan_schedules table and scan_jobs.scan_snapshot for Phase 3 continuous discovery & diff

Revision ID: 0011_scan_schedules
Revises: 0010_risk_engine_v2
Create Date: 2026-12-28 22:30:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0011_scan_schedules"
down_revision: Union[str, None] = "0010_risk_engine_v2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONBType = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    op.add_column(
        "scan_jobs",
        sa.Column(
            "scan_snapshot",
            JSONBType,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )

    op.create_table(
        "scan_schedules",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column(
            "created_by_user_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scanner_type", sa.String(length=32), nullable=False),
        sa.Column("target", sa.String(length=512), nullable=False),
        sa.Column("target_hostname", sa.String(length=255), nullable=True),
        sa.Column("schedule_preset", sa.String(length=16), nullable=False, server_default="daily"),
        sa.Column("cron_expression", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "last_scan_job_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("scan_jobs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_scan_schedules_next_run_at", "scan_schedules", ["next_run_at"])
    op.create_index("ix_scan_schedules_is_active", "scan_schedules", ["is_active"])


def downgrade() -> None:
    op.drop_index("ix_scan_schedules_is_active", table_name="scan_schedules")
    op.drop_index("ix_scan_schedules_next_run_at", table_name="scan_schedules")
    op.drop_table("scan_schedules")
    op.drop_column("scan_jobs", "scan_snapshot")
