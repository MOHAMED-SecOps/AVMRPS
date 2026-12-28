"""add celery_task_id and external_task_id to scan_jobs for scan cancellation

Revision ID: 0009_scan_cancellation
Revises: 0008_detected_technologies
Create Date: 2026-12-28 14:15:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0009_scan_cancellation"
down_revision: Union[str, None] = "0008_detected_technologies"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("scan_jobs", sa.Column("celery_task_id", sa.String(length=128), nullable=True))
    op.add_column("scan_jobs", sa.Column("external_task_id", sa.String(length=128), nullable=True))
    op.create_index("ix_scan_jobs_celery_task_id", "scan_jobs", ["celery_task_id"])


def downgrade() -> None:
    op.drop_index("ix_scan_jobs_celery_task_id", table_name="scan_jobs")
    op.drop_column("scan_jobs", "external_task_id")
    op.drop_column("scan_jobs", "celery_task_id")
