"""add detected_technologies jsonb columns to assets and scan_jobs

Revision ID: 0008_detected_technologies
Revises: 0007_password_reset_tokens
Create Date: 2026-12-28 11:20:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0008_detected_technologies"
down_revision: Union[str, None] = "0007_password_reset_tokens"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _jsonb_type() -> sa.types.TypeEngine:
    return postgresql.JSONB().with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    op.add_column(
        "assets",
        sa.Column(
            "detected_technologies",
            _jsonb_type(),
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "detected_technologies",
            _jsonb_type(),
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )


def downgrade() -> None:
    op.drop_column("scan_jobs", "detected_technologies")
    op.drop_column("assets", "detected_technologies")
