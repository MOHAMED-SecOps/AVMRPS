"""add nullable DAST fields on scan_jobs and scan_findings

Revision ID: 0003_dast_fields
Revises: 0002_nullable_audit_ticket
Create Date: 2026-12-26 19:35:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0003_dast_fields"
down_revision: Union[str, None] = "0002_nullable_audit_ticket"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "scan_jobs",
        sa.Column(
            "scan_mode",
            sa.String(length=16),
            nullable=False,
            server_default="SAFE",
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("target", sa.String(length=512), nullable=True),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("target_hostname", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "authorized_by_user_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id"),
            nullable=True,
        ),
    )

    op.add_column(
        "scan_findings",
        sa.Column("cwe_id", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "scan_findings",
        sa.Column("endpoint_url", sa.String(length=1024), nullable=True),
    )
    op.add_column(
        "scan_findings",
        sa.Column("http_method", sa.String(length=16), nullable=True),
    )
    op.add_column(
        "scan_findings",
        sa.Column("parameter", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "scan_findings",
        sa.Column("evidence", sa.Text(), nullable=True),
    )
    op.add_column(
        "scan_findings",
        sa.Column("confidence", sa.String(length=32), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("scan_findings", "confidence")
    op.drop_column("scan_findings", "evidence")
    op.drop_column("scan_findings", "parameter")
    op.drop_column("scan_findings", "http_method")
    op.drop_column("scan_findings", "endpoint_url")
    op.drop_column("scan_findings", "cwe_id")

    op.drop_column("scan_jobs", "authorized_by_user_id")
    op.drop_column("scan_jobs", "target_hostname")
    op.drop_column("scan_jobs", "target")
    op.drop_column("scan_jobs", "scan_mode")
