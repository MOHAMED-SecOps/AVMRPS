"""add risk engine v2 fields (exposure, compensating controls, cross-scanner correlation, risk breakdown)

Revision ID: 0010_risk_engine_v2
Revises: 0009_scan_cancellation
Create Date: 2026-12-28 22:10:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0010_risk_engine_v2"
down_revision: Union[str, None] = "0009_scan_cancellation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONBType = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    # Assets: explicit exposure override + asset-level compensating controls
    op.add_column("assets", sa.Column("exposure", sa.String(length=16), nullable=True))
    op.add_column(
        "assets",
        sa.Column(
            "compensating_controls",
            JSONBType,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )

    # Scan Findings: cross-scanner correlation + risk breakdown + finding-level compensating controls
    op.add_column(
        "scan_findings",
        sa.Column(
            "detected_by_scanners",
            JSONBType,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )
    op.add_column(
        "scan_findings",
        sa.Column(
            "confirmation_count",
            sa.Integer(),
            nullable=False,
            server_default="1",
        ),
    )
    op.add_column(
        "scan_findings",
        sa.Column(
            "risk_breakdown",
            JSONBType,
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )
    op.add_column(
        "scan_findings",
        sa.Column(
            "compensating_controls",
            JSONBType,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )

    # Backfill detected_by_scanners on existing findings from their scan_job.scanner_type
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(
            """
            UPDATE scan_findings sf
            SET detected_by_scanners = jsonb_build_array(sj.scanner_type),
                confirmation_count = 1
            FROM scan_jobs sj
            WHERE sf.scan_job_id = sj.id
              AND (sf.detected_by_scanners IS NULL OR sf.detected_by_scanners = '[]'::jsonb)
            """
        )


def downgrade() -> None:
    op.drop_column("scan_findings", "compensating_controls")
    op.drop_column("scan_findings", "risk_breakdown")
    op.drop_column("scan_findings", "confirmation_count")
    op.drop_column("scan_findings", "detected_by_scanners")
    op.drop_column("assets", "compensating_controls")
    op.drop_column("assets", "exposure")
