"""allow null ticket_id on audit_logs for system/report events

Revision ID: 0002_nullable_audit_ticket
Revises: 0001_initial_schema
Create Date: 2026-12-26 18:15:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_nullable_audit_ticket"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column(
        "audit_logs",
        "ticket_id",
        existing_type=sa.Uuid(as_uuid=True),
        nullable=True,
    )


def downgrade() -> None:
    op.execute("DELETE FROM audit_logs WHERE ticket_id IS NULL")
    op.alter_column(
        "audit_logs",
        "ticket_id",
        existing_type=sa.Uuid(as_uuid=True),
        nullable=False,
    )
