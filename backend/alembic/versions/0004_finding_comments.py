"""add vulnerability_comments and comment_attachments tables

Revision ID: 0004_finding_comments
Revises: 0003_dast_fields
Create Date: 2026-12-27 17:25:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0004_finding_comments"
down_revision: Union[str, None] = "0003_dast_fields"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONBType = postgresql.JSONB().with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    op.create_table(
        "vulnerability_comments",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "finding_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("scan_findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "author_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id"),
            nullable=False,
        ),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column(
            "mentioned_user_ids",
            JSONBType,
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index(
        "ix_vulnerability_comments_finding_id",
        "vulnerability_comments",
        ["finding_id"],
    )
    op.create_index(
        "ix_vulnerability_comments_author_id",
        "vulnerability_comments",
        ["author_id"],
    )
    op.create_index(
        "ix_vulnerability_comments_created_at",
        "vulnerability_comments",
        ["created_at"],
    )

    op.create_table(
        "comment_attachments",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "comment_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("vulnerability_comments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("file_path", sa.String(length=512), nullable=False),
        sa.Column(
            "content_type",
            sa.String(length=128),
            nullable=False,
            server_default="application/octet-stream",
        ),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column(
            "uploaded_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index(
        "ix_comment_attachments_comment_id",
        "comment_attachments",
        ["comment_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_comment_attachments_comment_id", table_name="comment_attachments")
    op.drop_table("comment_attachments")
    op.drop_index("ix_vulnerability_comments_created_at", table_name="vulnerability_comments")
    op.drop_index("ix_vulnerability_comments_author_id", table_name="vulnerability_comments")
    op.drop_index("ix_vulnerability_comments_finding_id", table_name="vulnerability_comments")
    op.drop_table("vulnerability_comments")
