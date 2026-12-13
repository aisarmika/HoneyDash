"""registered sensors with their own keys; zone on alerts

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-13 18:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UTC_NOW = sa.text("timezone('utc', now())")


def upgrade() -> None:
    op.create_table(
        "sensors",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("zone", sa.String(length=10), server_default="external", nullable=False),
        sa.Column("description", sa.String(length=255), nullable=True),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("key_prefix", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(), server_default=UTC_NOW, nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=True),
        sa.Column("key_rotated_at", sa.DateTime(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
        sa.Column("last_heartbeat_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("key_hash"),
    )
    op.add_column(
        "alerts",
        sa.Column("zone", sa.String(length=10), server_default="external", nullable=False),
    )
    # Alerts raised before this release take the zone of their session.
    op.execute(
        sa.text(
            "UPDATE alerts SET zone = sessions.zone FROM sessions "
            "WHERE alerts.session_id = sessions.session_id AND sessions.zone <> 'external'"
        )
    )


def downgrade() -> None:
    op.drop_column("alerts", "zone")
    op.drop_table("sensors")
