"""network zones on sessions/events and the internal decoy rule

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-13 16:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DECOY_CONDITION = "internal_decoy_contact"


def upgrade() -> None:
    op.add_column(
        "sessions",
        sa.Column("zone", sa.String(length=10), server_default="external", nullable=False),
    )
    op.add_column(
        "events",
        sa.Column("zone", sa.String(length=10), server_default="external", nullable=False),
    )
    # Fresh installs get the rule from the default seed. Installs whose rules
    # were seeded before this release get it here (once, enabled).
    bind = op.get_bind()
    seeded = bind.execute(sa.text("SELECT 1 FROM alert_rules LIMIT 1")).first() is not None
    present = (
        bind.execute(
            sa.text("SELECT 1 FROM alert_rules WHERE condition = :c LIMIT 1"), {"c": DECOY_CONDITION}
        ).first()
        is not None
    )
    if seeded and not present:
        bind.execute(
            sa.text(
                "INSERT INTO alert_rules (name, condition, threshold, severity, enabled) "
                "VALUES ('Internal Decoy Contact', :c, 0, 'high', true)"
            ),
            {"c": DECOY_CONDITION},
        )


def downgrade() -> None:
    op.execute(sa.text(f"DELETE FROM alert_rules WHERE condition = '{DECOY_CONDITION}'"))
    op.drop_column("events", "zone")
    op.drop_column("sessions", "zone")
