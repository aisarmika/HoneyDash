"""sensor-health alerts: src_ip optional, Sensor Silent rule

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-13 19:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CONDITION = "sensor_silent_gt"


def upgrade() -> None:
    op.alter_column("alerts", "src_ip", existing_type=sa.String(), nullable=True)
    # Fresh installs get the rule from the default seed; installs seeded
    # earlier get it here, once.
    bind = op.get_bind()
    seeded = bind.execute(sa.text("SELECT 1 FROM alert_rules LIMIT 1")).first() is not None
    present = (
        bind.execute(
            sa.text("SELECT 1 FROM alert_rules WHERE condition = :c LIMIT 1"), {"c": CONDITION}
        ).first()
        is not None
    )
    if seeded and not present:
        bind.execute(
            sa.text(
                "INSERT INTO alert_rules (name, condition, threshold, severity, enabled) "
                "VALUES ('Sensor Silent', :c, 10, 'high', true)"
            ),
            {"c": CONDITION},
        )


def downgrade() -> None:
    op.execute(sa.text(f"DELETE FROM alert_rules WHERE condition = '{CONDITION}'"))
    op.execute(sa.text("DELETE FROM alerts WHERE src_ip IS NULL"))
    op.alter_column("alerts", "src_ip", existing_type=sa.String(), nullable=False)
