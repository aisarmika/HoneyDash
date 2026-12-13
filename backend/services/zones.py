"""Network zones: where a sensor sits relative to the organisation.

``external``: internet-facing honeypots (Cowrie, Dionaea, remote sensors).
Their traffic is mostly automated scanning.

``internal``: decoys inside the organisation's network (``INTERNAL_SENSORS``).
No legitimate user has a reason to touch one, so any contact is treated as
a likely intrusion: high severity, an alert, and never shown publicly.
"""

from __future__ import annotations

from fnmatch import fnmatchcase

from ..config import settings

EXTERNAL = "external"
INTERNAL = "internal"
ZONES = (EXTERNAL, INTERNAL)


def zone_for(sensor: str | None) -> str:
    if sensor and any(fnmatchcase(sensor, p) for p in settings.internal_sensor_patterns):
        return INTERNAL
    return EXTERNAL
