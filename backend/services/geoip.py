"""Offline GeoIP using MaxMind GeoLite2 City + ASN databases (.mmdb).

No IP ever leaves the machine. Missing databases are not an error: lookups
return ``None`` and enrichment records the IP as "unavailable" so it can be
retried once the files appear (e.g. after ``geoipupdate`` runs).
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass

import geoip2.database
import geoip2.errors

logger = logging.getLogger(__name__)

RELOAD_CHECK_SECONDS = 600


@dataclass
class GeoResult:
    found: bool
    country: str | None = None
    country_code: str | None = None
    city: str | None = None
    region: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    asn: int | None = None
    as_org: str | None = None


class GeoIPLookup:
    """Thread-safe enough for our use: readers are read-only mmaps."""

    def __init__(self, city_path: str, asn_path: str):
        self.city_path = city_path
        self.asn_path = asn_path
        self._city = None
        self._asn = None
        self._mtimes: tuple[float | None, float | None] = (None, None)
        self._last_check = 0.0
        self._reload(force=True)

    @staticmethod
    def _mtime(path: str) -> float | None:
        try:
            return os.path.getmtime(path) if path else None
        except OSError:
            return None

    @staticmethod
    def _open(path: str):
        if not path or not os.path.exists(path):
            return None
        try:
            return geoip2.database.Reader(path)
        except Exception:
            logger.exception("Could not open GeoIP database %s", path)
            return None

    def _reload(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_check < RELOAD_CHECK_SECONDS:
            return
        self._last_check = now
        mtimes = (self._mtime(self.city_path), self._mtime(self.asn_path))
        if not force and mtimes == self._mtimes:
            return
        for reader in (self._city, self._asn):
            if reader is not None:
                reader.close()
        self._city, self._asn = self._open(self.city_path), self._open(self.asn_path)
        self._mtimes = mtimes
        if self._city:
            logger.info("GeoIP city database loaded: %s", self.city_path)
        else:
            logger.warning(
                "GeoIP city database not found at %s; geolocation disabled "
                "(see README: MaxMind GeoLite2)",
                self.city_path,
            )

    @property
    def available(self) -> bool:
        self._reload()
        return self._city is not None

    def lookup(self, ip: str) -> GeoResult | None:
        """Return a GeoResult, or None if no database is loaded."""
        if not self.available:
            return None
        result = GeoResult(found=False)
        try:
            c = self._city.city(ip)
            result = GeoResult(
                found=True,
                country=c.country.name,
                country_code=c.country.iso_code,
                city=c.city.name,
                region=c.subdivisions.most_specific.name,
                latitude=c.location.latitude,
                longitude=c.location.longitude,
            )
        except (geoip2.errors.AddressNotFoundError, ValueError):
            pass
        if self._asn is not None:
            try:
                a = self._asn.asn(ip)
                result.asn = a.autonomous_system_number
                result.as_org = a.autonomous_system_organization
                result.found = True
            except (geoip2.errors.AddressNotFoundError, ValueError):
                pass
        return result
