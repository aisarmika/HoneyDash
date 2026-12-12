"""GeoIP and VirusTotal enrichment with fakes: no network access at all."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy import select

from backend.config import settings
from backend.database import AsyncSessionLocal
from backend.models import IPEnrichment, MalwareSample, Session
from backend.services import enrichment
from backend.services.geoip import GeoResult
from backend.services.normalizer import from_ingest
from backend.services.pipeline import store_event
from backend.services.virustotal import NOT_FOUND, RateLimiter, VirusTotalClient


class FakeGeo:
    available = True

    def __init__(self, results):
        self.results = results
        self.calls = []

    def lookup(self, ip):
        self.calls.append(ip)
        return self.results.get(ip, GeoResult(found=False))


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.slept = []
        self.day = "2026-12-01"

    def clock(self):
        return self.now

    async def sleep(self, seconds):
        self.slept.append(round(seconds, 3))
        self.now += seconds

    def today(self):
        return self.day


def limiter(per_minute=4, per_day=500):
    fc = FakeClock()
    return fc, RateLimiter(per_minute, per_day, clock=fc.clock, sleep=fc.sleep, today=fc.today)


def vt_with(handler, per_minute=4, per_day=500):
    fc, lim = limiter(per_minute, per_day)
    seen = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.headers["x-apikey"] == "fake-key"
        return handler(request)

    client = VirusTotalClient("fake-key", lim, transport=httpx.MockTransport(wrapped))
    return fc, client, seen


async def row(ip: str) -> IPEnrichment | None:
    async with AsyncSessionLocal() as db:
        return (
            await db.execute(select(IPEnrichment).where(IPEnrichment.ip_address == ip))
        ).scalar_one_or_none()


# ── GeoIP ───────────────────────────────────────────────────────────────────


async def test_geo_lookup_is_stored_and_cached():
    geo = FakeGeo(
        {
            "8.8.8.8": GeoResult(
                found=True,
                country="United States",
                country_code="US",
                city="Mountain View",
                latitude=37.4,
                longitude=-122.1,
                asn=15169,
                as_org="GOOGLE",
            )
        }
    )
    enrichment.configure(geo=geo)
    r = await enrichment.enrich_geo("8.8.8.8")
    assert r.enrichment_status == "complete" and r.geo_source == "maxmind"
    assert (r.country_code, r.asn, r.isp) == ("US", 15169, "GOOGLE")
    assert await enrichment.enrich_geo("8.8.8.8") is None  # fresh cache: no second lookup
    assert geo.calls == ["8.8.8.8"]


async def test_private_and_unknown_ips():
    geo = FakeGeo({})
    enrichment.configure(geo=geo)
    assert (await enrichment.enrich_geo("10.1.2.3")).enrichment_status == "private"
    assert (await enrichment.enrich_geo("1.1.1.1")).enrichment_status == "not_found"
    assert geo.calls == ["1.1.1.1"]  # private ranges never reach the database


async def test_missing_geoip_database_marks_unavailable_and_retries_later():
    class NoDB:
        available = False

        def lookup(self, ip):
            return None

    enrichment.configure(geo=NoDB())
    r = await enrichment.enrich_geo("9.9.9.9")
    assert r.enrichment_status == "unavailable" and r.enriched_at is None


async def test_documentation_ips_get_demo_locations_without_lookup():
    geo = FakeGeo({})
    enrichment.configure(geo=geo)
    r = await enrichment.enrich_geo("203.0.113.10")
    assert r.geo_source == "demo" and r.country and r.latitude is not None
    assert geo.calls == []


# ── VirusTotal rate limiting ────────────────────────────────────────────────


async def test_rate_limiter_spaces_requests():
    fc, lim = limiter(per_minute=4)
    for _ in range(4):
        assert await lim.acquire()
    assert fc.slept == []
    assert await lim.acquire()
    assert fc.slept == [60.0]  # 5th request waits for the window


async def test_rate_limiter_daily_quota():
    fc, lim = limiter(per_minute=100, per_day=3)
    assert [await lim.acquire() for _ in range(4)] == [True, True, True, False]
    fc.day = "2026-12-02"
    assert await lim.acquire()


async def test_retries_count_against_the_limit():
    responses = iter([429, 429, 200])

    def handler(request):
        code = next(responses)
        return httpx.Response(code, json={"data": {"attributes": {}}} if code == 200 else {})

    fc, client, seen = vt_with(handler)
    assert await client.ip_report("8.8.8.8") == {"data": {"attributes": {}}}
    assert len(seen) == 3 and client.limiter.used_today == 3
    assert sum(fc.slept) >= 120  # backed off after each 429
    await client.aclose()


async def test_not_found_and_bad_key():
    fc, client, _ = vt_with(lambda r: httpx.Response(404))
    assert await client.file_report("a" * 64) is NOT_FOUND
    await client.aclose()

    fc, client, seen = vt_with(lambda r: httpx.Response(401))
    assert await client.ip_report("8.8.8.8") is None
    assert client.disabled
    assert await client.ip_report("8.8.4.4") is None
    assert len(seen) == 1  # disabled: no further requests
    await client.aclose()


async def test_no_key_means_no_requests():
    def handler(request):
        raise AssertionError("must not be called")

    fc, lim = limiter()
    client = VirusTotalClient("", lim, transport=httpx.MockTransport(handler))
    assert await client.ip_report("8.8.8.8") is None
    await client.aclose()


# ── VirusTotal enrichment ───────────────────────────────────────────────────


@pytest.fixture
def vt_enabled(monkeypatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "fake-key")


async def test_malicious_ip_raises_severity(vt_enabled, rules):
    ev = from_ingest({"eventid": "web.request", "src_ip": "8.8.8.8", "session": "vt1"})
    await store_event(ev, live=False, enrich=False)

    def handler(request):
        assert request.url.path.endswith("/ip_addresses/8.8.8.8")
        stats = {"malicious": 5, "suspicious": 1, "harmless": 60, "undetected": 20}
        return httpx.Response(
            200, json={"data": {"attributes": {"last_analysis_stats": stats, "reputation": -40}}}
        )

    _, client, _ = vt_with(handler)
    enrichment.configure(vt=client)
    await enrichment.enrich_vt_ip("8.8.8.8")

    r = await row("8.8.8.8")
    assert r.vt_malicious == 5 and r.vt_checked_at is not None
    async with AsyncSessionLocal() as db:
        s = (await db.execute(select(Session).where(Session.session_id == "vt1"))).scalar_one()
    assert s.severity == "high"
    await client.aclose()


async def test_malware_hash_lookup(vt_enabled, rules):
    sha = "e" * 64
    ev = from_ingest({"eventid": "web.upload", "src_ip": "8.8.8.8", "session": "vt2", "sha256": sha})
    await store_event(ev, live=False, enrich=False)

    def handler(request):
        assert request.method == "GET" and request.url.path.endswith(f"/files/{sha}")
        attrs = {
            "last_analysis_stats": {"malicious": 40, "undetected": 20},
            "popular_threat_classification": {"suggested_threat_label": "trojan.mirai/gafgyt"},
        }
        return httpx.Response(200, json={"data": {"attributes": attrs}})

    _, client, seen = vt_with(handler)
    enrichment.configure(vt=client)
    await enrichment.enrich_vt_file(sha)
    async with AsyncSessionLocal() as db:
        sample = (await db.execute(select(MalwareSample))).scalar_one()
    assert sample.vt_detections == 40 and "mirai" in (sample.vt_family or "")
    assert len(seen) == 1
    await client.aclose()


async def test_vt_jobs_only_queued_when_enabled(rules, monkeypatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    await enrichment.enqueue_file("f" * 64)
    assert enrichment.queue_sizes()["virustotal"] == 0
    monkeypatch.setattr(settings, "virustotal_api_key", "fake-key")
    await enrichment.enqueue_file("f" * 64)
    await enrichment.enqueue_file("f" * 64)
    assert enrichment.queue_sizes()["virustotal"] == 1
