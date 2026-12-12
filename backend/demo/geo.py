"""Fictional geolocation for documentation-range IPs (demo data only).

RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and RFC 3849
(2001:db8::/32) addresses never appear in real traffic, so mapping them to
made-up locations cannot mislabel a real attacker. ASNs come from the
RFC 5398 documentation range.
"""

from __future__ import annotations

import hashlib
import ipaddress

DEMO_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)

# country, ISO code, city, region, lat, lng
LOCATIONS = [
    ("China", "CN", "Shanghai", "Shanghai", 31.23, 121.47),
    ("United States", "US", "Ashburn", "Virginia", 39.04, -77.49),
    ("Russia", "RU", "Moscow", "Moscow", 55.76, 37.62),
    ("Netherlands", "NL", "Amsterdam", "North Holland", 52.37, 4.90),
    ("Germany", "DE", "Frankfurt am Main", "Hesse", 50.11, 8.68),
    ("Brazil", "BR", "São Paulo", "São Paulo", -23.55, -46.63),
    ("India", "IN", "Mumbai", "Maharashtra", 19.08, 72.88),
    ("Vietnam", "VN", "Hanoi", "Hanoi", 21.03, 105.85),
    ("Singapore", "SG", "Singapore", "Singapore", 1.35, 103.82),
    ("South Korea", "KR", "Seoul", "Seoul", 37.57, 126.98),
    ("Indonesia", "ID", "Jakarta", "Jakarta", -6.21, 106.85),
    ("United Kingdom", "GB", "London", "England", 51.51, -0.13),
    ("Malaysia", "MY", "Kuala Lumpur", "Kuala Lumpur", 3.14, 101.69),
    ("France", "FR", "Paris", "Île-de-France", 48.86, 2.35),
    ("Hong Kong", "HK", "Hong Kong", "Hong Kong", 22.32, 114.17),
    ("Iran", "IR", "Tehran", "Tehran", 35.69, 51.39),
    ("Ukraine", "UA", "Kyiv", "Kyiv City", 50.45, 30.52),
    ("Turkey", "TR", "Istanbul", "Istanbul", 41.01, 28.98),
]
# Skew towards the countries that dominate real honeypot traffic.
WEIGHTS = [16, 14, 9, 7, 6, 6, 6, 5, 5, 4, 4, 3, 3, 3, 3, 2, 2, 2]
ORGS = [
    "Example Hosting (demo)",
    "Sample Cloud Networks (demo)",
    "Documentation Telecom (demo)",
    "Placeholder Broadband (demo)",
]


def is_demo_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in DEMO_NETWORKS)


def demo_geo(ip: str) -> dict:
    """Deterministic fake location for a documentation IP."""
    h = int(hashlib.sha256(ip.encode()).hexdigest(), 16)
    total = sum(WEIGHTS)
    pick, acc, chosen = h % total, 0, LOCATIONS[0]
    for candidate, w in zip(LOCATIONS, WEIGHTS, strict=True):
        acc += w
        if pick < acc:
            chosen = candidate
            break
    country, code, city, region, lat, lng = chosen
    jitter_lat = ((h >> 8) % 100 - 50) / 100
    jitter_lng = ((h >> 16) % 100 - 50) / 100
    return {
        "country": country,
        "country_code": code,
        "city": city,
        "region": region,
        "latitude": round(lat + jitter_lat, 4),
        "longitude": round(lng + jitter_lng, 4),
        "asn": 64496 + (h >> 24) % 16,
        "isp": ORGS[(h >> 32) % len(ORGS)],
        "geo_source": "demo",
    }
