"""Lightweight GeoIP enrichment — maps IPs to approximate locations."""
import ipaddress
from typing import Optional


# Known IP ranges → country/city (simplified for demo)
# In production, use MaxMind GeoIP2 database
GEO_RANGES = [
    # US ranges
    ("8.0.0.0", "8.255.255.255", "United States", "Various", 38.0, -97.0),
    ("13.0.0.0", "13.255.255.255", "United States", "Various", 38.0, -97.0),
    ("18.0.0.0", "18.255.255.255", "United States", "Various", 38.0, -97.0),
    ("34.0.0.0", "34.255.255.255", "United States", "Various", 38.0, -97.0),
    ("44.0.0.0", "44.255.255.255", "United States", "Various", 38.0, -97.0),
    ("52.0.0.0", "52.255.255.255", "United States", "Various", 38.0, -97.0),
    ("104.0.0.0", "104.255.255.255", "United States", "Various", 38.0, -97.0),
    # Russia
    ("77.88.0.0", "77.88.255.255", "Russia", "Moscow", 55.75, 37.62),
    ("95.108.0.0", "95.108.255.255", "Russia", "Moscow", 55.75, 37.62),
    ("185.220.0.0", "185.220.255.255", "Russia", "Moscow", 55.75, 37.62),
    # China
    ("1.0.0.0", "1.255.255.255", "China", "Beijing", 39.90, 116.40),
    ("14.0.0.0", "14.255.255.255", "China", "Beijing", 39.90, 116.40),
    ("101.0.0.0", "101.255.255.255", "China", "Beijing", 39.90, 116.40),
    # Germany
    ("2.0.0.0", "2.255.255.255", "Germany", "Frankfurt", 50.11, 8.68),
    ("5.0.0.0", "5.255.255.255", "Germany", "Frankfurt", 50.11, 8.68),
    # UK
    ("212.0.0.0", "212.255.255.255", "United Kingdom", "London", 51.51, -0.13),
    ("81.0.0.0", "81.255.255.255", "United Kingdom", "London", 51.51, -0.13),
    # India
    ("103.0.0.0", "103.255.255.255", "India", "Mumbai", 19.08, 72.88),
    ("106.0.0.0", "106.255.255.255", "India", "Delhi", 28.61, 77.21),
    # Brazil
    ("177.0.0.0", "177.255.255.255", "Brazil", "Sao Paulo", -23.55, -46.63),
    ("187.0.0.0", "187.255.255.255", "Brazil", "Sao Paulo", -23.55, -46.63),
    # Japan
    ("126.0.0.0", "126.255.255.255", "Japan", "Tokyo", 35.68, 139.69),
    ("210.0.0.0", "210.255.255.255", "Japan", "Tokyo", 35.68, 139.69),
    # Netherlands
    ("82.0.0.0", "82.255.255.255", "Netherlands", "Amsterdam", 52.37, 4.90),
    # France
    ("90.0.0.0", "90.255.255.255", "France", "Paris", 48.86, 2.35),
    # Private/internal ranges → "Internal Network"
    ("10.0.0.0", "10.255.255.255", "Internal", "Private Network", 0, 0),
    ("172.16.0.0", "172.31.255.255", "Internal", "Private Network", 0, 0),
    ("192.168.0.0", "192.168.255.255", "Internal", "Private Network", 0, 0),
]


def _ip_to_int(ip: str) -> int:
    """Convert IP string to integer."""
    parts = ip.split(".")
    return (int(parts[0]) << 24) + (int(parts[1]) << 16) + (int(parts[2]) << 8) + int(parts[3])


def lookup(ip: str) -> Optional[dict]:
    """Look up approximate location for an IP address.

    Returns dict with country, city, lat, lon or None if not found.
    """
    if not ip:
        return None

    try:
        ip_int = _ip_to_int(ip)
    except (ValueError, IndexError):
        return None

    for start_ip, end_ip, country, city, lat, lon in GEO_RANGES:
        if _ip_to_int(start_ip) <= ip_int <= _ip_to_int(end_ip):
            return {"country": country, "city": city, "lat": lat, "lon": lon}

    return None


def enrich_event(event_dict: dict) -> dict:
    """Add GeoIP data to an event dict."""
    source_ip = event_dict.get("source_ip") or event_dict.get("src_ip")
    if source_ip:
        geo = lookup(source_ip)
        if geo:
            event_dict["geo_country"] = geo["country"]
            event_dict["geo_city"] = geo["city"]
            event_dict["geo_lat"] = geo["lat"]
            event_dict["geo_lon"] = geo["lon"]
    return event_dict
