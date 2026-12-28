import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as Timeout

import requests
from dotenv import load_dotenv

import store

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

CACHE_SECONDS = 6 * 3600
REQUEST_HEADERS = {"User-Agent": "IPAddress_Lookup/2.0 (hobby project)"}

QUOTAS = {"virustotal": [(4, 60), (500, 86400)], "geo": [(45, 60)]}
_call_times = {} 
_quota_lock = threading.Lock()  


def get_api_key(name):
    api_key = os.getenv(name, "").strip()
    return "" if api_key.startswith("your_") else api_key


class Unavailable(Exception):
    """Raised when a service cannot be reached or has no data for this address."""


def _reserve_quota(source):
    """Records one call, or raises Unavailable if the free limit is already used up."""
    with _quota_lock:
        now = time.time()
        # Forget calls older than one day (86400 seconds).
        recent_calls = [called_at for called_at in _call_times.get(source, []) if now - called_at < 86400]
        for max_calls, window_seconds in QUOTAS.get(source, []):
            if sum(now - called_at < window_seconds for called_at in recent_calls) >= max_calls:
                raise Unavailable("free limit reached, try again later")
        recent_calls.append(now)
        _call_times[source] = recent_calls


def _fetch_json(source, url, **kwargs):
    """Calls a service and returns its JSON reply. Returns None if it has no record (404)."""
    _reserve_quota(source)
    kwargs["headers"] = {**REQUEST_HEADERS, **kwargs.get("headers", {})}
    try:
        response = requests.get(url, timeout=10, **kwargs)
    except requests.RequestException:
        raise Unavailable("could not connect")
    if response.status_code == 404:
        return None
    if response.status_code == 429:
        raise Unavailable("free limit reached, try again later")
    if response.status_code in (401, 403):
        raise Unavailable("API key was rejected")
    if not response.ok:
        raise Unavailable(f"HTTP {response.status_code}")
    try:
        return response.json()
    except ValueError:
        raise Unavailable("unreadable reply")


def geolocation(ip):
    """Country, city, map position and internet provider, from ip-api.com."""
    reply = _fetch_json("geo", f"http://ip-api.com/json/{ip}",
                        params={"fields": "status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as"})
    if not reply or reply.get("status") != "success":
        raise Unavailable("no location found")
    return {"country": reply.get("country"), "countryCode": reply.get("countryCode"),
            "region": reply.get("regionName"), "city": reply.get("city"),
            "latitude": reply.get("lat"), "longitude": reply.get("lon"), "timezone": reply.get("timezone"),
            "isp": reply.get("isp") or reply.get("org"), "asn": reply.get("as")}


def abuseipdb(ip):
    """Abuse reports from the last 90 days, from AbuseIPDB."""
    reply = _fetch_json("abuseipdb", "https://api.abuseipdb.com/api/v2/check",
                        headers={"Key": get_api_key("ABUSEIPDB_API_KEY"), "Accept": "application/json"},
                        params={"ipAddress": ip, "maxAgeInDays": 90})
    record = (reply or {}).get("data")
    if not record:
        raise Unavailable("no data returned")
    wanted_fields = ["abuseConfidenceScore", "usageType", "isp", "domain", "hostnames", "isTor",
                     "isWhitelisted", "totalReports", "numDistinctUsers", "lastReportedAt"]
    return {field: record.get(field) for field in wanted_fields}


def virustotal(ip):
    """Security vendor opinions, network range and last certificate, from VirusTotal."""
    reply = _fetch_json("virustotal", f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                        headers={"x-apikey": get_api_key("VIRUSTOTAL_API_KEY")})
    if reply is None:
        return {"found": False}
    attributes = reply.get("data", {}).get("attributes", {})
    # Count the vendors that gave an opinion; timeouts and failures are left out.
    opinions = {vendor: result for vendor, result in (attributes.get("last_analysis_results") or {}).items()
                if result.get("category") in ("harmless", "undetected", "suspicious", "malicious")}
    # Only vendors that flag the address are kept. Clean ones are never listed.
    flagged = sorted(
        ({"vendor": vendor, "category": result.get("category"), "result": result.get("result")}
         for vendor, result in opinions.items() if result.get("category") in ("malicious", "suspicious")),
        # "malicious" first, then alphabetical by vendor name.
        key=lambda entry: (entry["category"] != "malicious", entry["vendor"].lower()))
    return {"found": True, "flagged": flagged, "total": len(opinions),
            "malicious": sum(entry["category"] == "malicious" for entry in flagged),
            "network": attributes.get("network"), "asn": attributes.get("asn"), "owner": attributes.get("as_owner"),
            "lastAnalysis": attributes.get("last_analysis_date"), "jarm": attributes.get("jarm"),
            "certificate": _summarize_certificate(attributes.get("last_https_certificate"),
                                                  attributes.get("last_https_certificate_date"))}


def _summarize_certificate(cert, last_seen):
    """Picks the useful parts of a certificate. The full one is kept under "raw"."""
    if not cert:
        return None
    subject, issuer, validity = cert.get("subject") or {}, cert.get("issuer") or {}, cert.get("validity") or {}
    names = (cert.get("extensions") or {}).get("subject_alternative_name") or []
    return {"subject": subject.get("CN") or subject.get("O"),
            "issuer": ", ".join(part for part in (issuer.get("O"), issuer.get("CN")) if part),
            "validFrom": validity.get("not_before"), "validTo": validity.get("not_after"),
            "names": [str(alt_name) for alt_name in names[:20]], "nameCount": len(names),
            "raw": cert, "sha256": cert.get("thumbprint_sha256"), "serial": cert.get("serial_number"), "lastSeen": last_seen}


def internetdb(ip):
    """Open ports and known weaknesses, from Shodan InternetDB."""
    record = _fetch_json("internetdb", f"https://internetdb.shodan.io/{ip}")
    if record is None:
        return {"ports": [], "vulns": [], "hostnames": [], "tags": []}
    return {field: record.get(field, []) for field in ("ports", "vulns", "hostnames", "tags")}


def rdap(ip):
    """Who the address range is registered to (RDAP is the modern WHOIS)."""
    record = _fetch_json("rdap", f"https://rdap.org/ip/{ip}", headers={"Accept": "application/rdap+json"})
    if not record:
        raise Unavailable("no registration record")
    return {"networkName": record.get("name"), "handle": record.get("handle"), "country": record.get("country"),
            "start": record.get("startAddress"), "end": record.get("endAddress")}


_dns_pool = ThreadPoolExecutor(max_workers=4)


def reverse_dns(ip):
    """The host name that belongs to the address, if it has one. Waits at most 4 seconds."""
    try:
        return {"hostname": _dns_pool.submit(socket.gethostbyaddr, ip).result(timeout=4)[0]}
    except (socket.herror, socket.gaierror):
        return {"hostname": None}
    except (Timeout, OSError):
        raise Unavailable("lookup timed out")


# short name -> (label shown to the user, function that fetches it, API key it needs)
SOURCES = {
    "geo": ("Geolocation", geolocation, None),
    "abuseipdb": ("AbuseIPDB", abuseipdb, "ABUSEIPDB_API_KEY"),
    "virustotal": ("VirusTotal", virustotal, "VIRUSTOTAL_API_KEY"),
    "internetdb": ("Shodan InternetDB", internetdb, None),
    "rdap": ("RDAP", rdap, None),
    "dns": ("Reverse DNS", reverse_dns, None),
}


def lookup(name, ip):
    """Returns (data, warning). Only successful answers are cached."""
    label, fetch, api_key_name = SOURCES[name]
    cache_key = f"{name}:{ip}"
    cached = store.cache_get(cache_key, CACHE_SECONDS)
    if cached is not None:
        return cached, None
    if api_key_name and not get_api_key(api_key_name):
        return None, f"{label} not checked: add {api_key_name} to backend/.env"
    try:
        data = fetch(ip)
    except Unavailable as error:
        return None, f"{label} not checked: {error}"
    store.cache_put(cache_key, data)
    return data, None


def lookup_many(names, ip):
    """Asks several services at the same time. Returns (data by name, list of warnings)."""
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        results = dict(zip(names, pool.map(lambda name: lookup(name, ip), names)))
    data_by_name = {name: data for name, (data, _) in results.items() if data is not None}
    warnings = [warning for _, warning in results.values() if warning]
    return data_by_name, warnings
