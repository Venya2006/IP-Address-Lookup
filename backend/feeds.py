import ipaddress
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

import store

REFRESH_SECONDS = 24 * 3600    # download each list again after one day
RETRY_AFTER_SECONDS = 15 * 60  # wait this long after a failed download
REQUEST_HEADERS = {"User-Agent": "IPAddress_Lookup/2.0 (hobby project)"}


# Each downloader below returns a list of [address or range, extra details].


def _download(url):
    response = requests.get(url, headers=REQUEST_HEADERS, timeout=20)
    response.raise_for_status()
    return response


def _tor():
    exit_list = _download("https://check.torproject.org/torbulkexitlist").text
    return [[line.strip(), {}] for line in exit_list.splitlines() if line.strip()]


def _spamhaus():
    entries = []
    for url in ("https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"):
        for line in _download(url).text.splitlines():  # one JSON object per line
            row = json.loads(line) if line.strip() else {}
            if row.get("cidr"):
                entries.append([row["cidr"], {"ref": row.get("sblid")}])
    return entries


def _feodo():
    rows = _download("https://feodotracker.abuse.ch/downloads/ipblocklist.json").json()
    detail_fields = ("malware", "status", "port", "last_online")
    return [[row["ip_address"], {field: row.get(field) for field in detail_fields}] for row in rows]

# short name -> (label shown to the user, downloader function)
FEEDS = {
    "tor": ("Tor exit nodes", _tor),
    "spamhaus": ("Spamhaus DROP", _spamhaus),
    "feodo": ("Feodo Tracker", _feodo),
}


_loaded_lists = {}  # name -> (fetched_at, table made by _index)
_failed_at = {}     # name -> time of the last failed download
_download_locks = {name: threading.Lock() for name in FEEDS}  # stops double downloads


def _index(entries):
    """Groups ranges by (IP version, prefix length) so that searching them is fast."""
    table = {}
    for cidr, details in entries:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue  # skip a bad line instead of losing the whole list
        group = table.setdefault((network.version, network.prefixlen), {})
        group[int(network.network_address)] = details
    return table


def _load(name):
    """Returns (table or None, fetched_at). A stale copy is used if a refresh fails."""
    with _download_locks[name]:
        now = time.time()

        # 1. A fresh copy already in memory.
        in_memory = _loaded_lists.get(name)
        if in_memory and now - in_memory[0] < REFRESH_SECONDS:
            return in_memory[1], in_memory[0]

        # 2. A fresh copy in the database, otherwise 3. download it.
        saved = store.cache_get(f"feed:{name}", 10 * 365 * 24 * 3600)  # accept any age here
        if saved and now - saved["at"] < REFRESH_SECONDS:
            _loaded_lists[name] = (saved["at"], _index(saved["entries"]))
        elif now - _failed_at.get(name, 0) > RETRY_AFTER_SECONDS:
            try:
                download_list = FEEDS[name][1]
                entries = download_list()
                if not entries and name != "feodo":  # Feodo can legitimately be empty
                    raise ValueError("list was empty")
                store.cache_put(f"feed:{name}", {"at": now, "entries": entries})
                _loaded_lists[name] = (now, _index(entries))
            except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
                _failed_at[name] = now

        # 4. The download failed: fall back to the old saved copy.
        if name not in _loaded_lists and saved:
            _loaded_lists[name] = (saved["at"], _index(saved["entries"]))
        in_memory = _loaded_lists.get(name)
        return (in_memory[1], in_memory[0]) if in_memory else (None, None)


def _match(table, address):
    """The details of the range that contains this address, or None."""
    total_bits = address.max_prefixlen  # 32 for IPv4, 128 for IPv6
    for (version, prefix_length), networks in table.items():
        if version == address.version:
            # Set the host bits to zero to get the start of the range.
            host_bits = total_bits - prefix_length
            network_start = int(address) >> host_bits << host_bits
            if network_start in networks:
                return networks[network_start]
    return None


def check(ip):
    """{'hits': {name: info}, 'unavailable': [labels], 'stale': [labels]}"""
    address = ipaddress.ip_address(ip)
    hits, unavailable, stale = {}, [], []
    with ThreadPoolExecutor(max_workers=len(FEEDS)) as pool:
        loaded = dict(zip(FEEDS, pool.map(_load, FEEDS)))
    for name, (label, _) in FEEDS.items():
        table, fetched_at = loaded[name]
        if table is None:
            unavailable.append(label)
            continue
        if time.time() - fetched_at > 2 * REFRESH_SECONDS:
            stale.append(label)
        details = _match(table, address)
        if details is not None:
            hits[name] = details
    return {"hits": hits, "unavailable": unavailable, "stale": stale}
