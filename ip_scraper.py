#!/usr/bin/env python3
"""Malicious IP scraper.

Fetches public threat-intel feeds, validates and merges the IPv4 entries,
and writes blocklist.txt. The GitHub Actions workflow commits the result.

Safety: if every source fails, or the new list is much smaller than the
current one, the script exits non-zero WITHOUT touching blocklist.txt, so a
feed outage can never wipe the published list.
"""

import ipaddress
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

# ── Config ────────────────────────────────────────────────────────────────────
ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "")
ABUSEIPDB_CONFIDENCE = 90
OUTPUT_FILE = Path(__file__).resolve().parent / "blocklist.txt"
REPO = os.environ.get("GITHUB_REPOSITORY", "obarve-rr37/malicious-ip-blocklist")
BRANCH = os.environ.get("BLOCKLIST_BRANCH", "main")

# Refuse to write if the new list has fewer than this fraction of the
# addresses in the current list (guards against partial feed outages).
MIN_RATIO = float(os.environ.get("MIN_RATIO", "0.5"))

USER_AGENT = "malicious-ip-blocklist-scraper/2.0"

# ── Feeds ─────────────────────────────────────────────────────────────────────
FEEDS = [
    {
        "name": "Emerging Threats",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    },
    {
        "name": "Feodo Tracker",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    },
    {
        "name": "Spamhaus DROP",
        "url": "https://www.spamhaus.org/drop/drop.txt",
    },
    {
        "name": "CI Army",
        "url": "https://cinsscore.com/list/ci-badguys.txt",
    },
    {
        # Aggregate of 30+ feeds; level 3 = IP appears on at least 3 of them.
        "name": "IPsum (level 3)",
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
    },
    {
        "name": "GreenSnow",
        "url": "https://blocklist.greensnow.co/greensnow.txt",
    },
    {
        "name": "Binary Defense",
        "url": "https://www.binarydefense.com/banlist.txt",
    },
]

Network = ipaddress.IPv4Network


# ── Parsing ───────────────────────────────────────────────────────────────────
def parse_entry(token: str) -> Network | None:
    """Return a public IPv4 network for an IP or CIDR token, else None.

    Rejects malformed addresses (e.g. 999.1.1.1, /99, leading zeros), IPv6,
    and anything that is not globally routable (private, loopback, reserved,
    multicast, ...), so the list can never block internal infrastructure.
    """
    try:
        net = ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None
    if net.version != 4 or not net.is_global:
        return None
    return net


def parse_lines(text: str) -> set[Network]:
    nets = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        # Some feeds append comments ("1.2.3.0/24 ; SBL123") — take the first field.
        net = parse_entry(line.split()[0])
        if net is not None:
            nets.add(net)
    return nets


# ── Fetchers ──────────────────────────────────────────────────────────────────
def fetch(name: str, url: str, **kwargs) -> set[Network] | None:
    """Fetch a plain-text list. Returns None on failure (distinct from empty)."""
    headers = {"User-Agent": USER_AGENT, **kwargs.pop("headers", {})}
    try:
        resp = requests.get(url, headers=headers, timeout=30, **kwargs)
        resp.raise_for_status()
    except requests.RequestException as e:
        print(f"  [WARN] {name} failed: {e}")
        return None
    nets = parse_lines(resp.text)
    if not nets:
        print(f"  [WARN] {name} returned no valid entries")
        return None
    print(f"  {name}: {len(nets)} entries")
    return nets


def fetch_abuseipdb() -> set[Network] | None:
    if not ABUSEIPDB_KEY:
        print("  AbuseIPDB: no key set, skipping")
        return None
    return fetch(
        f"AbuseIPDB (confidence >= {ABUSEIPDB_CONFIDENCE}%)",
        "https://api.abuseipdb.com/api/v2/blacklist",
        headers={"Key": ABUSEIPDB_KEY, "Accept": "text/plain"},
        params={"confidenceMinimum": ABUSEIPDB_CONFIDENCE},
    )


# ── Output ────────────────────────────────────────────────────────────────────
def address_count(nets) -> int:
    return sum(n.num_addresses for n in nets)


def read_existing(path: Path) -> list[Network]:
    if not path.exists():
        return []
    return list(parse_lines(path.read_text(encoding="utf-8")))


def format_entry(net: Network) -> str:
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def build_blocklist(nets: list[Network], sources: list[str]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header = [
        "# Malicious IP blocklist",
        f"# Auto-generated : {now}",
        f"# Total entries  : {len(nets)}",
        f"# Sources        : {', '.join(sources)}",
        f"# Raw feed URL   : https://raw.githubusercontent.com/{REPO}/{BRANCH}/blocklist.txt",
        "#",
    ]
    return "\n".join(header + [format_entry(n) for n in nets]) + "\n"


# ── Main ──────────────────────────────────────────────────────────────────────
def run() -> int:
    start = time.monotonic()
    print(f"[{datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}] Starting scrape...")

    collected: set[Network] = set()
    sources: list[str] = []

    for feed in FEEDS:
        nets = fetch(feed["name"], feed["url"])
        if nets is not None:
            collected |= nets
            sources.append(feed["name"])
        time.sleep(1)  # be polite between requests

    nets = fetch_abuseipdb()
    if nets is not None:
        collected |= nets
        sources.append("AbuseIPDB")

    if not sources:
        print("[ERROR] Every source failed; leaving blocklist.txt unchanged.")
        return 1

    # Merge overlapping/adjacent ranges and drop IPs already covered by a CIDR.
    merged = list(ipaddress.collapse_addresses(collected))
    print(f"  {len(collected)} unique entries -> {len(merged)} after merging ranges")

    old = read_existing(OUTPUT_FILE)
    old_addrs, new_addrs = address_count(old), address_count(merged)
    if old_addrs and new_addrs < old_addrs * MIN_RATIO:
        print(
            f"[ERROR] New list covers {new_addrs} addresses vs {old_addrs} now "
            f"(below {MIN_RATIO:.0%}); leaving blocklist.txt unchanged."
        )
        return 1

    OUTPUT_FILE.write_text(build_blocklist(merged, sources), encoding="utf-8", newline="\n")
    print(f"  Wrote {len(merged)} entries from {len(sources)} sources to {OUTPUT_FILE.name}")
    print(f"  Done in {time.monotonic() - start:.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(run())
