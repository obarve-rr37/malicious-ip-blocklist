# malicious-ip-blocklist

An IPv4 blocklist that updates itself. Every 6 hours a GitHub Actions job
fetches several public threat-intelligence feeds, merges them and commits the
result to [`blocklist.txt`](blocklist.txt).

**Raw list:** https://raw.githubusercontent.com/obarve-rr37/malicious-ip-blocklist/main/blocklist.txt

## Sources

| Source | What it lists |
|---|---|
| [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt) | Compromised hosts |
| [Feodo Tracker](https://feodotracker.abuse.ch/) (abuse.ch) | Botnet command-and-control (C2) servers |
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | Hijacked netblocks and netblocks run by criminals |
| [CI Army](https://cinsscore.com/) | IPs with a poor CINS reputation score |
| [IPsum](https://github.com/stamparm/ipsum) (level 3) | IPs that appear on at least 3 of 30+ public blocklists |
| [GreenSnow](https://greensnow.co/) | Scanners and brute-force attackers |
| [Binary Defense](https://www.binarydefense.com/banlist.txt) | Curated list of attackers |
| [AbuseIPDB](https://www.abuseipdb.com/) | IPs reported at ≥ 90% confidence. Used only when the `ABUSEIPDB_KEY` secret is set |

The `# Sources` line in the file header lists the feeds that actually
succeeded in that run.

## Format

The file is plain text with one entry per line. Each entry is a single IPv4
address (`203.0.113.7`) or a CIDR range (`198.51.100.0/24`). Lines that start
with `#` are comments.

The script:

- checks every entry with Python's `ipaddress` module and drops malformed
  entries, IPv6 entries and non-public ranges (private, loopback, reserved,
  multicast);
- merges overlapping and adjacent ranges, and drops single IPs that a listed
  range already covers.

## How the list is protected against feed outages

The script does not overwrite `blocklist.txt` and exits with an error when
either of these is true:

- every source failed, or
- the new list covers less than 50% of the addresses in the current list (set
  the threshold with `MIN_RATIO`).

The workflow run then shows as failed, and the previous list stays published.

## Running locally

```bash
pip install -r requirements.txt
ABUSEIPDB_KEY=...  python ip_scraper.py   # the key is optional
```

## Caveats

- These are third-party feeds and can contain false positives, including
  addresses at cloud and hosting providers. Test before you block in
  production.
- Each feed has its own terms of use. Check them before you use the list
  commercially or redistribute it.
