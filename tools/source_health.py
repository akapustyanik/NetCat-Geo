#!/usr/bin/env python3
"""Check every NetCat-Geo upstream source from the current environment.

Designed to run from GitHub Actions (source-check workflow) but works
locally too. Prints a per-source report and exits non-zero when a REQUIRED
source is unavailable, so outages are visible early. The unauthenticated
GitHub API probe is informational only: a 403 rate limit there is expected
on shared runner IPs and is covered by GITHUB_TOKEN plus the redirect
fallback. Credentials are never printed.
"""

import json
import os
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "producer"))

import build  # noqa: E402

API_URL = "https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest"
SING_BOX_URL = (
    "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/"
    "sing-box-1.14.4-linux-amd64.tar.gz"
)
RIPE = "https://stat.ripe.net/data/{}/data.json?resource=AS47541"
W1ZARDZ = (
    "https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/master/"
)

REQUIRED_SOURCES = [
    ("w1zardz 00-vk", W1ZARDZ + "data/services/00-vk.json", 400000),
    ("w1zardz 20-gov", W1ZARDZ + "data/services/20-gov.json", 400000),
    ("w1zardz 30-banks", W1ZARDZ + "data/services/30-banks.json", 400000),
    ("w1zardz ru-direct-domains", W1ZARDZ + "dist/ru-direct-domains.txt", 1000000),
    ("HaGeZi TIF", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt", 7500000),
    ("RIPEstat as-overview", RIPE.format("as-overview"), 2500000),
    ("RIPEstat announced-prefixes", RIPE.format("announced-prefixes"), 2500000),
    ("sing-box compiler", SING_BOX_URL, 90000000),
]


def probe_unauthenticated_api():
    """Informational: exact status, rate-limit headers and body of the API call
    that failed in run 53115628482. No retries, no credentials."""
    print("[probe] unauthenticated api.github.com (informational):")
    resp = build.curl_attempt(API_URL, limit=4000000, max_time=30, token=None)
    print(f"  curl exit={resp.exit_code} http={resp.code}")
    for key in sorted(resp.headers):
        if key.startswith(("x-ratelimit", "retry-after")):
            print(f"  {key}: {resp.headers[key]}")
    if resp.body:
        print(f"  body: {resp.body[:200].decode('utf-8', 'replace')}")
    return resp.code


def main():
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or None
    print(f"[health] GITHUB_TOKEN present: {bool(token)} (sent to api.github.com only)")
    failures = []

    probe_unauthenticated_api()

    if token:
        try:
            rel = build.fetch_json(API_URL, 4000000, token=token, max_time=30, attempts=2)
            print(f"[probe] authenticated API OK, latest tag {rel['tag_name']}")
        except Exception as exc:
            failures.append(f"authenticated GitHub API: {exc!r}")

    try:
        with tempfile.TemporaryDirectory() as td:
            info = build.download(Path(td), token)
            sizes = {n: (Path(td) / n).stat().st_size for n in ("geoip.dat", "geosite.dat")}
        print(f"[probe] geoip/geosite download OK via {info['via']} tag {info['tag']} {sizes}")
    except Exception as exc:
        failures.append(f"geoip/geosite download (API+fallback): {exc!r}")

    for name, url, limit in REQUIRED_SOURCES:
        try:
            start = time.time()
            data = build.fetch(url, limit, token=token, attempts=2, max_time=300)
            print(f"[probe] {name}: OK {len(data)} bytes in {time.time() - start:.1f}s")
        except Exception as exc:
            failures.append(f"{name}: {exc!r}")

    repo = os.environ.get("GITHUB_REPOSITORY") or "akapustyanik/NetCat-Geo"
    try:
        meta = json.loads(
            build.fetch(f"https://github.com/{repo}/releases/latest/download/metadata.json",
                        4000000, max_time=60, attempts=2)
        )
        print(f"[probe] previous release baseline: {meta.get('release')} (informational)")
    except Exception as exc:
        print(f"[probe] previous release baseline unavailable (informational): {exc!r}")

    if failures:
        print("[health] FAILED sources:")
        for item in failures:
            print("  - " + item)
        return 1
    print("[health] all required sources OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())