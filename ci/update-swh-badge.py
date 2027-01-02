#!/usr/bin/env python3
"""Refresh the Software Heritage SWHID badge in the READMEs.

Asks the Software Heritage API for the newest archived snapshot of this
repository and rewrites the block between the swh-badge markers in
README.md and README.it.md. Nothing is written by hand: when Software
Heritage archives a new snapshot, the next run picks it up. If the
repository has not been archived yet, or the API cannot be reached, the
files are left unchanged.
"""
import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ORIGIN = "https://github.com/Francy2009/Ratchet-USB"
API = "https://archive.softwareheritage.org/api/1"
WEB = "https://archive.softwareheritage.org"
FILES = ("README.md", "README.it.md")
BLOCK = re.compile(r"(<!-- swh-badge:start -->\n).*?(<!-- swh-badge:end -->)", re.S)


def latest_snapshot(attempts=3, delay=30):
    """Return the newest snapshot id, or None if there is nothing to use.

    Network hiccups on the Software Heritage side (timeouts, 429, 5xx) are
    retried; if they persist, the run ends green with a warning, because
    the badge simply stays as it is until the next scheduled run.
    """
    url = f"{API}/origin/{ORIGIN}/visit/latest/?require_snapshot=true"
    req = urllib.request.Request(url, headers={
        "Accept": "application/json",
        "User-Agent": f"Ratchet-USB README badge updater (+{ORIGIN})",
    })
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp).get("snapshot")
        except urllib.error.HTTPError as err:
            if err.code == 404:
                print("Not archived on Software Heritage yet; nothing to update.")
                return None
            if err.code != 429 and err.code < 500:
                raise
            problem = f"HTTP {err.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError,
                http.client.IncompleteRead) as err:
            problem = str(getattr(err, "reason", err))
        print(f"Attempt {attempt}/{attempts} failed: {problem}")
        if attempt < attempts:
            time.sleep(delay * attempt)
    print(f"::warning::Software Heritage unreachable ({problem}); "
          "badge left unchanged until the next run.")
    return None


def main():
    snp = latest_snapshot()
    if not snp:
        return 0
    swhid = f"swh:1:snp:{snp}"
    print(f"Latest snapshot: {swhid}")
    badge = (f"[![SWHID]({WEB}/badge/{swhid}/)]"
             f"({WEB}/{swhid};origin={ORIGIN})\n")
    root = Path(__file__).resolve().parent.parent
    for name in FILES:
        path = root / name
        text = path.read_text(encoding="utf-8")
        new, n = BLOCK.subn(lambda m: m.group(1) + badge + m.group(2), text)
        if n != 1:
            print(f"{name}: swh-badge markers not found", file=sys.stderr)
            return 1
        if new != text:
            path.write_text(new, encoding="utf-8")
            print(f"{name}: updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
