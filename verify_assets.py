#!/usr/bin/env python3
"""Verify a staged draft release before it is published.

Every file in the local dist directories must exist in the draft release as
an uploaded asset with a matching SHA-256 digest. Run immediately before
un-drafting, so clients only ever see complete generations. Exits non-zero
with a precise diagnosis on any mismatch. No credentials required.
"""

import hashlib
import pathlib
import sys


def verify(assets_path: pathlib.Path, dist_dirs) -> int:
    expected = {
        p.name: ("sha256:" + hashlib.sha256(p.read_bytes()).hexdigest(), "uploaded")
        for d in dist_dirs
        for p in pathlib.Path(d).iterdir()
        if p.is_file()
    }
    actual = {}
    for line in assets_path.read_text().splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 3:
            raise SystemExit(f"Malformed asset inventory line: {line!r}")
        name, digest, state = parts
        if name in actual:
            raise SystemExit(f"Duplicate asset in draft release: {name}")
        actual[name] = (digest, state)
    if expected == actual:
        print(f"verify_assets: {len(expected)} assets verified")
        return 0
    missing = sorted(set(expected) - set(actual))
    unexpected = sorted(set(actual) - set(expected))
    wrong = sorted(
        name for name in set(expected) & set(actual) if expected[name] != actual[name]
    )
    details = []
    if missing:
        details.append(f"missing: {missing}")
    if unexpected:
        details.append(f"unexpected: {unexpected}")
    if wrong:
        details.append(f"wrong digest/state: {wrong}")
    raise SystemExit("Draft inventory or digest mismatch" + ("; " + "; ".join(details) if details else ""))


def main(argv):
    if len(argv) < 3:
        raise SystemExit("usage: verify_assets.py ASSETS_TSV DIST_DIR [DIST_DIR...]")
    verify(pathlib.Path(argv[1]), argv[2:])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))