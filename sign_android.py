#!/usr/bin/env python3
"""Sign additive Android assets (dist-android/) using the same ECDSA P-256 key and version as dist/manifest.json."""

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

ANDROID_INVENTORY = {
    "netcat-geosite.dat",
    "netcat-geosite.dat.sha256",
    "netcat-ip.dat.sha256",
    "ru-domain.json",
    "ru-domain.srs",
    "ru-ip.json",
    "ru-ip.srs",
    "happ-routing-template.json",
    "incy-autorouting.json",
}
SHARED_REFS = ("netcat-ip.dat", "netcat-ru.dat", "ru.srs", "ads.srs", "malware.srs")

# Plausibility window for a release version parsed as a UTC timestamp.
EPOCH_MIN = 1577836800  # 2020-01-01T00:00:00Z
EPOCH_MAX = 4102444800  # 2100-01-01T00:00:00Z


def release_epoch(version) -> int | None:
    """Unix timestamp encoded by a release version (YYYYMMDDHHMMSS, UTC).

    Returns None for versions that do not parse as a plausible UTC timestamp
    (legacy or synthetic versions such as 1 or 202612312203), so finalize_incy
    stays backward compatible and only real releases carry LastUpdated."""
    text = str(version)
    if not re.fullmatch(r"[0-9]{14}", text):
        return None
    try:
        moment = datetime.strptime(text, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    epoch = int(moment.timestamp())
    return epoch if EPOCH_MIN <= epoch <= EPOCH_MAX else None


def finalize_incy(dist, adist, version, base):
    path = adist / "incy-autorouting.json"
    cfg = json.loads(path.read_bytes())
    if (path.is_symlink() or cfg["Name"] != "NetCat RU Direct" or
            cfg["DomainStrategy"] != "IPOnDemand" or cfg["RouteOrder"] != "direct-block-proxy" or
            cfg["ProxySites"] or cfg["ProxyIp"] or cfg["GlobalProxy"] != "true" or
            not {"geoip:netcat-ru", "100.64.0.0/10", "127.0.0.0/8", "::1/128"} <= set(cfg["DirectIp"])):
        raise ValueError("INCY policy mismatch")
    for field, root, name in (("Geositeurl", adist, "netcat-geosite.dat"), ("Geoipurl", dist, "netcat-ip.dat")):
        data = (root / name).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if len(data) < 100000 or b"NETCAT-RU" not in data or (adist / (name + ".sha256")).read_text().strip() != digest:
            raise ValueError("Bad DAT or sidecar")
        if field == "Geoipurl" and base[name] != {"size": len(data), "sha256": digest}:
            raise ValueError("Shared DAT mismatch")
        cfg[field] = f"https://github.com/akapustyanik/NetCat-Geo/releases/download/ru-{version}/{name}"
    # INCY docs (docs.incy.cc/routing): LastUpdated is a documented profile field
    # ("Unix timestamp. Controls forced geo file updates on first save or when
    # updating the profile with a newer timestamp"). Pinned DAT URLs are immutable
    # per release, so the geo refresh must be signalled by a monotonic freshness
    # marker: every real release bumps it, which makes the client re-check (and
    # re-download changed files via the .sha256 sidecars) on its autorouting
    # profile update instead of staying frozen at the import-time release.
    epoch = release_epoch(version)
    if epoch is not None:
        cfg["LastUpdated"] = str(epoch)
    path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    dist = Path("dist")
    adist = Path("dist-android")
    if {p.name for p in adist.iterdir()} != ANDROID_INVENTORY:
        raise ValueError(f"Unexpected Android inventory: {sorted(p.name for p in adist.iterdir())}")

    # Anchor version to dist/manifest.json so both manifests share one atomic release version
    base_manifest = json.loads((dist / "manifest.json").read_text(encoding="utf-8"))
    base_payload = json.loads(base_manifest["payload"] and base64.b64decode(base_manifest["payload"]))
    version = int(base_payload["version"])
    expiry = base_payload["expiresUtc"]
    finalize_incy(dist, adist, version, base_payload["files"])

    files = {}
    for name in sorted(ANDROID_INVENTORY):
        path = adist / name
        if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size < 64_000_000:
            raise ValueError(name)
        data = path.read_bytes()
        if any(m in data for m in (b"PRIVATE KEY-----", b"github_pat_", b"ghp_", b"vless://", b"vmess://", b"ssh-ed25519 ")):
            raise ValueError("Unexpected credential in " + name)
        files[name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    # Include shared asset hashes from base manifest so Android verifiers can verify everything from one manifest
    for ref in SHARED_REFS:
        files[ref] = base_payload["files"][ref]

    payload = json.dumps(
        {
            "schema": 1,
            "kind": "netcat-geo-android",
            "version": version,
            "expiresUtc": expiry,
            "files": files,
            "geosite": files["netcat-geosite.dat"],
            "geoip": files["netcat-ip.dat"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    private = serialization.load_pem_private_key(os.environ.pop("GEO_SIGNING_KEY").encode(), password=None)
    expected = serialization.load_der_public_key(base64.b64decode(Path("public-key.txt").read_text()))
    if not isinstance(expected.curve, ec.SECP256R1):
        raise ValueError("Expected P-256")
    der = private.sign(payload, ec.ECDSA(hashes.SHA256()))
    expected.verify(der, payload, ec.ECDSA(hashes.SHA256()))
    signature = b"".join(v.to_bytes(32, "big") for v in utils.decode_dss_signature(der))
    manifest = {
        "payload": base64.b64encode(payload).decode("ascii"),
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    (adist / "manifest-android.json").write_text(json.dumps(manifest) + "\n", encoding="utf-8")
    print(f"OK manifest-android.json version={version} files={len(files)}")


if __name__ == "__main__":
    main()
