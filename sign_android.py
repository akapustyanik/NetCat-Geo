#!/usr/bin/env python3
"""Sign additive Android assets (dist-android/) using the same ECDSA P-256 key and version as dist/manifest.json."""

import base64
import hashlib
import json
import os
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
