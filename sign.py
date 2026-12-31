"""Sign only the reviewed release inventory. Run on a separate clean runner."""
import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

INVENTORY = set("""
ru.json ru.srs netcat-ru.dat netcat-ip.dat ru-domains.txt ru-ipv4.txt ru-ipv6.txt
vk-ipv4.txt vk-ipv6.txt vk-max-extended.txt ru-government-extended.txt ru-banks-extended.txt
ads.json ads.srs malware.json malware.srs block.json block.srs netcat.dat metadata.json
""".split())


def inspect(directory):
    if {p.name for p in directory.iterdir()} != INVENTORY:
        raise ValueError("Unexpected release inventory")
    files = {}
    for name in sorted(INVENTORY):
        path = directory / name
        if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size < 64_000_000:
            raise ValueError(name)
        data = path.read_bytes()
        files[name] = dict(size=len(data), sha256=hashlib.sha256(data).hexdigest())
        if any(marker in data for marker in (b"PRIVATE KEY-----", b"github_pat_", b"ghp_", b"vless://", b"vmess://", b"ssh-ed25519 ")):
            raise ValueError("Unexpected credential in " + name)
    ru = json.loads((directory / "ru.json").read_bytes())
    if ru["version"] != 3 or [list(r) for r in ru["rules"]] != [["domain_suffix"], ["domain"], ["ip_cidr"]]:
        raise ValueError("Unexpected rules")
    suffixes, exact, cidrs = [next(iter(r.values())) for r in ru["rules"]]
    if not (4300 <= len(suffixes) <= 12000 and 100 <= len(exact) <= 1000 and 15000 <= len(cidrs) <= 50000):
        raise ValueError("Unexpected counts")
    if not set("ru su xn--p1ai vk.com max.ru gosuslugi.ru pally.info".split()) <= set(suffixes):
        raise ValueError("Missing controls")
    if set("com net org google.com github.com doubleclick.net store.steampowered.com".split()).intersection(suffixes + exact):
        raise ValueError("Unexpected controls")
    expected = {"domain:" + name for name in suffixes} | {"full:" + name for name in exact}
    if expected != set((directory / "ru-domains.txt").read_text().splitlines()):
        raise ValueError("Domain exports disagree")
    return files


def main():
    directory = Path("dist")
    files = inspect(directory)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    version = int(now.strftime("%Y%m%d%H%M%S"))
    expiry = (now + timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = json.dumps(dict(schema=1, version=version, expiresUtc=expiry,
                              files=files, **files["ru.json"]), sort_keys=True, separators=(",", ":")).encode()
    private = serialization.load_pem_private_key(os.environ.pop("GEO_SIGNING_KEY").encode(), password=None)
    expected = serialization.load_der_public_key(base64.b64decode(Path("public-key.txt").read_text()))
    if not isinstance(expected.curve, ec.SECP256R1):
        raise ValueError("Expected P-256")
    der = private.sign(payload, ec.ECDSA(hashes.SHA256()))
    expected.verify(der, payload, ec.ECDSA(hashes.SHA256()))
    signature = b"".join(v.to_bytes(32, "big") for v in utils.decode_dss_signature(der))
    manifest = dict(payload=base64.b64encode(payload).decode(), signature=base64.b64encode(signature).decode())
    (directory / "manifest.json").write_text(json.dumps(manifest) + "\n")
    print(version)


if __name__ == "__main__":
    main()
