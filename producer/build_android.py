#!/usr/bin/env python3
"""Build additive Android client assets (Happ & Hiddify) from an existing dist/ directory.
Does not modify dist/ or manifest.json, preserving 100% compatibility with Windows NetCat and VPS.
"""

import argparse
import hashlib
import json
import subprocess as sp
import tarfile
import tempfile
from pathlib import Path

SING_BOX_URL = "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-amd64.tar.gz"
SING_BOX_SHA256 = "699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968"
REPO_LATEST = "https://github.com/akapustyanik/NetCat-Geo/releases/latest/download/"


def uint(n: int) -> bytes:
    return bytes([(n & 127) | 128]) + uint(n >> 7) if n >= 128 else bytes([n])


def msg(field_num: int, payload: bytes) -> bytes:
    return uint(field_num * 8 + 2) + uint(len(payload)) + payload


def encode_geosite_entry(tag: str, rules_list: list[dict]) -> bytes:
    """Encode a GeoSite protobuf message with separate type codes:
    0 = Plain (domain_keyword), 1 = Regex, 2 = RootDomain (domain_suffix), 3 = Full (domain).
    """
    type_map = {
        "domain_keyword": 0,
        "domain_regex": 1,
        "domain_suffix": 2,
        "domain": 3,
    }
    entries = []
    seen = set()
    for rule in rules_list:
        for key, values in rule.items():
            if key not in type_map:
                continue
            code = type_map[key]
            for val in values:
                item = (code, val)
                if item in seen:
                    continue
                seen.add(item)
                entries.append(msg(2, bytes([8, code]) + msg(2, val.encode("utf-8"))))
    return msg(1, msg(1, tag.upper().encode("utf-8")) + b"".join(entries))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ensure_sing_box(sb_path: Path | None, tmp: Path) -> Path:
    if sb_path and sb_path.exists():
        return sb_path
    archive = tmp / "sing-box.tar.gz"
    sp.run(
        ["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "3",
         "--connect-timeout", "7", "--max-time", "120", "--max-filesize", "90000000",
         "-o", str(archive), SING_BOX_URL],
        check=True,
    )
    if digest(archive) != SING_BOX_SHA256:
        raise ValueError("sing-box SHA-256 mismatch")
    name = "sing-box-1.14.4-linux-amd64"
    target = tmp / "sing-box"
    with tarfile.open(archive) as tar:
        m = tar.getmember(f"{name}/sing-box")
        target.write_bytes(tar.extractfile(m).read())
    target.chmod(0o700)
    return target


def build_android(dist_dir: Path, out_dir: Path, sb_path: Path | None = None) -> dict:
    ru = json.loads((dist_dir / "ru.json").read_text(encoding="utf-8"))
    ads = json.loads((dist_dir / "ads.json").read_text(encoding="utf-8"))
    malware = json.loads((dist_dir / "malware.json").read_text(encoding="utf-8"))
    meta = json.loads((dist_dir / "metadata.json").read_text(encoding="utf-8"))

    # Sanity check ru.json schema
    if ru.get("version") != 3 or [list(r) for r in ru.get("rules", [])] != [["domain_suffix"], ["domain"], ["ip_cidr"]]:
        raise ValueError("Unexpected ru.json schema")
    ru_suffix, ru_exact, ru_cidr = [next(iter(r.values())) for r in ru["rules"]]
    if not (4300 <= len(ru_suffix) <= 12000 and 100 <= len(ru_exact) <= 1000 and 15000 <= len(ru_cidr) <= 50000):
        raise ValueError("Unexpected ru.json counts")

    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Combined multi-tag Xray geosite file for Happ (NETCAT-RU, NETCAT-ADS, NETCAT-MALWARE)
    #    Keeps netcat-ru.dat, netcat-ip.dat, and netcat.dat completely unchanged.
    ru_domain_rules = [{"domain_suffix": ru_suffix}, {"domain": ru_exact}]
    blob = (
        encode_geosite_entry("NETCAT-RU", ru_domain_rules)
        + encode_geosite_entry("NETCAT-ADS", ads["rules"])
        + encode_geosite_entry("NETCAT-MALWARE", malware["rules"])
    )
    gs_path = out_dir / "netcat-geosite.dat"
    gs_path.write_bytes(blob)

    # 1b. Sidecar .sha256 files for INCY delta check & integrity verification (pure 64-char hex)
    gs_sha = digest(gs_path)
    (out_dir / "netcat-geosite.dat.sha256").write_text(gs_sha + "\n", encoding="ascii")
    ip_sha = digest(dist_dir / "netcat-ip.dat")
    (out_dir / "netcat-ip.dat.sha256").write_text(ip_sha + "\n", encoding="ascii")

    # 2. Split sing-box v3 domain and IP rule-sets (for Hiddify DNS rules and granular routing)
    ru_domain_json = out_dir / "ru-domain.json"
    ru_ip_json = out_dir / "ru-ip.json"
    ru_domain_json.write_text(json.dumps({"version": 3, "rules": ru_domain_rules}), encoding="utf-8")
    ru_ip_json.write_text(json.dumps({"version": 3, "rules": [{"ip_cidr": ru_cidr}]}), encoding="utf-8")

    with tempfile.TemporaryDirectory() as tmp:
        sb = ensure_sing_box(sb_path, Path(tmp))
        sp.run([str(sb), "rule-set", "compile", "--output", str(out_dir / "ru-domain.srs"), str(ru_domain_json)], check=True)
        sp.run([str(sb), "rule-set", "compile", "--output", str(out_dir / "ru-ip.srs"), str(ru_ip_json)], check=True)

    # 3. Anonymized Happ routing profile template (no secrets, no server addresses)
    happ_profile = {
        "Name": "NetCat RU Direct",
        "GlobalProxy": "true",
        "RouteOrder": "direct-block-proxy",
        "DomainStrategy": "IPIfNonMatch",
        "FakeDNS": "false",
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://cloudflare-dns.com/dns-query",
        "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoU",
        "DomesticDNSDomain": "",
        "DomesticDNSIP": "77.88.8.8",
        "DnsHosts": {
            "cloudflare-dns.com": "1.1.1.1",
            "dns.google": "8.8.8.8",
        },
        "Geoipurl": REPO_LATEST + "netcat-ip.dat",
        "Geositeurl": REPO_LATEST + "netcat-geosite.dat",
        "DirectSites": ["geosite:netcat-ru"],
        "DirectIp": [
            "geoip:netcat-ru",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ],
        "ProxySites": [],
        "ProxyIp": [],
        "BlockSites": ["geosite:netcat-ads", "geosite:netcat-malware"],
        "BlockIp": [],
    }
    (out_dir / "happ-routing-template.json").write_text(
        json.dumps(happ_profile, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    # The signing job injects the release version after sign.py allocates it.
    incy = dict(happ_profile, DomainStrategy="IPOnDemand",
                DirectIp=happ_profile["DirectIp"] + ["100.64.0.0/10", "127.0.0.0/8", "::1/128"])
    (out_dir / "incy-autorouting.json").write_text(
        json.dumps(incy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    summary = {
        "source_release": meta.get("release"),
        "ru_suffix_count": len(ru_suffix),
        "ru_exact_count": len(ru_exact),
        "ru_cidr_count": len(ru_cidr),
        "files": {
            p.name: {"size": p.stat().st_size, "sha256": digest(p)}
            for p in sorted(out_dir.iterdir())
            if p.is_file()
        },
    }
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--sing-box", type=Path, default=None)
    args = ap.parse_args()
    build_android(args.dist.resolve(), args.out.resolve(), args.sing_box.resolve() if args.sing_box else None)
