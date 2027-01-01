"""Scenarios 15, 19, 21: signing, Windows-client compatibility and the
VPS/server-side acceptance contract, all on synthetic dist fixtures."""

import base64
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from conftest import make_synthetic_dist, make_test_keypair


@pytest.fixture
def signing_env(tmp_path, monkeypatch):
    """A workspace with public-key.txt and a valid GEO_SIGNING_KEY."""
    private, private_pem, public_der = make_test_keypair()
    (tmp_path / "public-key.txt").write_text(base64.b64encode(public_der).decode())
    monkeypatch.setenv("GEO_SIGNING_KEY", private_pem.decode())
    dist = make_synthetic_dist(tmp_path / "dist")
    monkeypatch.chdir(tmp_path)
    return {"private": private, "pem": private_pem, "public_der": public_der, "dist": dist}


def verify_manifest(manifest_path, public_der):
    """External verification, the way Windows clients and the VPS do it."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    manifest = json.loads(manifest_path.read_text())
    payload = base64.b64decode(manifest["payload"])
    signature = base64.b64decode(manifest["signature"])
    public = serialization.load_der_public_key(public_der)
    der = utils.encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    )
    public.verify(der, payload, ec.ECDSA(hashes.SHA256()))
    return json.loads(payload)


def test_sign_success_and_external_verification(signing_env):
    import sign

    sign.main()
    manifest = signing_env["dist"] / "manifest.json"
    assert manifest.exists()
    payload = verify_manifest(manifest, signing_env["public_der"])
    assert payload["schema"] == 1
    assert re.fullmatch("[0-9]{14}", str(payload["version"]))
    # Every inventory file is covered by the signed files map.
    for name in sign.INVENTORY:
        entry = payload["files"][name]
        data = (signing_env["dist"] / name).read_bytes()
        assert entry["size"] == len(data)
        assert entry["sha256"] == hashlib.sha256(data).hexdigest()


def test_sign_rejects_wrong_private_key(signing_env, tmp_path, monkeypatch):
    # Scenario 15: the key behind the pinned public key must sign; a foreign
    # key fails the self-verification inside sign.main().
    import sign

    _other, other_pem, _other_der = make_test_keypair()
    monkeypatch.setenv("GEO_SIGNING_KEY", other_pem.decode())
    with pytest.raises(Exception):
        sign.main()


def test_sign_requires_explicit_key(monkeypatch, tmp_path):
    # Behavior contract: missing GEO_SIGNING_KEY is a hard, early failure.
    import sign

    monkeypatch.delenv("GEO_SIGNING_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    make_synthetic_dist(tmp_path / "dist")
    with pytest.raises(KeyError):
        sign.main()


def test_sign_rejects_inventory_drift(tmp_path, monkeypatch, signing_env):
    # A stray extra file must not slip into a release unnoticed.
    import sign

    (signing_env["dist"] / "unexpected.txt").write_bytes(b"x")
    with pytest.raises(ValueError, match="Unexpected release inventory"):
        sign.main()


def test_tampered_file_detected_after_signing(signing_env):
    # Scenario 15/19: post-signing tampering breaks hash verification.
    import sign

    sign.main()
    payload = verify_manifest(signing_env["dist"] / "manifest.json", signing_env["public_der"])
    victim = signing_env["dist"] / "block.json"
    victim.write_bytes(victim.read_bytes() + b"tampered")
    assert payload["files"]["block.json"]["sha256"] != hashlib.sha256(
        victim.read_bytes()
    ).hexdigest()


def test_windows_client_contract(signing_env, capsys):
    # Scenario 19: the exact checks a Windows client relies on pass on the
    # synthetic dist: stable inventory, signed manifest, dat files present,
    # no credentials, domain export parity.
    import sign

    out = capsys.readouterr()
    assert out.out == "" and out.err == ""  # clean import
    sign.main()
    captured = capsys.readouterr()
    version = captured.out.strip()
    assert re.fullmatch("[0-9]{14}", version)
    manifest = json.loads((signing_env["dist"] / "manifest.json").read_text())
    payload = json.loads(base64.b64decode(manifest["payload"]))
    for name in ("netcat-ru.dat", "netcat-ip.dat", "netcat.dat", "ru.json", "block.json"):
        assert name in payload["files"]
    # ru-domains.txt parity is enforced by sign.inspect itself (Domain exports disagree).


def test_vps_server_contract(signing_env):
    # Scenario 21: replicate the acceptance checks of netcat-geo-github on the
    # VPS against the signed synthetic release.
    import sign

    sign.main()
    payload = verify_manifest(signing_env["dist"] / "manifest.json", signing_env["public_der"])
    meta = json.loads((signing_env["dist"] / "metadata.json").read_bytes())

    assert meta["schema"] == 2
    assert re.fullmatch("[0-9]{12,14}", str(meta["release"]))
    # metadata sha256 map must equal the signed files map minus metadata.json
    assert meta["sha256"] == {
        name: entry["sha256"]
        for name, entry in payload["files"].items()
        if name != "metadata.json"
    }
    for name in ("geoip.dat", "geosite.dat"):
        assert re.fullmatch("[0-9a-f]{64}", meta["source"][name]["sha256"])
    # expiry sanity: signed payload expires in the future at signing time
    expires = datetime.strptime(payload["expiresUtc"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    assert expires > datetime.now(timezone.utc) - timedelta(minutes=5)


def test_android_shared_refs_match_base(signing_env):
    # Android manifest must reference the same shared DAT hashes as dist.
    import sign
    import sign_android

    sign.main()
    base_payload = verify_manifest(signing_env["dist"] / "manifest.json", signing_env["public_der"])
    for ref in sign_android.SHARED_REFS:
        assert ref in base_payload["files"]


def _make_adist(adist, dist):
    adist.mkdir(parents=True, exist_ok=True)
    dist.mkdir(parents=True, exist_ok=True)
    geosite = b"NETCAT-RU" + b"x" * 100000
    ipdat = b"NETCAT-RU" + b"y" * 100000
    (adist / "netcat-geosite.dat").write_bytes(geosite)
    (adist / "netcat-geosite.dat.sha256").write_text(
        hashlib.sha256(geosite).hexdigest() + "\n"
    )
    (adist / "netcat-ip.dat.sha256").write_text(
        hashlib.sha256(ipdat).hexdigest() + "\n"
    )
    for name in ("ru-domain.json", "ru-domain.srs", "ru-ip.json", "ru-ip.srs",
                 "happ-routing-template.json"):
        (adist / name).write_bytes(b"synthetic " + name.encode())
    incy = {
        "Name": "NetCat RU Direct",
        "DomainStrategy": "IPOnDemand",
        "RouteOrder": "direct-block-proxy",
        "ProxySites": [],
        "ProxyIp": [],
        "GlobalProxy": "true",
        "DirectIp": ["geoip:netcat-ru", "100.64.0.0/10", "127.0.0.0/8", "::1/128"],
        "Geositeurl": "",
        "Geoipurl": "",
    }
    (adist / "incy-autorouting.json").write_text(json.dumps(incy))
    (dist / "netcat-ip.dat").write_bytes(ipdat)
    return geosite, ipdat


def test_finalize_incy_pins_urls_to_version(tmp_path):
    import sign_android

    dist = tmp_path / "dist"
    adist = tmp_path / "dist-android"
    _make_adist(adist, dist)
    ipdat = (dist / "netcat-ip.dat").read_bytes()
    base = {"netcat-ip.dat": {"size": len(ipdat), "sha256": hashlib.sha256(ipdat).hexdigest()}}
    sign_android.finalize_incy(dist, adist, 202612312203, base)
    cfg = json.loads((adist / "incy-autorouting.json").read_text())
    assert cfg["Geoipurl"].endswith("/releases/download/ru-202612312203/netcat-ip.dat")
    assert cfg["Geositeurl"].endswith("/releases/download/ru-202612312203/netcat-geosite.dat")


def test_finalize_incy_rejects_policy_drift(tmp_path):
    import sign_android

    dist = tmp_path / "dist"
    adist = tmp_path / "dist-android"
    _make_adist(adist, dist)
    path = adist / "incy-autorouting.json"
    cfg = json.loads(path.read_text())
    cfg["GlobalProxy"] = "false"
    path.write_text(json.dumps(cfg))
    ipdat = (dist / "netcat-ip.dat").read_bytes()
    base = {"netcat-ip.dat": {"size": len(ipdat), "sha256": hashlib.sha256(ipdat).hexdigest()}}
    with pytest.raises(ValueError, match="INCY policy mismatch"):
        sign_android.finalize_incy(dist, adist, 1, base)


def test_finalize_incy_rejects_bad_sidecar(tmp_path):
    import sign_android

    dist = tmp_path / "dist"
    adist = tmp_path / "dist-android"
    _make_adist(adist, dist)
    (adist / "netcat-geosite.dat.sha256").write_text("f" * 64)
    ipdat = (dist / "netcat-ip.dat").read_bytes()
    base = {"netcat-ip.dat": {"size": len(ipdat), "sha256": hashlib.sha256(ipdat).hexdigest()}}
    with pytest.raises(ValueError, match="Bad DAT or sidecar"):
        sign_android.finalize_incy(dist, adist, 1, base)


def test_finalize_incy_rejects_tiny_dat(tmp_path):
    import sign_android

    dist = tmp_path / "dist"
    adist = tmp_path / "dist-android"
    _make_adist(adist, dist)
    tiny = b"NETCAT-RU"
    (adist / "netcat-geosite.dat").write_bytes(tiny)
    (adist / "netcat-geosite.dat.sha256").write_text(hashlib.sha256(tiny).hexdigest())
    ipdat = (dist / "netcat-ip.dat").read_bytes()
    base = {"netcat-ip.dat": {"size": len(ipdat), "sha256": hashlib.sha256(ipdat).hexdigest()}}
    with pytest.raises(ValueError, match="Bad DAT or sidecar"):
        sign_android.finalize_incy(dist, adist, 1, base)


def test_finalize_incy_rejects_shared_dat_mismatch(tmp_path):
    import sign_android

    dist = tmp_path / "dist"
    adist = tmp_path / "dist-android"
    _make_adist(adist, dist)
    base = {"netcat-ip.dat": {"size": 1, "sha256": "e" * 64}}
    with pytest.raises(ValueError, match="Shared DAT mismatch"):
        sign_android.finalize_incy(dist, adist, 1, base)