"""Shared fixtures and helpers for NetCat-Geo regression tests."""

import hashlib
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "producer"))
sys.path.insert(0, str(REPO))

import build  # noqa: E402

TEST_TOKEN = "ghs_TESTTOKEN_do_not_leak_123"


def make_response(code=200, exit_code=0, body=b"", headers=None, locations=None, stderr=""):
    return build.Response(exit_code, code, headers or {}, locations or [], body, stderr)


class ScriptedTransport:
    """Fake curl layer: records every call, replays scripted responses by URL prefix."""

    def __init__(self, script):
        self.script = dict(script)
        self.calls = []  # (url, token, max_time, limit)

    def __call__(self, url, *, limit, max_time, token):
        self.calls.append((url, token, max_time, limit))
        # Longest prefix first: ".../geosite.dat" must not swallow
        # ".../geosite.dat.sha256sum".
        for prefix in sorted(self.script, key=len, reverse=True):
            if url.startswith(prefix):
                responses = self.script[prefix]
                item = responses.pop(0) if isinstance(responses, list) else responses
                if callable(item):
                    item = item(url)
                if not isinstance(item, build.Response):
                    raise AssertionError(f"script for {url} must yield Response, got {item!r}")
                return item
        raise AssertionError(f"unexpected URL requested: {url}")

    def tokens_for(self, host_marker):
        return [c[1] for c in self.calls if host_marker in c[0]]


@pytest.fixture
def no_sleep(monkeypatch):
    waits = []
    monkeypatch.setattr(build.time, "sleep", waits.append)
    monkeypatch.setattr(build.random, "uniform", lambda a, b: 0.0)
    return waits


@pytest.fixture
def quiet_log():
    lines = []
    return lines


def sha_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def plain_sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- synthetic dist helpers (Windows/VPS contract fixtures) -----------------


def inventory_names():
    # The signing inventory is the compatibility contract; import it from
    # sign.py so tests notice any drift in the required file set.
    import sign

    return set(sign.INVENTORY)


def make_synthetic_dist(directory: Path):
    """Create a dist/ directory that satisfies sign.py inspect() (Windows contract).

    Counts sit at the lower bounds of the reviewed ranges; canary domains and
    domain parity are exact, so this doubles as a server/Windows compatibility
    fixture at the signing layer.
    """
    directory.mkdir(parents=True, exist_ok=True)
    canaries = ["ru", "su", "xn--p1ai", "vk.com", "max.ru", "gosuslugi.ru", "pally.info"]
    suffixes = sorted(set(canaries) | {f"site{i:05d}.test" for i in range(4300)})
    exact = sorted({f"full{i:05d}.test" for i in range(100)})
    cidrs = [f"10.{i // 65536}.{i % 256}.0/24" for i in range(15000)]
    ru = {"version": 3, "rules": [{"domain_suffix": suffixes}, {"domain": exact}, {"ip_cidr": cidrs}]}
    files = {name: b"synthetic payload " + name.encode() for name in inventory_names()}
    files["ru.json"] = (json.dumps(ru)).encode()
    files["ru-domains.txt"] = (
        "\n".join(["domain:" + s for s in suffixes] + ["full:" + f for f in exact]) + "\n"
    ).encode()
    for name, data in files.items():
        if name == "metadata.json":
            continue
        (directory / name).write_bytes(data)
    # Self-consistent metadata: sha256 map over every file except metadata.json
    # itself, exactly like the real builder and the VPS-side contract expects.
    files["metadata.json"] = json.dumps(
        {
            "schema": 2,
            "release": "202612312203",
            "built_utc": "2026-12-31T21:32:21.195883+00:00",
            "groups": {"ru-domains": len(suffixes) + len(exact), "ru4": 13315, "tif": 130398},
            "sha256": {
                name: hashlib.sha256(data).hexdigest()
                for name, data in files.items()
                if name != "metadata.json"
            },
            "source": {
                "geoip.dat": {"sha256": plain_sha(b"geoip")},
                "geosite.dat": {"sha256": plain_sha(b"geosite")},
            },
        }
    ).encode()
    (directory / "metadata.json").write_bytes(files["metadata.json"])
    return directory


def make_test_keypair():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization

    private = ec.generate_private_key(ec.SECP256R1())
    private_pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_der = private.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private, private_pem, public_der