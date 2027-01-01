"""kyoresuas source: API path and SHA256SUMS-verified redirect fallback."""

import hashlib
import json

import pytest

from conftest import ScriptedTransport, make_response

API = "https://api.github.com/repos/kyoresuas/ru-direct/releases/latest"
LATEST_DOMAINS = "https://github.com/kyoresuas/ru-direct/releases/latest/download/ru-standard.domains.txt"
LATEST_SUMS = "https://github.com/kyoresuas/ru-direct/releases/latest/download/SHA256SUMS"
PINNED_DOMAINS = "https://github.com/kyoresuas/ru-direct/releases/download/latest/ru-standard.domains.txt"

DOMAINS = b"example.test\nru.test\nvk.com\n"


def api_ok():
    return make_response(body=json.dumps({
        "tag_name": "latest",
        "assets": [{
            "name": "ru-standard.domains.txt",
            "browser_download_url": PINNED_DOMAINS,
            "digest": "sha256:" + hashlib.sha256(DOMAINS).hexdigest(),
        }],
    }).encode())


def rate_limited():
    return make_response(
        code=403,
        headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "9999999999"},
        body=b'{"message":"API rate limit exceeded"}',
    )


@pytest.fixture
def fake_curl(monkeypatch, no_sleep):
    def install(script):
        transport = ScriptedTransport(script)
        monkeypatch.setattr("build.curl_attempt", transport)
        return transport

    return install


def test_kyoresuas_api_path(fake_curl):
    import build

    fake_curl({
        API: api_ok(),
        PINNED_DOMAINS: make_response(body=DOMAINS),
    })
    meta = {"source": {}}
    text, version = build.kyoresuas(meta, token=None, log=lambda m: None)
    assert text == DOMAINS.decode()
    assert version == "latest"
    src = meta["source"]["kyoresuas"]
    assert src["sha256"] == hashlib.sha256(DOMAINS).hexdigest()
    assert src["url"] == PINNED_DOMAINS
    assert "via" not in src  # API path: no fallback marker


def test_kyoresuas_api_failure_falls_back_with_sums(fake_curl):
    import build

    transport = fake_curl({
        API: rate_limited(),
        LATEST_DOMAINS: make_response(
            body=DOMAINS,
            locations=[PINNED_DOMAINS],
        ),
        LATEST_SUMS: make_response(
            body=(hashlib.sha256(DOMAINS).hexdigest() + "  ru-standard.domains.txt").encode()
        ),
    })
    meta = {"source": {}}
    text, version = build.kyoresuas(meta, token=None, log=lambda m: None)
    assert text == DOMAINS.decode()
    assert version == "latest"  # tag from the redirect Location
    src = meta["source"]["kyoresuas"]
    assert src["via"] == "release-latest-redirect"
    assert src["sha256"] == hashlib.sha256(DOMAINS).hexdigest()
    latest_calls = [c[0] for c in transport.calls if c[0] == LATEST_DOMAINS]
    assert latest_calls  # the redirect path was actually used


def test_kyoresuas_fallback_sums_mismatch_fails(fake_curl):
    import build

    fake_curl({
        API: rate_limited(),
        LATEST_DOMAINS: make_response(body=DOMAINS, locations=[PINNED_DOMAINS]),
        LATEST_SUMS: make_response(body=("e" * 64 + "  ru-standard.domains.txt").encode()),
    })
    meta = {"source": {}}
    with pytest.raises(ValueError):
        build.kyoresuas(meta, token=None, log=lambda m: None)


def test_kyoresuas_fallback_missing_sums_entry_fails(fake_curl):
    import build

    fake_curl({
        API: rate_limited(),
        LATEST_DOMAINS: make_response(body=DOMAINS, locations=[PINNED_DOMAINS]),
        LATEST_SUMS: make_response(body=b"abc123  other-file.txt\n"),
    })
    meta = {"source": {}}
    with pytest.raises(ValueError):
        build.kyoresuas(meta, token=None, log=lambda m: None)