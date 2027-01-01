"""Scenarios 7, 8, 10, 12, 13 at the download level + redirect host safety.

Hermetic: build.curl_attempt is monkeypatched so download() and the
redirect fallback run against scripted responses without network access.
"""

import hashlib
import json
import time

import pytest

from conftest import ScriptedTransport, make_response

API = "https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest"
LATEST_GEOIP = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
PINNED = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612312203/"


@pytest.fixture
def fake_curl(monkeypatch, no_sleep):
    def install(script):
        transport = ScriptedTransport(script)
        monkeypatch.setattr("build.curl_attempt", transport)
        return transport

    return install


def api_success(geoip=b"geoip-bytes", geosite=b"geosite-bytes", tag="202612312203"):
    body = json.dumps({
        "tag_name": tag,
        "assets": [
            {"name": "geoip.dat", "browser_download_url": PINNED + "geoip.dat",
             "digest": "sha256:" + hashlib.sha256(geoip).hexdigest()},
            {"name": "geosite.dat", "browser_download_url": PINNED + "geosite.dat",
             "digest": "sha256:" + hashlib.sha256(geosite).hexdigest()},
        ],
    }).encode()
    return make_response(body=body)


def rate_limited():
    return make_response(
        code=403,
        headers={"x-ratelimit-remaining": "0",
                 "x-ratelimit-reset": str(int(time.time()) + 3600)},
        body=b'{"message":"API rate limit exceeded"}',
    )


def redirect_geoip(tag="202612312203", body=b"geoip-bytes"):
    return make_response(
        body=body,
        locations=[
            f"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/{tag}/geoip.dat",
            "https://release-assets.githubusercontent.com/signed-url?token=abc",
        ],
    )


def test_api_path_success(fake_curl, tmp_path):
    import build

    transport = fake_curl({
        API: api_success(),
        PINNED + "geoip.dat": make_response(body=b"geoip-bytes"),
        PINNED + "geosite.dat": make_response(body=b"geosite-bytes"),
    })
    info = build.download(tmp_path, token=None)
    assert info["via"] == "github-api"
    assert info["tag"] == "202612312203"
    assert (tmp_path / "geoip.dat").read_bytes() == b"geoip-bytes"
    assert (tmp_path / "geosite.dat").read_bytes() == b"geosite-bytes"


def test_api_403_falls_back_to_redirect(fake_curl, tmp_path):
    # Scenario 2 + 12: rate limit on the API must not kill the build.
    import build

    geoip = b"geoip-bytes"
    geosite = b"geosite-bytes"
    transport = fake_curl({
        API: rate_limited(),
        LATEST_GEOIP: redirect_geoip(body=geoip),
        PINNED + "geoip.dat.sha256sum": make_response(
            body=(hashlib.sha256(geoip).hexdigest() + "  geoip.dat").encode()),
        PINNED + "geosite.dat": make_response(body=geosite),
        PINNED + "geosite.dat.sha256sum": make_response(
            body=(hashlib.sha256(geosite).hexdigest() + "  geosite.dat").encode()),
    })
    info = build.download(tmp_path, token=None)
    assert info["via"] == "release-latest-redirect"
    assert info["tag"] == "202612312203"  # tag extracted from the redirect
    # Scenario 10: version consistency — geosite fetched via the pinned tag.
    geosite_calls = [c[0] for c in transport.calls if c[0].endswith("geosite.dat")]
    assert geosite_calls == [PINNED + "geosite.dat"]
    assert (tmp_path / "geosite.dat").read_bytes() == geosite


def test_corrupt_geoip_digest_mismatch_falls_back_and_fails(fake_curl, tmp_path):
    # Scenario 7: GeoIP corrupted in the source release => never published.
    import build

    wrong_digest = make_response(body=json.dumps({
        "tag_name": "202612312203",
        "assets": [
            {"name": "geoip.dat", "browser_download_url": PINNED + "geoip.dat",
             "digest": "sha256:" + "0" * 64},
            {"name": "geosite.dat", "browser_download_url": PINNED + "geosite.dat",
             "digest": "sha256:" + hashlib.sha256(b"geosite-bytes").hexdigest()},
        ],
    }).encode())
    bad_sums = make_response(body=("f" * 64 + "  geoip.dat").encode())
    transport = fake_curl({
        API: [wrong_digest, wrong_digest],  # API keeps returning the bad release
        PINNED + "geoip.dat": make_response(body=b"geoip-bytes"),
        PINNED + "geosite.dat": make_response(body=b"geosite-bytes"),
        LATEST_GEOIP: redirect_geoip(body=b"geoip-bytes"),
        PINNED + "geoip.dat.sha256sum": bad_sums,
        PINNED + "geosite.dat.sha256sum": make_response(
            body=(hashlib.sha256(b"geosite-bytes").hexdigest() + "  geosite.dat").encode()),
    })
    with pytest.raises(build.FetchError) as excinfo:
        build.download(tmp_path, token=None)
    assert "API and redirect paths both failed" in str(excinfo.value)
    # Both fallback attempts ran and both were stopped by the checksum.
    latest_calls = [c for c in transport.calls if c[0] == LATEST_GEOIP]
    assert len(latest_calls) == 2


def test_corrupt_geosite_empty_body_never_publishes(fake_curl, tmp_path):
    # Scenario 8: geosite.dat empty => fetch refuses; fallback also empty => fail.
    import build

    transport = fake_curl({
        API: api_success(geosite=b""),  # empty geosite served by the release
        PINNED + "geoip.dat": make_response(body=b"geoip-bytes"),
        PINNED + "geosite.dat": make_response(body=b""),  # empty => FetchError
        LATEST_GEOIP: make_response(body=b"", locations=[
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612312203/geoip.dat",
        ]),
    })
    with pytest.raises(build.FetchError):
        build.download(tmp_path, token=None)


def test_both_paths_fail_raises_clear_error(fake_curl, tmp_path):
    # Scenario 13: API down AND redirect down => clear terminal error.
    import build

    down = make_response(code=None, exit_code=7, stderr="connect failed")
    transport = fake_curl({API: down, LATEST_GEOIP: down})
    with pytest.raises(build.FetchError) as excinfo:
        build.download(tmp_path, token=None)
    message = str(excinfo.value)
    assert "API and redirect paths both failed" in message
    assert LATEST_GEOIP in message or "github.com" in message


def test_redirect_to_foreign_host_rejected(fake_curl, tmp_path):
    # Scenario 22 (redirects): only GitHub asset hosts may serve the assets.
    import build

    evil = make_response(
        body=b"geoip-bytes",
        locations=["https://evil.example.com/geoip.dat"],
    )
    transport = fake_curl({API: rate_limited(), LATEST_GEOIP: evil})
    with pytest.raises(build.FetchError) as excinfo:
        build.download(tmp_path, token=None)
    assert "redirect outside GitHub hosts" in str(excinfo.value)


def test_bad_tag_in_redirect_rejected(fake_curl, tmp_path):
    import build

    bad = make_response(
        body=b"x",
        locations=["https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/WEIRD/geoip.dat"],
    )
    transport = fake_curl({API: rate_limited(), LATEST_GEOIP: bad})
    with pytest.raises(build.FetchError):
        build.download(tmp_path, token=None)


def test_transient_network_failure_recovers_within_fallback(fake_curl, tmp_path):
    # A single transient network failure inside the first fallback attempt
    # must not lose the release: fetch_tracked retries it.
    import build

    geoip = b"geoip-bytes"
    geosite = b"geosite-bytes"
    transport = fake_curl({
        API: rate_limited(),
        LATEST_GEOIP: [
            make_response(code=None, exit_code=7, stderr="connect failed"),  # attempt 1 hop 1
            redirect_geoip(body=geoip),  # attempt 2 succeeds
        ],
        PINNED + "geoip.dat.sha256sum": make_response(
            body=(hashlib.sha256(geoip).hexdigest() + "  geoip.dat").encode()),
        PINNED + "geosite.dat": make_response(body=geosite),
        PINNED + "geosite.dat.sha256sum": make_response(
            body=(hashlib.sha256(geosite).hexdigest() + "  geosite.dat").encode()),
    })
    info = build.download(tmp_path, token=None)
    assert info["via"] == "release-latest-redirect"
    assert (tmp_path / "geoip.dat").read_bytes() == geoip


def test_fallback_attempt_retried_once_outer(fake_curl, tmp_path):
    # Scenario 10 (bounded safe retry): the whole redirect fallback is tried
    # a second time when the first attempt exhausts its internal retries.
    import build

    geoip = b"geoip-bytes"
    geosite = b"geosite-bytes"
    state = {"n": 0}

    def flaky(url):
        state["n"] += 1
        if state["n"] <= 5:  # first fallback attempt: all 5 internal tries fail
            return make_response(code=None, exit_code=7, stderr="down")
        return redirect_geoip(body=geoip)

    transport = fake_curl({
        API: rate_limited(),
        LATEST_GEOIP: flaky,
        PINNED + "geoip.dat.sha256sum": make_response(
            body=(hashlib.sha256(geoip).hexdigest() + "  geoip.dat").encode()),
        PINNED + "geosite.dat": make_response(body=geosite),
        PINNED + "geosite.dat.sha256sum": make_response(
            body=(hashlib.sha256(geosite).hexdigest() + "  geosite.dat").encode()),
    })
    info = build.download(tmp_path, token=None)
    assert info["via"] == "release-latest-redirect"
    assert state["n"] == 6  # exactly one outer retry, bounded
    assert (tmp_path / "geoip.dat").read_bytes() == geoip