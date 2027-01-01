"""Real-network verification (marker: network).

These exercise the actual GitHub API, the redirect fallback and every
production source. They run locally (as evidence during the fix) and from
GitHub Actions via the source-check workflow. Hermetic tests never touch the
network; these are the only exceptions and are deselected by default with
`-m "not network"`.
"""

import os
import tempfile
from pathlib import Path

import pytest

pytestmark = pytest.mark.network

import build  # noqa: E402

API = "https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest"


def _gh_token():
    import subprocess

    try:
        return subprocess.check_output(["gh", "auth", "token"], text=True).strip()
    except Exception:
        return os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or None


def test_real_api_authenticated():
    token = _gh_token()
    if not token:
        pytest.skip("no gh auth token available")
    rel = build.fetch_json(API, 4000000, token=token, max_time=30, attempts=2)
    assert isinstance(rel.get("tag_name"), str)
    assert any(a["name"] == "geoip.dat" for a in rel["assets"])


def test_real_download_via_any_path():
    # The production download path must succeed with or without a token.
    token = _gh_token()
    with tempfile.TemporaryDirectory() as td:
        info = build.download(Path(td), token)
        assert info["tag"].isdigit() and len(info["tag"]) >= 12
        assert (Path(td) / "geoip.dat").stat().st_size > 1_000_000
        assert (Path(td) / "geosite.dat").stat().st_size > 1_000_000


def test_real_redirect_fallback_without_api():
    # Force the fallback path regardless of API quota state.
    with tempfile.TemporaryDirectory() as td:
        tag = build._download_via_redirect(Path(td), print)
        assert tag.isdigit() and len(tag) >= 12
        assert (Path(td) / "geoip.dat").stat().st_size > 1_000_000
        assert (Path(td) / "geosite.dat").stat().st_size > 1_000_000


@pytest.mark.parametrize(
    "name,url,limit",
    [
        ("w1zardz 00-vk",
         "https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/master/data/services/00-vk.json",
         400000),
        ("hagezi tif",
         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
         7500000),
        ("ripestat",
         "https://stat.ripe.net/data/as-overview/data.json?resource=AS47541",
         2500000),
    ],
)
def test_real_secondary_sources(name, url, limit):
    data = build.fetch(url, limit, attempts=2, max_time=60)
    assert len(data) > 100